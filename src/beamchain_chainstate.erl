-module(beamchain_chainstate).
-behaviour(gen_server).

%% Chain state manager — tracks active chain tip, UTXO cache (ETS),
%% and handles chain reorganizations.

-include("beamchain.hrl").
-include("beamchain_protocol.hrl").


%% API
-export([start_link/0, start_link/1, start_link/2]).

%% Chain queries
-export([get_tip/0, get_mtp/0, is_synced/0]).
-export([get_tip_height/0]).
-export([should_announce_tip/2]).

%% UTXO cache — module functions (direct ETS access, no gen_server call)
-export([get_utxo/2, has_utxo/2, add_utxo/3, add_utxo_fresh/3, spend_utxo/2]).
-export([access_by_txid/1]).

%% Predicate exported for use by ops tooling (scrubunspendable RPC) and
%% the snapshot path. Mirrors Core's CScript::IsUnspendable().
-export([is_unspendable_script/1]).

%% Block connection / disconnection
-export([connect_block/1, disconnect_block/0, disconnect_block/1, reorganize/1]).

%% Block submission entry point. Handles three outcomes:
%%   {ok, active}       — block extends the active tip (happy path)
%%   {ok, side_branch}  — block accepted on a side-branch (no reorg)
%%   {ok, reorg}        — side-branch overtook the active tip; chain
%%                        switched to the heavier branch (Pattern A
%%                        dispatcher wiring)
%%   {error, Reason}    — rejected
%%
%% Counterpart to bitcoin-core's `BlockManager::AcceptBlock`
%% (validation.cpp) + `ActivateBestChain` (validation.cpp). The Core
%% pipeline decouples block ACCEPTANCE (writes header + body + chain
%% work to the block index regardless of whether the block is on the
%% active chain) from BEST-CHAIN SELECTION (compares chain work and
%% performs the disconnect→connect dance to flip the tip).  Pre-fix
%% (Pattern Y per CORE-PARITY-AUDIT/_reorg-via-submitblock-fleet-result-
%% 2026-05-05.md), beamchain conflated the two: any block whose
%% prev_hash !== active tip was rejected with `bad_prevblk`, dropping
%% it on arrival, so the existing reorganize/1 dispatcher (Pattern A)
%% was structurally unreachable from the submitblock path.  This entry
%% point closes both gaps.
-export([submit_block/1, submit_block/2, refill_mempool_after_reorg/1]).

%% submit_header/1 is the header-only acceptance entry point used by the
%% submitheader RPC.  It mirrors Bitcoin Core's
%% ChainstateManager::ProcessNewBlockHeaders -> AcceptBlockHeader
%% (validation.cpp): PoW + contextual header checks + a header-only
%% block-index insert, with NO body/UTXO connect.  It REUSES the same
%% validators (beamchain_validation:check_block_header/2 +
%% contextual_check_block_header/3) and the same store
%% (beamchain_db:store_block_index, status=1 header-only) that the
%% header-first P2P sync path (beamchain_header_sync) and the
%% submitblock side-branch path use — no parallel validator.
-export([submit_header/1]).

%% G8 (W97): exported for EUnit white-box testing only.
%% check_min_pow_work_int/3 is the pure inner predicate of the per-submit
%% min_chainwork gate (Core validation.cpp:4229-4232).
%% Args: ParentCWInt (integer), Bits (nBits word), MinCWInt (integer).
-export([check_min_pow_work_int/3]).

%% Snapshot graft: trusted chainwork from the assumeutxo/campaign entry.
%% Exported for EUnit. graft_snapshot_base_index/3 is the splice;
%% snapshot_trusted_chainwork/3 is the scalar G9 compares; the comparator
%% is check_snapshot_chainwork/2.
-export([graft_snapshot_base_index/3, snapshot_trusted_chainwork/3,
         check_snapshot_chainwork/2]).

%% Block invalidation / reconsideration
-export([invalidate_block/1, reconsider_block/1]).

%% Consensus-invalid block delivered over P2P (Core InvalidBlockFound):
%% mark it + descendants failed and remember the verdict by hash.
-export([invalid_block_found/1, is_known_invalid/1]).

%% Block preciousness (preciousblock RPC)
-export([precious_block/1]).

%% Block status constants (from beamchain_db)
-define(BLOCK_VALID_HEADER, 1).
-define(BLOCK_VALID_SCRIPTS, 5).
-define(BLOCK_HAVE_DATA, 8).
-define(MAX_BLOCK_SEQS, 16384).
-define(BLOCK_HAVE_UNDO, 16).
-define(BLOCK_FAILED_VALID, 32).
-define(BLOCK_FAILED_CHILD, 64).

%% Flush
-export([flush/0]).

%% dumptxoutset: chain pause (Core NetworkDisable) + one consistent coins
%% snapshot at the tip (Core PrepareUTXOSnapshot).
-export([begin_chain_pause/0, end_chain_pause/0, is_chain_paused/0,
         prepare_utxo_snapshot/0]).


%% Wipe chainstate (ETS caches + RocksDB tip) for full resync
-export([wipe_chainstate/0]).

%% Cache statistics
-export([cache_stats/0, cache_memory_usage/0]).

%% scantxoutset support: scan the whole UTXO set by scriptPubKey set.
-export([scan_utxos/1, scan_utxos/2]).

%% assumeUTXO support
-export([load_snapshot/1, compute_utxo_hash/0, compute_utxo_muhash/0]).
-export([is_snapshot_chainstate/0, get_snapshot_base_height/0]).
-export([get_chainstate_meta/0]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

-define(SERVER, ?MODULE).

%% ETS table names
-define(UTXO_CACHE, beamchain_utxo_cache).
-define(UTXO_DIRTY, beamchain_utxo_dirty).
-define(UTXO_FRESH, beamchain_utxo_fresh).  %% Entries that don't exist in RocksDB
-define(UTXO_SPENT, beamchain_utxo_spent).
-define(CHAIN_META, beamchain_chain_meta).

%% Flush tuning
-define(DEFAULT_MAX_CACHE_MB, 450).
-define(IBD_MAX_CACHE_MB, 4096).
%% Catch-up / IBD crash-recovery. 5000 let the 2026-09-17 mainnet
%% catch-up connect 650 blocks without a durable tip write, then OOM
%% rewound to 966303. Core FlushStateToDisk is size-driven plus a
%% 50–70 min PERIODIC; at catch-up speed that is still hundreds of
%% blocks. 64 keeps an OOM to a couple of minutes, not the whole run.
-define(IBD_FLUSH_INTERVAL, 64).
%% Crash-recovery checkpoints. maybe_flush inside do_connect_block is
%% gated on IBD_FLUSH_INTERVAL (now 64; was 5000), which is why the
%% 2026-09-17 live incident lost 310 connected blocks when a 5 s db
%% call timed out 14 min into roll-forward — none of them had been
%% flushed. Checkpoint every recovered block so a crash mid-replay
%% resumes at the last connected height. A recovery of a few hundred
%% blocks is extra WriteBatches, not a 15-min crash loop. Core
%% ConnectTip flushes IF_NEEDED / PERIODIC per block; ReplayBlocks is
%% a different path (interrupted coins flush) and commits once at the
%% end.
-define(ROLL_FORWARD_FLUSH_INTERVAL, 1).

%% Estimated cache entry count ceiling (10M cap during multi-GB IBD) and
%% per-entry word-heap footprint (~264 B on 64-bit ERTS for key + #utxo{}
%% in a read_concurrency + write_concurrency set table).
-define(DEFAULT_MAX_CACHE_ENTRIES, 10000000).
-define(ESTIMATED_UTXO_ENTRY_BYTES, 264).
-define(EVICT_CHUNK_SIZE, 512).

%% Post-flush eviction thresholds: evict clean entries when cache exceeds
%% this many entries, trimming down to the low-water mark.
%% With 128GB RAM, we can afford a large cache during IBD to minimize
%% RocksDB lookups on UTXO cache misses.
-define(EVICT_HIGH_WATER, 8000000).
-define(EVICT_LOW_WATER, 6000000).

%% Snapshot-load flush chunk size. The assumeutxo snapshot at mainnet
%% height 944183 holds ~180M coins; flushing them in one WriteBatch would
%% allocate ~180M op tuples in the BEAM heap AND a multi-GB native RocksDB
%% WriteBatch at once. flush_snapshot_chunked/1 streams them in batches of
%% this many coins so peak transient memory is bounded (≈ this many op
%% tuples + one bounded WriteBatch live at a time). Same idea as
%% beamchain_db:scrub_unspendable/0's ?SCRUB_BATCH_SIZE (5000); 50000 is a
%% larger value because these are pure inserts on a fresh CF (no read
%% amplification) and ~180M / 50000 ≈ 3600 batches keeps per-batch
%% rocksdb:write call overhead low.
-define(SNAPSHOT_FLUSH_CHUNK, 50000).

%% Maximum reorg depth — impl-specific memory-safety bound. Bitcoin Core
%% has NO reorg depth cap; it follows most-work bounded only by prune/undo
%% retention (MIN_BLOCKS_TO_KEEP=288). This cap exists because beamchain
%% stages the entire reorg into one in-memory batch (Pattern D atomicity
%% hardening, CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md).
%% 288 aligns with Core's MIN_BLOCKS_TO_KEEP so any reorg a pruned peer
%% can service is accepted here too.
-define(MAX_REORG_DEPTH, 288).

%% Lower bound for the precious reverse-sequence counter, mirroring Bitcoin
%% Core's std::numeric_limits<int32_t>::min() guard in
%% Chainstate::PreciousBlock (validation.cpp): the counter stops decrementing
%% here so repeated preciousblock calls can never wrap.
-define(INT32_MIN, -2147483648).

-record(state, {
    %% Current chain tip
    tip_hash          :: binary() | undefined,
    tip_height        :: integer(),

    %% Sliding window of last 11 block timestamps (oldest first)
    mtp_timestamps    :: [non_neg_integer()],

    %% Chain params for the active network
    params            :: map(),

    %% Blocks connected since last UTXO cache flush
    blocks_since_flush :: non_neg_integer(),

    %% Max UTXO cache size before forcing a flush (bytes)
    max_cache_bytes   :: non_neg_integer(),

    %% Max UTXO cache entries before forcing a flush
    max_cache_entries :: non_neg_integer(),

    %% Running estimate of dynamic memory usage (bytes)
    cache_usage_bytes :: non_neg_integer(),

    %% Whether we're in initial block download
    ibd               :: boolean(),

    %% assumeUTXO support
    chainstate_role   :: main | snapshot | background,
    snapshot_base_height :: non_neg_integer() | undefined,
    snapshot_base_hash :: binary() | undefined,

    %% Background-validation verdict for an active AssumeUTXO snapshot.
    %% Mirrors Core's Chainstate::m_assumeutxo (validation.h Assumeutxo
    %% enum): undefined = no snapshot loaded; pending = bg re-derivation
    %% in flight; validated = the separate genesis->base store recomputed
    %% the HASH_SERIALIZED commitment and it matched au_data; {invalid,
    %% Computed, Expected} = it did not (never silent). Set by
    %% beamchain_bg_validation via {set_snapshot_validation, _}.
    snapshot_validation :: undefined | pending |
                           validated | {invalid, binary(), binary()},

    %% Multi-block atomicity (Pattern D, beamchain
    %% CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md).
    %%
    %% When a reorg is in progress, per-block disconnects and per-block
    %% connects accumulate their disk side-effects (chain_tip update,
    %% undo-data delete) into pending_undo_deletes / a deferred final
    %% flush. The accumulator is committed in a single RocksDB
    %% WriteBatch via do_flush/2 once all blocks have been processed.
    %% Crash mid-reorg therefore leaves either the pre-reorg state
    %% (no commit yet) or the post-reorg state (commit succeeded), never
    %% partial. See do_reorganize/2 for the snapshot+restore protocol on
    %% mid-reorg validation failure.
    reorg_in_progress :: boolean(),

    %% Block hashes whose on-disk undo entries should be deleted as part
    %% of the next flush. Populated by do_disconnect_block when reorg is
    %% in progress (or any future caller that wants to defer the undo
    %% delete into the chainstate flush batch). Consumed and cleared by
    %% do_flush/1.
    pending_undo_deletes :: [binary()],

    %% preciousblock tiebreak state — mirrors Bitcoin Core's ChainstateManager
    %% members nLastPreciousChainwork / nBlockReverseSequenceId plus the
    %% per-block nSequenceId override that CBlockIndexWorkComparator uses to
    %% break equal-work ties (validation.cpp Chainstate::PreciousBlock).
    %%
    %% precious_seqids maps a block hash -> the (negative, decreasing) reverse
    %% sequence id assigned by a preciousblock call. A block with a precious
    %% seqid beats any non-precious block of equal work (treated as +infinity),
    %% and a later preciousblock call (more-negative seqid) beats an earlier
    %% one — exactly Core's "lower nSequenceId wins" rule. The map is in-memory
    %% only (not persisted), matching Core's "effects are not retained across
    %% restarts". Default-valued so all other #state{} constructors are
    %% unaffected.
    last_precious_chainwork = 0 :: non_neg_integer(),
    block_reverse_sequence_id = -1 :: integer(),
    precious_seqids = #{} :: #{binary() => integer()},

    %% Core nSequenceId for blocks received in this process
    %% (ReceivedBlockTransactions, validation.cpp:3857, counting from
    %% SEQ_ID_INIT_FROM_DISK + 1 = 2).  Blocks loaded from disk have none:
    %% the tip counts as 0 (SEQ_ID_BEST_CHAIN_FROM_DISK, :4624), anything else
    %% as 1.  Breaks equal-work ties in best_candidate/2.  Bounded by
    %% note_received/2.
    block_seqs = #{} :: #{binary() => pos_integer()},
    block_seq_next = 2 :: pos_integer(),

    %% dumptxoutset rollback pause (Core NetworkDisable + TemporaryRollback,
    %% rpc/blockchain.cpp dumptxoutset). While set, every tip-moving call
    %% from any process other than the owner is refused with
    %% {error, chain_paused} (block_sync waits and retries), so nothing can
    %% connect over the rewound chainstate between rewind and restore.
    %% Monitored: if the owner dies the pause is released.
    rollback_owner = undefined :: pid() | undefined,
    rollback_mon = undefined :: reference() | undefined,

    %% Header-driven rollback in progress (beamchain_header_sync rolls the
    %% chainstate back to the fork point through disconnect_block/1, and
    %% block_sync connects the heavier branch later, block by block). Core
    %% has no such window -- ActivateBestChainStep disconnects and connects
    %% under one cs_main hold and runs MaybeUpdateMempoolForReorg once at
    %% the end. To give the same end state, the disconnected txs are kept
    %% here (earliest confirmed first) with the chainwork of the tip the
    %% rollback started from; when a connect takes the tip past that work
    %% the rollback is complete and the mempool update runs again over
    %% them at the new tip. undefined when no rollback is pending.
    disconnect_pool = undefined :: undefined |
                                   #{txs := [#transaction{}],
                                     work := non_neg_integer()}
}).

-define(CHAIN_PAUSED_KEY, {beamchain_chainstate, chain_paused}).

%%% ===================================================================
%%% API
%%% ===================================================================

%% Init timeout is infinity: roll_forward_from_disk can run for many
%% minutes after an unclean shutdown (live 2026-09-17: 14 min / 310
%% blocks before a db call timed out). OTP 27 already defaults start
%% timeout to infinity; pass it explicitly so a future default change
%% cannot re-introduce a 5 s proc_lib:sync_start cliff.
start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [main],
                          [{timeout, infinity}]).

%% @doc Start a named chainstate with a specific role.
%% Role can be: main, snapshot, or background.
start_link(Role) when Role =:= main; Role =:= background ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [Role],
                          [{timeout, infinity}]).

%% @doc Start a snapshot chainstate with preloaded UTXO data.
%% SnapshotData = #{base_hash, num_coins, coins}
start_link(snapshot, SnapshotData) ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [snapshot, SnapshotData],
                          [{timeout, infinity}]).

%% @doc Get the current chain tip.
%% Direct ETS read — no gen_server bottleneck.
-spec get_tip() -> {ok, {binary(), non_neg_integer()}} | not_found.
get_tip() ->
    case ets:lookup(?CHAIN_META, tip) of
        [{tip, Hash, Height}] -> {ok, {Hash, Height}};
        [] -> not_found
    end.

%% @doc Get the median time past for the current chain tip.
%% ETS read keyed by the tip hash -- never a gen_server:call while the
%% published value matches the published tip. connect_block holds the
%% chainstate loop for seconds under load; the mempool called this with
%% the 5 s default from inside its own handle_call and crashed on the
%% timeout (live 2026-10-05, 6 CRASH REPORTs; gate-6 audit D2).
-spec get_mtp() -> non_neg_integer().
get_mtp() ->
    case {ets_lookup_safe(mtp), ets_lookup_safe(tip)} of
        {[{mtp, Hash, Mtp}], [{tip, Hash, _H}]} ->
            Mtp;
        _ ->
            gen_server:call(?SERVER, get_mtp)
    end.

ets_lookup_safe(Key) ->
    try ets:lookup(?CHAIN_META, Key)
    catch error:badarg -> []
    end.

%% Publish {mtp, TipHash, MTP} BEFORE the caller publishes {tip, ...}, so a
%% reader that sees the new tip also sees its MTP.
publish_mtp(TipHash, Timestamps) ->
    ets:insert(?CHAIN_META, {mtp, TipHash, compute_mtp(Timestamps)}).

%% @doc Check if the chain tip is within 24 hours of current time (matching Bitcoin Core's DEFAULT_MAX_TIP_AGE).
%% ETS read — never a gen_server:call. During catch-up connect_block
%% holds the chainstate loop for seconds; the 5 s default timed out and
%% beamchain_sync crash-looped (live 2026-09-17, 8 CRASH REPORTs).
-spec is_synced() -> boolean().
is_synced() ->
    case ets:info(?CHAIN_META) of
        undefined ->
            false;
        _ ->
            case ets:lookup(?CHAIN_META, ibd) of
                [{ibd, false}] -> true;
                _ -> false
            end
    end.

put_ibd_flag(IBD) ->
    case ets:info(?CHAIN_META) of
        undefined -> ok;
        _ -> ets:insert(?CHAIN_META, {ibd, IBD}), ok
    end.

%% @doc Get just the tip height.
-spec get_tip_height() -> {ok, integer()} | not_found.
get_tip_height() ->
    case get_tip() of
        {ok, {_Hash, Height}} -> {ok, Height};
        not_found -> not_found
    end.

%% @doc Connect a block to the chain tip.
%% Validates the block, updates UTXOs, and advances the tip.
-spec connect_block(#block{}) -> ok | {error, term()}.
connect_block(Block) ->
    gen_server:call(?SERVER, {connect_block, Block}, 300000).

%% @doc Disconnect the current tip block.
%% Restores spent UTXOs from undo data and moves the tip back one.
-spec disconnect_block() -> ok | {error, term()}.
disconnect_block() ->
    gen_server:call(?SERVER, disconnect_block, 30000).

%% @doc disconnect_block/0 for a header-driven reorg (beamchain_header_sync
%% rolling back to the fork point of a heavier header chain): the mempool is
%% updated for the disconnected block before the call returns (Core
%% InvalidateBlock / DisconnectTip + MaybeUpdateMempoolForReorg), and the
%% block's txs are held until the heavier branch is connected, when they are
%% offered to the mempool again at the new tip (Core runs
%% MaybeUpdateMempoolForReorg once, after the whole activation step).
-spec disconnect_block(header_reorg) -> ok | {error, term()}.
disconnect_block(header_reorg) ->
    gen_server:call(?SERVER, {disconnect_block, header_reorg}, 120000).

%% @doc Reorganize to a new chain.
%% NewBlocks = ordered list from fork point+1 to new tip.
%% Returns {ok, DisconnectedTxs} where DisconnectedTxs are the
%% non-coinbase transactions from the disconnected blocks (for mempool).
-spec reorganize([#block{}]) -> {ok, [#transaction{}]} | {error, term()}.
reorganize(NewBlocks) ->
    gen_server:call(?SERVER, {reorganize, NewBlocks}, 120000).

%% @doc Submit a block for acceptance. Decouples acceptance from
%% best-chain selection so side-branch blocks are stored and become
%% candidates for a future reorg, rather than being silently dropped
%% on arrival.
%%
%% On a reorg outcome the mempool has already been brought in line with
%% the new chain inside the chainstate call (Core
%% MaybeUpdateMempoolForReorg under cs_main): the new branch's txs and
%% conflicts removed, the disconnected txs re-accepted earliest first.
%% The mempool reads tip / MTP / coins from ETS; its only call back into
%% this gen_server is get_mtp/0's stale-entry fallback (5 s timeout, the
%% mempool refuses that tx as a system fault and carries on), so the
%% chainstate -> mempool call cannot deadlock.
%% `duplicate`: the body was already stored and the tip did not move (Core
%% submitblock's "duplicate", rpc/mining.cpp:1097-1099).
-spec submit_block(#block{}) ->
    {ok, active | side_branch | reorg | duplicate} | {error, term()}.
submit_block(Block) ->
    submit_block(Block, false).

%% @doc submit_block/2 with Bitcoin Core's `min_pow_checked` argument.
%%
%% Core threads this per CALL SITE through ProcessNewBlock -> AcceptBlock ->
%% AcceptBlockHeader, where a false value is what produces the
%% "too-little-chainwork" rejection (validation.cpp:4229-4231).  The call
%% sites are not uniform:
%%
%%   rpc/mining.cpp:1095  submitblock     -> min_pow_checked = TRUE
%%   rpc/mining.cpp:157   generateblock   -> min_pow_checked = TRUE
%%   net_processing.cpp:4795-4812  unsolicited p2p BLOCK -> computed from the
%%                                 anti-DoS work threshold
%%
%% i.e. the anti-DoS gate exists to stop a PEER filling the block index with
%% cheap headers; a locally-authenticated RPC submission is never subject to
%% it.  beamchain applied it unconditionally, so `submitblock` of a
%% perfectly valid historical block onto a low-work tip — every block above
%% an assumeUTXO snapshot base on the range-validation ladder — was rejected
%% with too_little_chainwork.  MinPowChecked = false keeps the existing
%% behaviour for the p2p path.
-spec submit_block(#block{}, boolean()) ->
    {ok, active | side_branch | reorg | duplicate} | {error, term()}.
submit_block(Block, MinPowChecked) when is_boolean(MinPowChecked) ->
    case gen_server:call(?SERVER, {submit_block, Block, MinPowChecked}, 300000) of
        {ok, reorg, _DisconnectedTxs} ->
            %% The mempool was already brought in line with the new chain
            %% inside the chainstate call (mempool_update_for_reorg/2).
            {ok, reorg};
        {error, Reason, DisconnectedTxs} ->
            refill_mempool_after_reorg(DisconnectedTxs),
            {error, Reason};
        Other ->
            Other
    end.

%% @doc Header-only acceptance entry point for the submitheader RPC.
%%
%% Mirrors Bitcoin Core ChainstateManager::ProcessNewBlockHeaders ->
%% AcceptBlockHeader (validation.cpp): validate the header's proof-of-work
%% and contextual rules against its parent's block-index entry, then insert
%% a header-only block-index entry (no transactions, no UTXO mutation).
%%
%% This routes through the chainstate gen_server so it observes a consistent
%% tip/MTP snapshot and serialises against connect/reorg, exactly as
%% submit_block does.  It does NOT run any body-level checks (no merkle root,
%% no script verification) because a header carries no transactions — that is
%% Core's split between AcceptBlockHeader (header) and AcceptBlock (body).
%%
%% Returns:
%%   {ok, accepted}        — header newly validated + stored, OR already known
%%   {error, unknown_prev} — parent (prev block) not in the block index
%%   {error, Reason}       — header failed a PoW / contextual check;
%%                           Reason is the same atom the side-branch /
%%                           header-sync paths raise (mapped to a BIP-22
%%                           reject string at the RPC layer).
-spec submit_header(#block_header{}) ->
    {ok, accepted} | {error, unknown_prev | atom()}.
submit_header(Header) ->
    gen_server:call(?SERVER, {submit_header, Header}, 60000).

%% LEGACY helper, no production caller: the reorg paths now update the
%% mempool inside the chainstate call (finish_reorg_mempool/3 ->
%% beamchain_mempool:update_for_reorg/2), which also removes the new
%% branch's txs and conflicts and re-accepts earliest first. Kept for the
%% unit tests that pin its contract.
%%
%% Re-feed the non-coinbase txs of the disconnected blocks to the
%% mempool.  Mirrors Bitcoin Core's MaybeUpdateMempoolForReorg
%% (validation.cpp) and camlcoin's reference helper at
%% lib/sync.ml:2354-2363.  accept_to_memory_pool runs the same checks
%% as a freshly received tx (BIP-113 IsFinalTx, BIP-68 SequenceLocks,
%% standardness, conflicts against the new tip's UTXOs), so any tx
%% that conflicts with the new chain is silently rejected here —
%% this matches Core's behaviour.
%%
%% Errors per-tx are logged at debug only and do NOT propagate, since
%% (a) refill-failure is best-effort by design (any tx invalid against
%% the new tip is just dropped, as Core does), and (b) the parent
%% submit_block result has already been determined and must not be
%% retroactively flipped to an error.
-spec refill_mempool_after_reorg([#transaction{}]) -> ok.
refill_mempool_after_reorg([]) ->
    ok;
refill_mempool_after_reorg(Txs) ->
    {Added, Skipped} = lists:foldl(
        fun(Tx, {AccAdded, AccSkipped}) ->
            try beamchain_mempool:accept_to_memory_pool(Tx) of
                {ok, _Txid} ->
                    {AccAdded + 1, AccSkipped};
                {error, _Reason} ->
                    {AccAdded, AccSkipped + 1}
            catch
                _:_ ->
                    {AccAdded, AccSkipped + 1}
            end
        end, {0, 0}, Txs),
    logger:info("chainstate: post-reorg mempool refill — re-added ~B / "
                "skipped ~B disconnected txs", [Added, Skipped]),
    ok.

%% @doc Flush dirty UTXO cache entries to RocksDB.
-spec flush() -> ok.
flush() ->
    gen_server:call(?SERVER, flush, 60000).

%% @doc Pause every tip-moving call except the caller's (Core NetworkDisable
%% for the dumptxoutset rollback -> dump -> restore window). Returns the tip
%% as seen at the moment the pause took effect.
-spec begin_chain_pause() -> {ok, {binary(), integer()}} | {error, term()}.
begin_chain_pause() ->
    gen_server:call(?SERVER, begin_chain_pause, 60000).

-spec end_chain_pause() -> ok.
end_chain_pause() ->
    gen_server:call(?SERVER, end_chain_pause, 60000).

-spec is_chain_paused() -> boolean().
is_chain_paused() ->
    persistent_term:get(?CHAIN_PAUSED_KEY, false) =:= true.

%% @doc Core PrepareUTXOSnapshot (rpc/blockchain.cpp): under the chainstate
%% lock flush the coins cache, take a RocksDB snapshot and read the tip, so
%% the caller can walk a coins view that is exactly the tip it is labelled
%% with, even if the chain moves afterwards. The caller must release the
%% snapshot with beamchain_db:release_utxo_snapshot/1.
-spec prepare_utxo_snapshot() ->
    {ok, term(), {binary(), integer()}} | {error, term()}.
prepare_utxo_snapshot() ->
    gen_server:call(?SERVER, prepare_utxo_snapshot, 600000).

%% @doc Wipe the entire chainstate: clear all UTXO ETS caches and reset
%% the chain tip to genesis (height -1). Used when disconnect_block fails
%% during a full rollback (e.g. missing undo data) so the node can resync
%% from scratch without stale UTXOs causing BIP30 false positives.
-spec wipe_chainstate() -> ok.
wipe_chainstate() ->
    gen_server:call(?SERVER, wipe_chainstate, 60000).

%%% ===================================================================
%%% Block invalidation / reconsideration API
%%% ===================================================================

%% @doc Mark a block and all its descendants as invalid.
%% If the block is on the active chain, disconnect blocks back to just
%% before the invalidated block and switch to the next-best valid chain.
-spec invalidate_block(binary()) -> ok | {error, term()}.
invalidate_block(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {invalidate_block, Hash}, 300000).

%% @doc A block failed CONSENSUS validation while being connected (Core
%% Chainstate::InvalidBlockFound, validation.cpp): set BLOCK_FAILED_VALID on
%% it and on every known descendant (Core SetBlockFailureFlags), and record
%% the verdict hash-keyed so it outlives the height-keyed index slot being
%% taken over by the valid competitor. The block was never connected, so
%% the active chain is untouched. Callers MUST only pass a block whose
%% failure is a verdict about the block itself -- never a BLOCK_MUTATED
%% result, a missing parent/body, or a local I/O / timeout error.
-spec invalid_block_found(binary()) -> ok.
invalid_block_found(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {invalid_block_found, Hash}, 300000).

%% @doc True when Hash (or, through invalid_block_found's descendant walk,
%% one of its ancestors) was found consensus-invalid. Read by header sync
%% to refuse re-accepting the header and so ever re-requesting the block
%% (Core AcceptBlockHeader -> BLOCK_CACHED_INVALID "duplicate-invalid").
%% Deliberately NOT derived from BLOCK_FAILED_VALID in the index: header
%% sync's mark_orphaned_blocks writes that same bit on VALID blocks that
%% merely lost a header reorg.
-spec is_known_invalid(binary()) -> boolean().
is_known_invalid(Hash) when byte_size(Hash) =:= 32 ->
    case catch beamchain_db:get_meta(known_invalid_key(Hash)) of
        {ok, <<1>>} -> true;
        _ -> false
    end;
is_known_invalid(_) ->
    false.

known_invalid_key(Hash) ->
    <<"invalidblk:", Hash/binary>>.

set_known_invalid(Hash, Flag) when Flag =:= 0; Flag =:= 1 ->
    beamchain_db:put_meta(known_invalid_key(Hash), <<Flag>>).

%% @doc Clear the invalid status from a block and all its descendants.
%% If the reconsidered chain has more work than the current tip, switch to it.
-spec reconsider_block(binary()) -> ok | {error, term()}.
reconsider_block(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {reconsider_block, Hash}, 300000).

%% @doc Mark a block as "precious" (preciousblock RPC).
%% Gives the block a more-favorable reverse sequence id so it wins
%% chain-selection ties against equal-work blocks seen earlier, then
%% re-activates the best chain — triggering a reorg onto the precious block
%% if it is a valid equal-or-greater-work competitor. A no-op if the block
%% has less work than the current tip, is already on the active chain, or is
%% invalid. Mirrors Bitcoin Core's Chainstate::PreciousBlock (validation.cpp).
%%
%% On a reorg the disconnected non-coinbase txs are re-fed to the mempool in
%% the caller's process (as submit_block does) to avoid a chainstate->mempool
%% deadlock; the gen_server returns them rather than refilling synchronously.
-spec precious_block(binary()) -> ok | {error, term()}.
precious_block(Hash) when byte_size(Hash) =:= 32 ->
    case gen_server:call(?SERVER, {precious_block, Hash}, 300000) of
        {ok, reorg, _DisconnectedTxs} ->
            %% Mempool already updated inside the chainstate call.
            ok;
        Other ->
            Other
    end.

%%% ===================================================================
%%% assumeUTXO API
%%% ===================================================================

%% @doc Load a UTXO snapshot from file and activate it.
%% Returns {ok, Height} on success where Height is the snapshot base height.
-spec load_snapshot(string()) -> {ok, non_neg_integer()} | {error, term()}.
load_snapshot(Path) ->
    gen_server:call(?SERVER, {load_snapshot, Path}, infinity).

%% @doc Compute the HASH_SERIALIZED commitment over the current UTXO set.
%% SHA256d via HashWriter over Core's TxOutSer per-coin layout — same
%% commitment loadtxoutset matches against m_assumeutxo_data.hash_serialized
%% (validation.cpp:5901-5914 + kernel/coinstats.cpp:161). Used for snapshot
%% integrity checks after background validation and as the `txoutset_hash`
%% field in dumptxoutset.
%% TIMEOUT: these three walk the ENTIRE UTXO set. At mainnet scale that is
%% ~166M coins and takes well over five minutes, so the previous 300_000ms
%% (5 min) gen_server:call timeout silently killed them — the caller got a
%% {timeout, ...} exit and the RPC returned nothing at all. It was the SECOND
%% cap in series on this path: raising Cowboy's 60s idle_timeout (2026-08-24)
%% only moved the wall from 60s to exactly 300s, which is how this one was
%% found. One hour matches the Cowboy bound so no layer caps below another.
%% NOT changed for connect_block/submit_block/invalidate_block: those SHOULD
%% stay bounded, since a stuck write path is a bug rather than a long scan.
-spec compute_utxo_hash() -> binary().
compute_utxo_hash() ->
    gen_server:call(?SERVER, compute_utxo_hash, 3600000).

%% @doc Compute the MuHash3072 finalize digest over the current UTXO set.
%% Surfaced by `gettxoutsetinfo hash_type=muhash`. NOT used by the
%% loadtxoutset strict-content-hash gate — that one is HASH_SERIALIZED.
-spec compute_utxo_muhash() -> binary().
compute_utxo_muhash() ->
    gen_server:call(?SERVER, compute_utxo_muhash, 3600000).

%% @doc Scan the UTXO set for outputs whose scriptPubKey is in ScriptSet.
%%
%% Core scantxoutset (rpc/blockchain.cpp): cs_main only long enough to
%% ForceFlushStateToDisk and open a CoinsDB cursor, then the walk runs
%% unlocked. Here the chainstate process flushes and takes one RocksDB
%% snapshot (prepare_utxo_snapshot/0); the caller folds that snapshot.
%% height/bestblock are the tip the snapshot was labelled with, so a
%% block connected during the walk cannot tear the result.
%%
%% Opts:
%%   aborted  => fun(() -> boolean())   checked on each coin
%%   progress => fun((0..100) -> any()) approximate percent, every 256 coins
%%
%% The snapshot is released when the fold returns, when it is aborted,
%% and if this process dies mid-fold (a guard monitors the caller).
-spec scan_utxos(sets:set(binary())) -> {ok, map()} | {error, term()}.
scan_utxos(ScriptSet) ->
    scan_utxos(ScriptSet, #{}).

-spec scan_utxos(sets:set(binary()), map()) -> {ok, map()} | {error, term()}.
scan_utxos(ScriptSet, Opts) when is_map(Opts) ->
    case prepare_utxo_snapshot() of
        {error, Reason} ->
            {error, Reason};
        {ok, Snap, {TipHash, TipHeight}} ->
            with_utxo_snapshot(Snap, fun() ->
                {Success, Scanned, Matches} =
                    fold_scan_snapshot(Snap, ScriptSet, Opts),
                case Success of
                    true -> scan_note_progress(Opts, 100);
                    false -> ok
                end,
                {ok, #{success => Success,
                       scanned => Scanned,
                       matches => Matches,
                       height => TipHeight,
                       bestblock => TipHash}}
            end)
    end.

%% @doc Check if this chainstate was loaded from a snapshot.
-spec is_snapshot_chainstate() -> boolean().
is_snapshot_chainstate() ->
    gen_server:call(?SERVER, is_snapshot_chainstate).

%% @doc Get the base height of the snapshot, if this is a snapshot chainstate.
-spec get_snapshot_base_height() -> {ok, non_neg_integer()} | not_snapshot.
get_snapshot_base_height() ->
    gen_server:call(?SERVER, get_snapshot_base_height).

%% @doc Snapshot of chainstate metadata for the getchainstates RPC.
%% Returns the chainstate role, the from-snapshot base hash (undefined when
%% this is the normal fully-validated main chainstate), and the configured
%% coins-tip (UTXO) cache budget in bytes (Core's
%% Chainstate::m_coinstip_cache_size_bytes — the in-memory coins cache flush
%% threshold). No live ETS work, so it is a cheap synchronous call.
-spec get_chainstate_meta() ->
    #{role := main | snapshot | background,
      snapshot_base_hash := binary() | undefined,
      coins_tip_cache_bytes := non_neg_integer()}.
get_chainstate_meta() ->
    gen_server:call(?SERVER, get_chainstate_meta).

%%% ===================================================================
%%% UTXO cache (public ETS, called from any process)
%%%
%%% Write-behind strategy: new/modified UTXOs are written only to ETS
%%% and tracked in UTXO_DIRTY. Spent UTXOs are tracked in UTXO_SPENT.
%%% Periodically (or on shutdown) we flush dirty entries to RocksDB
%%% and delete spent entries from RocksDB in a single WriteBatch.
%%% ===================================================================

%% @doc Look up a UTXO. Checks ETS cache first, falls through to RocksDB.
%%
%% Only the chainstate process (the sole writer of the coins cache: every
%% spend, add, flush and eviction runs in it) installs a RocksDB read into
%% the cache. Any other process -- mempool ATMP, gettxout, REST, PSBT --
%% gets a non-populating read (Core CCoinsViewCache::PeekCoin semantics).
%%
%% F0 coin-cache resurrection: a foreign reader that installed its disk copy
%% could race a block that spent the coin (and a flush that committed the
%% delete and cleared ?UTXO_SPENT): the pre-spend copy landed in ?UTXO_CACHE
%% as clean+unspent, ?UTXO_CACHE is consulted before ?UTXO_SPENT, and a later
%% block re-spending the coin was ACCEPTED (test/beamchain_f0_resurrection_
%% tests.erl). Core never has this interleaving: FetchCoin fills the cache
%% only under cs_main, serialized with ConnectBlock / FlushStateToDisk
%% (coins.cpp:69-82), and a spent entry is never re-read from the base.
-spec get_utxo(binary(), non_neg_integer()) -> {ok, #utxo{}} | not_found.
get_utxo(Txid, Vout) ->
    Key = {Txid, Vout},
    case ets:lookup(?UTXO_CACHE, Key) of
        [{Key, Utxo}] ->
            {ok, Utxo};
        [] ->
            %% If it was spent in cache (pending flush), it's gone
            case ets:member(?UTXO_SPENT, Key) of
                true ->
                    not_found;
                false ->
                    %% Fall through to RocksDB (cache miss)
                    case beamchain_db:get_utxo(Txid, Vout) of
                        {ok, Utxo} ->
                            %% Cache for future lookups (NOT dirty, NOT
                            %% fresh: it exists in RocksDB) -- only when
                            %% this read is serialized with every spend and
                            %% flush, i.e. we ARE the chainstate process.
                            case is_coins_writer() of
                                true -> add_utxo_from_disk(Txid, Vout, Utxo);
                                false -> ok
                            end,
                            {ok, Utxo};
                        not_found ->
                            not_found
                    end
            end
    end.

%% @doc Core coins.cpp AccessByTxid: some unspent output of Txid in the
%% coins view (ETS cache over RocksDB), or not_found. Used by
%% gettxoutproof without a blockhash when -txindex is off. All outputs of a
%% tx share its height, so any one names the block. Cost: one RocksDB prefix
%% seek (outpoint keys are Txid||Vout, so a tx's outputs are adjacent) plus
%% ETS probes up to MAX_OUTPUTS_PER_BLOCK — never that many disk gets.
-spec access_by_txid(binary()) -> {ok, #utxo{}} | not_found.
access_by_txid(Txid) when byte_size(Txid) =:= 32 ->
    NotSpent = fun(V) -> not ets:member(?UTXO_SPENT, {Txid, V}) end,
    case beamchain_db:first_utxo_of_txid(Txid, NotSpent) of
        {ok, U} -> {ok, U};
        not_found -> access_by_txid_cache(Txid, 0)
    end.

%% Core MAX_OUTPUTS_PER_BLOCK = MAX_BLOCK_WEIGHT / MIN_TRANSACTION_OUTPUT_WEIGHT.
access_by_txid_cache(_Txid, N) when N >= 4000000 div 36 ->
    not_found;
access_by_txid_cache(Txid, N) ->
    case ets:lookup(?UTXO_CACHE, {Txid, N}) of
        [{_, Utxo}] -> {ok, Utxo};
        [] -> access_by_txid_cache(Txid, N + 1)
    end.

%% @doc Check if a UTXO exists. Checks ETS first.
-spec has_utxo(binary(), non_neg_integer()) -> boolean().
has_utxo(Txid, Vout) ->
    Key = {Txid, Vout},
    case ets:member(?UTXO_CACHE, Key) of
        true -> true;
        false ->
            case ets:member(?UTXO_SPENT, Key) of
                true -> false;
                false -> beamchain_db:has_utxo(Txid, Vout)
            end
    end.

%% @doc Add a UTXO to the cache (write-behind, not persisted until flush).
%% New UTXOs created in this session are marked FRESH (don't exist in RocksDB).
%% If marked FRESH and spent before flush, we can skip both the DB write and delete.
%%
%% Mirrors bitcoin-core/src/coins.cpp:91 — `if
%% (coin.out.scriptPubKey.IsUnspendable()) return;` — Core silently
%% drops unspendable outputs (OP_RETURN, scripts > MAX_SCRIPT_SIZE) at
%% AddCoin time so they never enter the chainstate. We mirror that here
%% to keep `dumptxoutset` and `gettxoutsetinfo` byte-identical with Core.
-spec add_utxo(binary(), non_neg_integer(), #utxo{}) -> ok.
add_utxo(Txid, Vout, #utxo{script_pubkey = SPK} = Utxo) ->
    case is_unspendable_script(SPK) of
        true ->
            ok;
        false ->
            do_add_utxo(Txid, Vout, Utxo)
    end.

do_add_utxo(Txid, Vout, Utxo) ->
    Key = {Txid, Vout},
    %% Check if the entry already exists in DB (BIP30 duplicate case).
    %% If it exists in RocksDB, we must NOT mark as FRESH — the DB entry needs
    %% to be updated/deleted on flush, not skipped via the FRESH optimization.
    %%
    %% Cache-first approach to avoid RocksDB read amplification:
    %% 1. If in UTXO_CACHE and NOT fresh -> it came from DB (exists in DB)
    %% 2. If in UTXO_SPENT -> it was in DB, now pending delete (exists in DB)
    %% 3. Only fall through to RocksDB on full cache miss
    CachedEntry = ets:lookup(?UTXO_CACHE, Key),
    AlreadyInDb = case CachedEntry of
        [{Key, _}] ->
            not ets:member(?UTXO_FRESH, Key);
        [] ->
            case ets:member(?UTXO_SPENT, Key) of
                true -> true;
                false -> beamchain_db:has_utxo(Txid, Vout)
            end
    end,
    OldOff = case CachedEntry of
        [{Key, Prev}] -> spk_offheap_bytes(Prev);
        [] -> 0
    end,
    Detached = detach_spk(Utxo),
    ets:insert(?UTXO_CACHE, {Key, Detached}),
    adjust_offheap_spk_bytes(spk_offheap_bytes(Detached) - OldOff),
    ets:insert(?UTXO_DIRTY, {Key}),
    case AlreadyInDb of
        true ->
            %% Overwriting an existing DB entry (BIP30 duplicate coinbase).
            %% NOT fresh — the DB has an old value that needs updating.
            ets:delete(?UTXO_FRESH, Key);
        false ->
            %% Truly new UTXO — mark as FRESH for the skip optimization.
            ets:insert(?UTXO_FRESH, {Key})
    end,
    %% If it was pending a DB delete, cancel that (reorg case)
    ets:delete(?UTXO_SPENT, Key),
    ok.

%% @doc Add a UTXO that is known to be new (not in RocksDB).
%% Fast path: skips BIP30 duplicate check and DB existence check.
%% Use when the caller has already verified uniqueness (e.g., BIP30 check
%% was already done in validation, or BIP34 guarantees no duplicates).
%%
%% IsUnspendable filter: same Core-mirror as add_utxo/3.
-spec add_utxo_fresh(binary(), non_neg_integer(), #utxo{}) -> ok.
add_utxo_fresh(Txid, Vout, #utxo{script_pubkey = SPK} = Utxo) ->
    case is_unspendable_script(SPK) of
        true ->
            ok;
        false ->
            Key = {Txid, Vout},
            %% FRESH provenance guard (audit 2026-08-23 unconditional-FRESH
            %% row; same phantom class as clearbit fb4051b).  FRESH means
            %% "provably absent from RocksDB, so a spend before the next
            %% flush may skip the DB delete" (see spend_utxo/2).  The caller
            %% vouches the OUTPOINT is new to the chain, but the KEY can
            %% still be DB-resident:
            %%   - pending delete (?UTXO_SPENT): a reorg disconnected the
            %%     branch that carried this txid after it was flushed; the
            %%     old code CANCELLED the delete and marked FRESH, so the
            %%     next spend skipped the delete and the flushed copy
            %%     survived in RocksDB forever — a phantom UTXO.
            %%   - already cached and NOT fresh: a clean (flushed or
            %%     read-through) entry is being overwritten; same hazard.
            %% Both checks are O(1) ets lookups; no RocksDB probe needed
            %% because do_flush clears ?UTXO_FRESH atomically and the
            %% cache/spent markers carry the provenance.
            CachedEntry = ets:lookup(?UTXO_CACHE, Key),
            DbResident =
                ets:member(?UTXO_SPENT, Key) orelse
                (CachedEntry =/= [] andalso
                 not ets:member(?UTXO_FRESH, Key)),
            OldOff = case CachedEntry of
                [{Key, Prev}] -> spk_offheap_bytes(Prev);
                [] -> 0
            end,
            Detached = detach_spk(Utxo),
            ets:insert(?UTXO_CACHE, {Key, Detached}),
            adjust_offheap_spk_bytes(spk_offheap_bytes(Detached) - OldOff),
            ets:insert(?UTXO_DIRTY, {Key}),
            case DbResident of
                true ->
                    %% Cancel any pending delete: the new dirty value will
                    %% overwrite the DB copy at flush.  NOT fresh.
                    ets:delete(?UTXO_FRESH, Key);
                false ->
                    ets:insert(?UTXO_FRESH, {Key})
            end,
            ets:delete(?UTXO_SPENT, Key),
            ok
    end.

%% @doc Mirror of bitcoin-core/src/script/script.h CScript::IsUnspendable():
%%   (size() > 0 && *begin() == OP_RETURN) || (size() > MAX_SCRIPT_SIZE)
%% Used to drop coins that the consensus layer can never spend. Same
%% predicate Core's coins.cpp:91 applies in CCoinsViewCache::AddCoin to
%% prevent OP_RETURN outputs (e.g. the SegWit witness commitment in every
%% coinbase since BIP141) from polluting the UTXO set.
%% MAX_SCRIPT_SIZE comes from beamchain_protocol.hrl (= 10000, Core's
%% script.h:40 value).
-define(OP_RETURN, 16#6a).
-spec is_unspendable_script(binary()) -> boolean().
is_unspendable_script(<<?OP_RETURN, _/binary>>) ->
    true;
is_unspendable_script(SPK) when byte_size(SPK) > ?MAX_SCRIPT_SIZE ->
    true;
is_unspendable_script(_) ->
    false.

%% ERTS ERL_ONHEAP_BIN_LIMIT (erts/emulator/beam/erl_binary.h). A binary segment
%% matched out of a larger binary is COPIED onto the process heap at or below this
%% size; ABOVE it the match yields a SUB-BINARY that keeps its entire parent refc
%% binary alive. Measured to the byte on OTP 27 / ERTS 15.2.7.
-define(ONHEAP_BIN_LIMIT, 64).

%% @doc Detach a stored scriptPubKey from the peer socket buffer it was sliced out of.
%%
%% beamchain_serialize:decode_varstr/1 carves every variable-length field out of the
%% whole-block binary (which is itself a sub-binary of the peer's accumulated TCP
%% buffer, beamchain_peer.erl:707). For a scriptPubKey over ?ONHEAP_BIN_LIMIT that
%% slice is a sub-binary, and ETS stores it BY REFERENCE (?UTXO_CACHE is not
%% `compressed`), so a single 105-byte coin pins its whole ~1.6 MB parent block for
%% as long as it stays cached — and ?UTXO_CACHE is never cleared by do_flush/1.
%%
%% Measured on real mainnet blocks: a 105-byte scriptPubKey from block 956302 reported
%% binary:referenced_byte_size = 1,807,324 (the entire buffer), while every <=64-byte
%% scriptPubKey reported 8*byte_size (a clean heap binary). 42% of blocks carry at
%% least one such output — ~97 MB/day of pinned parents at mainnet rates.
%%
%% The >?ONHEAP_BIN_LIMIT guard keeps this free: all standard script types (P2WPKH 22,
%% P2SH 23, P2PKH 25, P2WSH/P2TR 34) are already independent heap binaries, so ~99.97%
%% of outputs are untouched and copying them would be pure waste. Only ~3-4 outputs
%% per block are copied, ~105 bytes each.
%%
%% Same shape as the hotbuns fix: detach at the boundary where a transient slice
%% becomes long-lived, NOT in the parser (which would copy every scriptSig too).
-spec detach_spk(#utxo{}) -> #utxo{}.
detach_spk(#utxo{script_pubkey = SPK} = Utxo) when byte_size(SPK) > ?ONHEAP_BIN_LIMIT ->
    Utxo#utxo{script_pubkey = binary:copy(SPK)};
detach_spk(Utxo) ->
    Utxo.

%% True iff the caller is the chainstate gen_server, the one process that
%% mutates the coins cache. All roles register ?SERVER, and the name is
%% registered before init/1 runs, so boot roll-forward counts as the writer.
is_coins_writer() ->
    whereis(?SERVER) =:= self().

%% @doc Add a UTXO from disk (for cache miss fills). Not marked FRESH or DIRTY.
%% Caller must be the coins writer (see get_utxo/2).
-spec add_utxo_from_disk(binary(), non_neg_integer(), #utxo{}) -> ok.
add_utxo_from_disk(Txid, Vout, Utxo) ->
    Key = {Txid, Vout},
    OldOff = case ets:lookup(?UTXO_CACHE, Key) of
        [{Key, Prev}] -> spk_offheap_bytes(Prev);
        [] -> 0
    end,
    Detached = detach_spk(Utxo),
    ets:insert(?UTXO_CACHE, {Key, Detached}),
    adjust_offheap_spk_bytes(spk_offheap_bytes(Detached) - OldOff),
    %% Not dirty (matches what's in RocksDB), not fresh (exists in RocksDB)
    ok.

%% @doc Spend (remove) a UTXO from the cache.
%% Returns the spent UTXO for undo data.
%%
%% FRESH flag optimization (like Bitcoin Core's CCoinsViewCache):
%% - If the UTXO is FRESH (created in cache, not yet in RocksDB), spending it
%%   means we just delete it from cache — no DB operations needed at all.
%% - If the UTXO is not FRESH (loaded from RocksDB), we schedule a DB delete.
-spec spend_utxo(binary(), non_neg_integer()) -> {ok, #utxo{}} | not_found.
spend_utxo(Txid, Vout) ->
    Key = {Txid, Vout},
    case ets:lookup(?UTXO_CACHE, Key) of
        [{Key, Utxo}] ->
            %% Order matters for lock-free readers (get_utxo/has_utxo check
            %% ?UTXO_CACHE, then ?UTXO_SPENT, then RocksDB): the SPENT
            %% tombstone goes in BEFORE the cache entry goes away, so no
            %% reader can see "not cached, not spent" and fall through to
            %% the still-present disk copy (Core: SpendCoin is atomic under
            %% cs_main, coins.cpp:142-171).
            IsFresh = ets:member(?UTXO_FRESH, Key),
            case IsFresh of
                true -> ok;
                false -> ets:insert(?UTXO_SPENT, {Key})
            end,
            ets:delete(?UTXO_CACHE, Key),
            adjust_offheap_spk_bytes(-spk_offheap_bytes(Utxo)),
            %% Test seam (inert in production: one persistent_term:get):
            %% the F0 reproducer runs a concurrent reader here.
            _ = beamchain_fault:fire(coins_spend_window, [Key]),
            case IsFresh of
                true ->
                    %% FRESH optimization: UTXO was created in cache and never
                    %% persisted to RocksDB. We can just forget it entirely —
                    %% no need to write it or schedule a delete.
                    ets:delete(?UTXO_DIRTY, Key),
                    ets:delete(?UTXO_FRESH, Key);
                false ->
                    %% Not fresh: either loaded from RocksDB or modified.
                    %% DB delete scheduled above (?UTXO_SPENT).
                    ets:delete(?UTXO_DIRTY, Key)
            end,
            {ok, Utxo};
        [] ->
            %% Not in cache, try RocksDB
            case beamchain_db:get_utxo(Txid, Vout) of
                {ok, Utxo} ->
                    %% Schedule DB delete on flush
                    ets:insert(?UTXO_SPENT, {Key}),
                    {ok, Utxo};
                not_found ->
                    not_found
            end
    end.

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

init([]) ->
    init([main]);

init([main]) ->
    init_chainstate(main, undefined);

init([background]) ->
    init_chainstate(background, undefined);

init([snapshot, SnapshotData]) ->
    init_chainstate(snapshot, SnapshotData).

%% Create a named table only if it is not already there. See the comment in
%% init_chainstate/2 for why the unguarded form is a whole-run hazard.
ensure_table(Name, Opts) ->
    case ets:info(Name) of
        undefined -> ets:new(Name, Opts);
        _ -> Name
    end.

%% Common initialization for all chainstate roles
init_chainstate(Role, SnapshotData) ->
    %% Create ETS tables (only for main chainstate, others reuse)
    case Role of
        main ->
            %% All five are `public' named tables, so a process that is not
            %% this gen_server may legitimately have created them already
            %% (eunit fixtures seed ?CHAIN_META so get_tip/0 answers
            %% not_found before the chainstate exists). Guarded the same way
            %% beamchain_db:805 guards its own named tables: an unguarded
            %% ets:new/2 raises badarg inside init/1, which under eunit kills
            %% the test process and cancels every module after it.
            ensure_table(?UTXO_CACHE, [set, public, named_table,
                                       {read_concurrency, true},
                                       {write_concurrency, true}]),
            %% Dirty/fresh/spent: write_concurrency since many processes update these
            ensure_table(?UTXO_DIRTY, [set, public, named_table,
                                       {write_concurrency, true}]),
            ensure_table(?UTXO_FRESH, [set, public, named_table,
                                       {write_concurrency, true}]),
            ensure_table(?UTXO_SPENT, [set, public, named_table,
                                       {write_concurrency, true}]),
            ensure_table(?CHAIN_META, [set, public, named_table,
                                       {read_concurrency, true}]),
            case ets:info(?UTXO_CACHE, size) of
                0 -> reset_offheap_spk_bytes();
                _ -> ok
            end,
            put_ibd_flag(true);
        _ ->
            %% Snapshot and background chainstates reuse the main ETS tables
            ok
    end,

    %% Load network params
    Network = beamchain_config:network(),
    Params = beamchain_chain_params:params(Network),

    %% Initialize based on role
    {TipHash, TipHeight, SnapshotBaseHeight, SnapshotBaseHash} =
        case {Role, SnapshotData} of
            {snapshot, #{base_hash := BaseHash, coins := Coins}} ->
                %% Load snapshot UTXOs into cache
                populate_utxo_cache_from_snapshot(Coins),
                %% Get snapshot base height from chain params
                case beamchain_chain_params:get_assumeutxo_by_hash(BaseHash, Network) of
                    {ok, Height, _} ->
                        logger:info("chainstate: loading snapshot at height ~B", [Height]),
                        {BaseHash, Height, Height, BaseHash};
                    not_found ->
                        %% HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: same
                        %% development-only escape as do_load_snapshot_inner/4
                        %% -- when set it supplies the base height the
                        %% whitelist entry normally would, instead of the
                        %% height-0 fallback below. Unset = unchanged.
                        case beamchain_chain_params:unsafe_snapshot_height() of
                            {ok, UnsafeHeight} ->
                                beamchain_chain_params:warn_unsafe_snapshot(
                                  "beamchain_chainstate:init_chainstate/2 "
                                  "(snapshot base height)",
                                  UnsafeHeight, BaseHash),
                                {BaseHash, UnsafeHeight, UnsafeHeight, BaseHash};
                            undefined ->
                                logger:warning("chainstate: unknown snapshot base hash"),
                                {BaseHash, 0, 0, BaseHash}
                        end
                end;
            {background, _} ->
                %% Background chainstate starts from genesis
                logger:info("chainstate: starting background validation from genesis"),
                {undefined, -1, undefined, undefined};
            {main, _} ->
                %% Main chainstate loads from DB
                {H, Ht} = load_chain_tip(),
                case H of
                    undefined -> ok;
                    _ -> ets:insert(?CHAIN_META, {tip, H, Ht})
                end,
                {H, Ht, undefined, undefined}
        end,

    %% Load MTP sliding window (last 11 timestamps)
    MTPTimestamps = case Role of
        background -> [];
        _ -> load_mtp_timestamps(TipHeight)
    end,
    case {Role, TipHash} of
        {background, _} -> ok;
        {_, undefined} -> ok;
        _ -> publish_mtp(TipHash, MTPTimestamps)
    end,

    %% Start with the IBD dbcache split (4096 MiB default = 3840 ETS + 256
    %% RocksDB when --dbcache is omitted, or the operator's --dbcache split),
    %% then transition to steady-state (450 MiB default = 338 ETS + 112
    %% RocksDB, or --dbcache) once caught up.
    #{total_mb := IbdTotalMB,
      ets_mb := MaxCacheMB,
      rocksdb_mb := IbdRocksMB,
      configured := DbCacheConfigured} = beamchain_config:dbcache_split_mb(ibd),
    MaxCacheBytes = MaxCacheMB * 1024 * 1024,
    MaxCacheEntries = ets_max_cache_entries(MaxCacheBytes),
    case Role of
        background -> ok;
        _ -> beamchain_db:set_coins_db_cache_bytes(IbdRocksMB * 1024 * 1024)
    end,
    logger:info("chainstate (~p): initialized at height ~B; effective dbcache cap "
                "~B MiB (ETS ~B MiB / ~B max entries + RocksDB ~B MiB, ~s)",
                [Role, TipHeight, IbdTotalMB, MaxCacheMB, MaxCacheEntries,
                 IbdRocksMB, dbcache_source_label(DbCacheConfigured, ibd)]),

    State0 = #state{
        tip_hash = TipHash,
        tip_height = TipHeight,
        mtp_timestamps = MTPTimestamps,
        params = Params,
        blocks_since_flush = 0,
        max_cache_bytes = MaxCacheBytes,
        max_cache_entries = MaxCacheEntries,
        cache_usage_bytes = 0,
        ibd = true,
        chainstate_role = Role,
        snapshot_base_height = SnapshotBaseHeight,
        snapshot_base_hash = SnapshotBaseHash,
        snapshot_validation = undefined,
        reorg_in_progress = false,
        pending_undo_deletes = []
    },

    %% On a fresh database (no chain tip), connect the genesis block
    %% so that regtest mining and other operations have a valid tip.
    State1 = case {Role, TipHash} of
        {main, undefined} ->
            Genesis = maps:get(genesis_block, Params),
            case do_connect_block(Genesis, State0) of
                {ok, StateG} ->
                    logger:info("chainstate: connected genesis block"),
                    StateG;
                {error, Reason} ->
                    logger:warning("chainstate: failed to connect genesis: ~p",
                                   [Reason]),
                    State0
            end;
        {main, _} ->
            %% Crash recovery (roll-forward). beamchain persists the chain_tip +
            %% UTXO to rocksdb only on the periodic do_flush cadence (every
            %% IBD_FLUSH_INTERVAL blocks / cache-budget pressure) — the UTXO
            %% working set lives in
            %% volatile ETS and set_chain_tip has no per-block caller. So an
            %% unclean exit (SIGKILL/OOM/power loss) leaves the durable chain_tip
            %% BEHIND the block bodies + block_index, which ARE WAL-backed and
            %% reach the crash height. Without this, the node boots to the last
            %% flush (near genesis) and re-downloads the gap from peers. Replay
            %% the persisted blocks forward through the normal validation path —
            %% UTXO reads fall through to rocksdb on the cleared ETS cache
            %% (beamchain_chainstate:get_utxo/2). Mirrors Bitcoin Core
            %% ReplayBlocks/RollforwardBlock in LoadChainTip (node/chainstate.cpp).
            Recovered = roll_forward_from_disk(State0),
            case Recovered#state.tip_height > State0#state.tip_height of
                true ->
                    logger:info("chainstate: crash recovery rolled forward ~B "
                                "block(s) from disk; tip now at height ~B",
                                [Recovered#state.tip_height - State0#state.tip_height,
                                 Recovered#state.tip_height]),
                    %% Make the recovered tip + UTXO durable now so a second
                    %% crash does not repeat the replay.
                    do_flush(Recovered);
                false ->
                    Recovered
            end;
        _ ->
            State0
    end,
    StateFinal = case Role of
        main ->
            %% If the loaded tip is already within Core's 24h IBD window and
            %% no roll-forward block ran do_connect_block, latch ibd=false and
            %% apply the post-IBD steady-state cap right at boot.
            maybe_check_ibd(State1, false);
        _ ->
            State1
    end,
    {ok, StateFinal}.

%% roll_forward_from_disk/1 — re-connect block bodies persisted ahead of the
%% loaded (flushed) chain tip, one height at a time, through do_connect_block.
%% do_connect_block gates on prev_hash =:= tip, so it naturally stops at a gap
%% or a side-branch; per-block disk writes are overwrite-by-key, so re-applying
%% the partially-written tail is idempotent. Stops when no contiguous block
%% remains or a connect fails to advance the tip.
%%
%% get_block_by_height/1 uses an unbounded gen_server:call (see
%% beamchain_db) so a slow rocksdb read cannot kill init. After each
%% successful connect we checkpoint (do_flush) so a crash mid-replay
%% resumes from this height, not from the pre-crash flush.
roll_forward_from_disk(State) ->
    Next = State#state.tip_height + 1,
    case roll_forward_blocked(Next) of
        {blocked, BadHash} ->
            %% invalidateblock: the block at this height is marked
            %% BLOCK_FAILED_VALID in the persisted index.  Core's
            %% LoadBlockIndex never re-activates a failed block; neither may
            %% crash recovery.  Without this the first clean restart after
            %% invalidateblock walked straight back onto the invalidated
            %% branch (bodies + height index survive the disconnect).
            logger:info("chainstate: roll-forward stops at height ~B: block ~s "
                        "is marked invalid (invalidateblock/reconsiderblock)",
                        [Next, hash_hex(BadHash)]),
            State;
        ok ->
            roll_forward_connect(Next, State)
    end.

roll_forward_blocked(Height) ->
    case beamchain_db:get_block_index(Height, infinity) of
        {ok, #{hash := H, status := S}}
          when (S band (?BLOCK_FAILED_VALID bor ?BLOCK_FAILED_CHILD)) =/= 0 ->
            {blocked, H};
        _ ->
            ok
    end.

roll_forward_connect(Next, State) ->
    case beamchain_db:get_block_by_height(Next) of
        {ok, Block} ->
            case do_connect_block(Block, State) of
                {ok, State2}
                  when State2#state.tip_height > State#state.tip_height ->
                    State3 = maybe_checkpoint_roll_forward(State2),
                    roll_forward_from_disk(State3);
                _ ->
                    State
            end;
        not_found ->
            State
    end.

maybe_checkpoint_roll_forward(#state{blocks_since_flush = N} = State)
  when N >= ?ROLL_FORWARD_FLUSH_INTERVAL ->
    case State#state.tip_height rem 64 of
        0 ->
            logger:info("chainstate: crash recovery checkpoint at height ~B",
                        [State#state.tip_height]);
        _ ->
            ok
    end,
    do_flush(State);
maybe_checkpoint_roll_forward(State) ->
    State.

handle_call(get_mtp, _From, #state{mtp_timestamps = Ts,
                                   tip_hash = TipHash} = State) ->
    case TipHash of
        undefined -> ok;
        _ -> publish_mtp(TipHash, Ts)
    end,
    {reply, compute_mtp(Ts), State};

handle_call(is_synced, _From, #state{ibd = IBD} = State) ->
    %% Use the latched ibd flag, matching Bitcoin Core's IsInitialBlockDownload().
    %% Once ibd flips to false via maybe_check_ibd/1 it never reverts, even
    %% on a transient reorg that temporarily ages the tip.
    {reply, not IBD, State};

%% Gate 6: once the node is latched (beamchain_fatal, Core AbortNode) no
%% call may move the tip or touch the coins view -- refuse with a
%% non-verdict.
handle_call(Req, {Caller, _}, State) when element(1, Req) =:= connect_block;
                                    element(1, Req) =:= submit_block;
                                    element(1, Req) =:= reorganize;
                                    element(1, Req) =:= invalidate_block;
                                    element(1, Req) =:= reconsider_block;
                                    element(1, Req) =:= precious_block;
                                    element(1, Req) =:= disconnect_block;
                                    Req =:= disconnect_block ->
    case {beamchain_fatal:is_aborted(), paused_for(Caller, State)} of
        {true, _} ->
            {reply, {error, beamchain_fatal:refusal()}, State};
        {false, true} ->
            {reply, {error, chain_paused}, State};
        {false, false} ->
            handle_chain_call(Req, State)
    end;
handle_call(begin_chain_pause, {Caller, _},
            #state{rollback_owner = undefined} = State) ->
    Mon = erlang:monitor(process, Caller),
    persistent_term:put(?CHAIN_PAUSED_KEY, true),
    logger:info("chainstate: chain paused by ~p (dumptxoutset rollback)",
                [Caller]),
    {reply, {ok, {State#state.tip_hash, State#state.tip_height}},
     State#state{rollback_owner = Caller, rollback_mon = Mon}};
handle_call(begin_chain_pause, _From, State) ->
    {reply, {error, already_paused}, State};
handle_call(end_chain_pause, {Caller, _},
            #state{rollback_owner = Caller} = State) ->
    {reply, ok, clear_chain_pause(State)};
handle_call(end_chain_pause, _From, State) ->
    {reply, ok, State};
handle_call(prepare_utxo_snapshot, _From, State) ->
    State2 = do_flush(State),
    case beamchain_db:utxo_snapshot() of
        {ok, Snap} ->
            {reply, {ok, Snap, {State2#state.tip_hash,
                                State2#state.tip_height}}, State2};
        {error, _} = E ->
            {reply, E, State2}
    end;
handle_call({submit_header, Header}, _From, State) ->
    %% Header-only acceptance (submitheader RPC).  No state mutation other
    %% than the header-only block-index write, which lives in beamchain_db;
    %% the chainstate #state{} (tip/UTXO) is unchanged because a header does
    %% not connect a body.  See do_submit_header/2.
    {reply, do_submit_header(Header, State), State};

handle_call(flush, _From, State) ->
    State2 = do_flush(State),
    {reply, ok, State2};

handle_call(wipe_chainstate, {Caller, _}, State) when
        State#state.rollback_owner =/= undefined,
        State#state.rollback_owner =/= Caller ->
    {reply, {error, chain_paused}, State};
handle_call(wipe_chainstate, _From, State) ->
    logger:warning("chainstate: wiping entire UTXO set and resetting tip to genesis"),
    %% Clear all ETS caches
    ets:delete_all_objects(?UTXO_CACHE),
    ets:delete_all_objects(?UTXO_DIRTY),
    ets:delete_all_objects(?UTXO_FRESH),
    ets:delete_all_objects(?UTXO_SPENT),
    ets:delete_all_objects(?CHAIN_META),
    reset_offheap_spk_bytes(),
    put_ibd_flag(true),
    #{ets_mb := WipeEtsMB,
      rocksdb_mb := WipeRocksMB} = beamchain_config:dbcache_split_mb(ibd),
    WipeEtsBytes = WipeEtsMB * 1024 * 1024,
    beamchain_db:set_coins_db_cache_bytes(WipeRocksMB * 1024 * 1024),
    %% Clear all UTXO entries from RocksDB to prevent stale UTXOs
    %% from causing BIP30 false positives on resync. Previously only
    %% ETS caches were cleared, but has_utxo/get_utxo fall through
    %% to RocksDB on cache miss, so stale entries persisted on disk.
    case beamchain_db:clear_chainstate_cf() of
        ok -> ok;
        {error, Reason} ->
            logger:error("chainstate: failed to clear RocksDB chainstate CF: ~p "
                         "(stale UTXOs may remain)", [Reason])
    end,
    %% Reset tip in RocksDB so restart also sees genesis
    beamchain_db:put_meta(<<"chain_tip">>, <<>>),
    beamchain_db:put_meta(<<"utxo_flush_height">>, <<>>),
    State2 = State#state{
        tip_hash = undefined,
        tip_height = -1,
        blocks_since_flush = 0,
        mtp_timestamps = [],
        ibd = true,
        max_cache_bytes = WipeEtsBytes,
        max_cache_entries = ets_max_cache_entries(WipeEtsBytes)
    },
    {reply, ok, State2};

%% assumeUTXO support
handle_call({load_snapshot, Path}, _From, State) ->
    case do_load_snapshot(Path, State) of
        {ok, State2, Height} ->
            %% Coins were already streamed to the chainstate CF in
            %% ?SNAPSHOT_FLUSH_CHUNK batches during parse (snapshot_import_group/3).
            %% flush_snapshot_chunked/1 now writes chain_tip / utxo_flush_height /
            %% HEAD_BLOCKS — the DIRTY table is empty, so this is a small
            %% meta-key batch. The CLI `import-utxo` halt(0)s right after
            %% this call; halt/1 does NOT run terminate/2, so the tip MUST
            %% be durable here or the next `start` reconnects genesis.
            State3 = flush_snapshot_chunked(State2),
            {reply, {ok, Height}, State3};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_call(compute_utxo_hash, _From, State) ->
    %% Flush first: compute_utxo_hash_stream walks the CF. Do not call
    %% beamchain_snapshot:compute_utxo_hash/0 from here — that flush()s
    %% via gen_server:call and would deadlock.
    State2 = do_flush(State),
    Hash = beamchain_snapshot:compute_utxo_hash_stream(),
    {reply, Hash, State2};

handle_call(compute_utxo_muhash, _From, State) ->
    State2 = do_flush(State),
    {MuHash, _Stats} = beamchain_snapshot:compute_utxo_stats(muhash),
    {reply, MuHash, State2};

handle_call(is_snapshot_chainstate, _From,
            #state{chainstate_role = Role} = State) ->
    {reply, Role =:= snapshot, State};

handle_call(get_snapshot_base_height, _From,
            #state{snapshot_base_height = Height} = State) ->
    case Height of
        undefined -> {reply, not_snapshot, State};
        H -> {reply, {ok, H}, State}
    end;

handle_call(get_chainstate_meta, _From,
            #state{chainstate_role = Role,
                   snapshot_base_hash = SnapHash,
                   snapshot_base_height = SnapHeight,
                   snapshot_validation = SnapValidation,
                   max_cache_bytes = MaxCacheBytes} = State) ->
    {reply, #{role => Role,
              snapshot_base_hash => SnapHash,
              snapshot_base_height => SnapHeight,
              snapshot_validation => SnapValidation,
              coins_tip_cache_bytes => MaxCacheBytes}, State};

%% Record the background-validation verdict for the active snapshot.
%% Mirrors the m_assumeutxo state transition in Core
%% MaybeCompleteSnapshotValidation (validation.cpp:6072/6010).
handle_call({set_snapshot_validation, Result}, _From, State) ->
    Verdict = case Result of
        {validated, _Hash}          -> validated;
        {invalid, Computed, Expected} -> {invalid, Computed, Expected};
        {error, _Reason}            -> State#state.snapshot_validation;
        Other                       -> Other
    end,
    {reply, ok, State#state{snapshot_validation = Verdict}};

handle_call(get_tip_height, _From, #state{tip_height = Height} = State) ->
    {reply, {ok, Height}, State};

handle_call({invalid_block_found, Hash}, _From, State) ->
    {reply, do_invalid_block_found(Hash), State};

handle_call(_Request, _From, State) ->
    {reply, {error, not_implemented}, State}.

%% The tip-moving calls, reached only through the gate-6 latch check in
%% handle_call/3.
handle_chain_call({connect_block, Block}, State0) ->
    State = note_received(Block, State0),
    case do_connect_block(Block, State) of
        {ok, State2} ->
            {reply, ok, State2};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_chain_call({submit_block, Block, MinPowChecked}, State0) ->
    State = note_received(Block, State0),
    case do_submit_block(Block, MinPowChecked, State) of
        {ok, {reorg, DisconnectedTxs}, State2} ->
            %% Pattern B: surface disconnected non-coinbase txs to
            %% caller for out-of-process mempool refill (avoids
            %% chainstate↔mempool deadlock).
            {reply, {ok, reorg, DisconnectedTxs}, State2};
        {ok, Outcome, State2} ->
            {reply, {ok, Outcome}, State2};
        {error, Reason, RolledBackState} ->
            %% Atomic-reorg rollback path (Pattern D) —
            %% RolledBackState mirrors pre-reorg.
            {reply, {error, Reason}, RolledBackState};
        {error, Reason, DisconnectedTxs, State2} ->
            %% The reorg failed, then the best valid candidate (its prefix)
            %% was activated: the error stands, the old chain's txs go back.
            {reply, {error, Reason, DisconnectedTxs}, State2};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_chain_call(disconnect_block, State) ->
    case do_disconnect_block(State) of
        {ok, State2} ->
            {reply, ok, State2};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_chain_call({disconnect_block, header_reorg}, State) ->
    StartWork = case State#state.disconnect_pool of
        undefined -> tip_chainwork(State);
        #{work := W} -> W
    end,
    case disconnect_tip_update_mempool(State) of
        {ok, State2, Txs} ->
            Pool0 = case State2#state.disconnect_pool of
                undefined -> [];
                #{txs := P} -> P
            end,
            %% The block just disconnected was confirmed before every block
            %% disconnected earlier in this rollback: earliest first.
            {reply, ok, State2#state{disconnect_pool = #{txs => Txs ++ Pool0,
                                                          work => StartWork}}};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_chain_call({reorganize, NewBlocks}, State) ->
    case do_reorganize(NewBlocks, State) of
        {ok, State2, DisconnectedTxs} ->
            {reply, {ok, DisconnectedTxs}, State2};
        {error, Reason, RolledBackState} ->
            %% RolledBackState mirrors the pre-reorg snapshot — return
            %% it so subsequent calls don't see the half-reorg ETS.
            {reply, {error, Reason}, RolledBackState};
        {error, Reason} ->
            %% Defensive fallback for any path that still returns the
            %% legacy 2-tuple error (e.g. MAX_REORG_DEPTH guard before
            %% any state mutation).
            {reply, {error, Reason}, State}
    end;

%% Block invalidation
handle_chain_call({invalidate_block, Hash}, State) ->
    case do_invalidate_block(Hash, State) of
        {ok, State2} ->
            {reply, ok, State2};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

%% Block reconsideration
handle_chain_call({reconsider_block, Hash}, State) ->
    case do_reconsider_block(Hash, State) of
        {ok, State2} ->
            {reply, ok, State2};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

%% Block preciousness (preciousblock RPC)
handle_chain_call({precious_block, Hash}, State) ->
    case do_precious_block(Hash, State) of
        {ok, reorg, DisconnectedTxs, State2} ->
            {reply, {ok, reorg, DisconnectedTxs}, State2};
        {ok, State2} ->
            {reply, ok, State2};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', Mon, process, Pid, Why},
            #state{rollback_mon = Mon} = State) when Mon =/= undefined ->
    logger:warning("chainstate: chain-pause owner ~p exited (~p); "
                   "releasing the pause", [Pid, Why]),
    {noreply, clear_chain_pause(State)};
handle_info(_Info, State) ->
    {noreply, State}.

paused_for(_Caller, #state{rollback_owner = undefined}) -> false;
paused_for(Caller, #state{rollback_owner = Caller}) -> false;
paused_for(_Caller, _State) -> true.

clear_chain_pause(#state{rollback_mon = Mon} = State) ->
    case Mon of
        undefined -> ok;
        _ -> erlang:demonitor(Mon, [flush])
    end,
    _ = persistent_term:erase(?CHAIN_PAUSED_KEY),
    logger:info("chainstate: chain pause released"),
    State#state{rollback_owner = undefined, rollback_mon = undefined}.

terminate(_Reason, State) ->
    case beamchain_fatal:is_aborted() of
        true ->
            %% Gate 6 / Core AbortNode: after a fatal system fault the
            %% in-memory coins view may be ahead of, or inconsistent with,
            %% what the failed write left on disk. Do NOT flush it: the last
            %% good flush is the recovery point (a restart rolls forward
            %% from the stored blocks, exactly as after a crash).
            logger:emergency("chainstate: node aborted (~p) -- skipping the "
                             "shutdown flush", [beamchain_fatal:reason()]),
            ok;
        false ->
            terminate_flush(State)
    end.

terminate_flush(State) ->
    %% If a connect_block was in progress when we crashed (e.g. due to
    %% a gen_server:call timeout in store_undo), the UTXO cache may
    %% contain partial changes from that block. Roll them back before
    %% flushing to avoid persisting a corrupted UTXO set.
    case erase(connect_block_undo) of
        {UndoTxs, UndoCoins} ->
            logger:warning("chainstate: rolling back in-progress block "
                           "changes before flush"),
            beamchain_validation:rollback_block_utxos(UndoTxs, UndoCoins);
        _ -> ok
    end,
    logger:info("chainstate: flushing UTXO cache on shutdown"),
    do_flush(State),
    ok.

%%% ===================================================================
%%% Internal: initialization
%%% ===================================================================

%% Load chain tip from the database.
load_chain_tip() ->
    case beamchain_db:get_chain_tip() of
        {ok, #{hash := Hash, height := Height}} ->
            {Hash, Height};
        not_found ->
            {undefined, -1}
    end.

%% Load last 11 timestamps for MTP computation (oldest first).
load_mtp_timestamps(Height) when Height < 0 ->
    [];
load_mtp_timestamps(Height) ->
    collect_timestamps(Height, 11, []).

collect_timestamps(_Height, 0, Acc) ->
    Acc;
collect_timestamps(Height, _N, Acc) when Height < 0 ->
    Acc;
collect_timestamps(Height, N, Acc) ->
    case beamchain_db:get_block_index(Height) of
        {ok, #{header := Header}} ->
            Ts = Header#block_header.timestamp,
            collect_timestamps(Height - 1, N - 1, [Ts | Acc]);
        not_found ->
            Acc
    end.

%%% ===================================================================
%%% Internal: connect block
%%% ===================================================================

do_connect_block(#block{header = Header} = Block,
                 #state{tip_height = TipHeight, tip_hash = TipHash} = State) ->
    %% Verify the block's prev_hash matches the current tip.
    %% Without this check, blocks submitted out of order via submitblock
    %% could be connected at the wrong height, corrupting the chain.
    PrevHashOk = case TipHeight >= 0 of
        true -> Header#block_header.prev_hash =:= TipHash;
        false -> true  %% Genesis block
    end,
    case PrevHashOk of
        false ->
            {error, bad_prevblk};
        true ->
            %% Core AcceptBlock / FindMostWorkChain: a block marked failed
            %% (invalidateblock, a P2P consensus verdict, or a descendant of
            %% either) is never connected again -- every connect path (block
            %% download, submitblock, reorg, crash roll-forward) comes
            %% through here.  Until reconsiderblock clears it.
            case is_known_invalid(beamchain_serialize:block_hash(Header)) of
                true ->
                    {error, duplicate_invalid};
                false ->
                    do_connect_block_inner(Block, State)
            end
    end.

do_connect_block_inner(Block, State) ->
    case build_prev_index(State) of
        {ok, PrevIndex} ->
            do_connect_block_inner(Block, PrevIndex, State);
        not_found ->
            %% The parent of the block being connected is not in the block
            %% index.  Answer with a plain rejection instead of raising:
            %% error/1 here took the chainstate gen_server down and surfaced
            %% at the RPC as -32603 "Internal error: exit: {{missing_prev_index
            %% ,H}, ...}" rather than as a BIP-22 result string.
            {error, missing_prev_index}
    end.

%% Resolve the current tip's block-index entry — the PrevIndex every
%% contextual check of the incoming block runs against.
%%
%% Resolved BY HASH, not by height.  Bitcoin Core looks the parent up in the
%% hash-keyed m_blockman.m_block_index (AcceptBlockHeader,
%% bitcoin-core/src/validation.cpp:4190-4206) and never through a height
%% projection, because a height index only describes ONE chain: mid-reorg, or
%% on a chain whose lower band was never materialised (an assumeUTXO snapshot
%% base), "the entry at height N" is either the wrong block or absent while
%% the tip itself is perfectly well known.  beamchain_validation's MTP walk
%% was already converted to a hash walk for exactly this reason (see
%% collect_timestamps/3 there).
build_prev_index(#state{tip_height = TipHeight}) when TipHeight < 0 ->
    %% Genesis block — no previous block.
    {ok, #{height => -1, header => undefined,
           chainwork => <<0:256>>, status => 2}};
build_prev_index(#state{tip_hash = TipHash, tip_height = TipHeight,
                        mtp_timestamps = MTPTimestamps}) ->
    case lookup_block_index_anywhere(TipHash) of
        {ok, PI} ->
            %% Inject cached MTP timestamps so validation can compute
            %% median_time_past without walking the DB (11 lookups/block).
            {ok, PI#{height => maps:get(height, PI, TipHeight),
                     mtp_timestamps => MTPTimestamps}};
        not_found ->
            not_found
    end.

do_connect_block_inner(#block{header = Header} = Block, PrevIndex,
                       #state{tip_height = TipHeight, params = Params} = State) ->
    Height = TipHeight + 1,

    %% Full consensus validation + UTXO update
    case beamchain_validation:connect_block(Block, Height, PrevIndex, Params) of
        ok ->
            %% Validation succeeded — UTXO changes are applied in ETS.
            %% connect_block_undo is still set in the process dictionary
            %% so that if ANY subsequent step fails, terminate/2 can
            %% roll back the UTXO changes before flushing to RocksDB.
            try
                BlockHash = beamchain_serialize:block_hash(Header),

                %% Compute chainwork
                PrevCW = maps:get(chainwork, PrevIndex, <<0:256>>),
                PrevCWInt = binary:decode_unsigned(PrevCW, big),
                BlockWork = beamchain_pow:compute_work(Header#block_header.bits),
                NewCWInt = PrevCWInt + BlockWork,
                NewCW = case NewCWInt of
                    0 -> <<0:256>>;
                    _ ->
                        Bin = binary:encode_unsigned(NewCWInt, big),
                        case byte_size(Bin) < 32 of
                            true -> <<0:((32 - byte_size(Bin)) * 8), Bin/binary>>;
                            false -> Bin
                        end
                end,

                %% Atomic WriteBatch: block data + block index + tx index
                %% in a single RocksDB write.  Prevents partial writes that
                %% caused corruption at height 351,267 via submitblock feeder.
                %% Uses direct write (bypasses gen_server) for IBD performance.
                %%
                %% Status code semantics (Core's BlockStatus enum, chain.h:54-69):
                %%   1 = BLOCK_VALID_HEADER
                %%   2 = BLOCK_VALID_TREE
                %%   3 = BLOCK_VALID_TRANSACTIONS
                %%   4 = BLOCK_VALID_CHAIN
                %%   5 = BLOCK_VALID_SCRIPTS  <-- terminal post-ConnectBlock state
                %%   8 = BLOCK_HAVE_DATA      <-- block body written to blk*.dat
                %%  16 = BLOCK_HAVE_UNDO      <-- undo data written to rev*.dat
                %%
                %% Bug-fix W93/B2: previously beamchain wrote status=2 (TREE)
                %% after a successful ConnectBlock.  Core (validation.cpp:2648-
                %% 2651) raises validity to BLOCK_VALID_SCRIPTS (=5) when
                %% ConnectBlock succeeds — i.e., all script + consensus checks
                %% passed.  Storing 2 misclassifies a fully-validated block as
                %% only header-tree-valid; verifychain / reconsiderblock /
                %% IsValid(BLOCK_VALID_SCRIPTS) consumers all observe wrong
                %% answers.  Each ConnectBlock branch passes through this code
                %% only on the success path, so 5 is unambiguously correct here.
                %%
                %% Bug-fix W109/BUG-1 (FIX-33): OR in BLOCK_HAVE_DATA (8) and
                %% BLOCK_HAVE_UNDO (16) so that the persisted status reflects
                %% that block data was written to the blocks CF (analogous to
                %% Core validation.cpp:3784 `pindexNew->nStatus |= BLOCK_HAVE_DATA`
                %% after WriteBlockToDisk) and that undo data was written by
                %% beamchain_validation:connect_block via direct_store_undo
                %% (analogous to Core blockstorage.cpp:1029
                %% `block.nStatus |= BLOCK_HAVE_UNDO` after WriteUndoDataForBlock).
                %% Without these bits, FindMostWorkChain's BLOCK_HAVE_DATA filter
                %% (beamchain_chainstate.erl:find_best_valid_chain) rejects every
                %% connected block as a candidate, and prune eligibility is broken.
                ConnectStatus = ?BLOCK_VALID_SCRIPTS bor ?BLOCK_HAVE_DATA bor ?BLOCK_HAVE_UNDO,
                ok = connect_writes_or_abort(Block, Height, NewCW, BlockHash,
                                             ConnectStatus),

                %% Update MTP sliding window
                NewMTP = update_mtp_connect(Header#block_header.timestamp,
                                             State#state.mtp_timestamps),

                %% Update chain tip in ETS for fast reads (MTP first, so
                %% get_mtp/0 never pairs the new tip with the old MTP).
                publish_mtp(BlockHash, NewMTP),
                ets:insert(?CHAIN_META, {tip, BlockHash, Height}),

                BlocksSinceFlush = State#state.blocks_since_flush + 1,
                State2 = State#state{
                    tip_hash = BlockHash,
                    tip_height = Height,
                    mtp_timestamps = NewMTP,
                    blocks_since_flush = BlocksSinceFlush
                },
                %% Skip per-block flush + IBD-exit flush when a reorg
                %% is in progress: the multi-block atomicity guarantee
                %% (Pattern D) requires a single final commit. The
                %% calling do_reorganize/2 invokes do_flush after all
                %% disconnects+connects succeed.
                State4 = case State2#state.reorg_in_progress of
                    true  -> State2;
                    false ->
                        State2a = maybe_check_ibd(State2),
                        maybe_flush(State2a)
                end,

                %% All post-validation work complete.  Now safe to clear
                %% the undo tracking — terminate/2 no longer needs it.
                erase(connect_block_undo),

                %% Mempool: remove confirmed transactions
                %% (W93/B3 — Core ConnectTip step at validation.cpp:3073-3076).
                %% Mirrors `m_mempool->removeForBlock(block.vtx, height)`.
                %% We skip the coinbase tx (it can never appear in the
                %% mempool). Inside an atomic reorg the connects defer it:
                %% do_reorganize_flushed runs removeForBlock for every new
                %% block and then the disconnected-tx re-accept in one
                %% mempool call after the final flush (finish_reorg_mempool,
                %% Core MaybeUpdateMempoolForReorg) -- the coins view is not
                %% committed until then and may still be rolled back.
                %%
                %% Pass the full block transactions (not just txids) so the
                %% mempool can compute the set of outpoints spent by the
                %% block and properly evict mempool double-spends — see
                %% beamchain_mempool:do_remove_for_block_with_txs/2 and
                %% Core txmempool.cpp:419 (removeConflicts).
                %%
                %% SYNCHRONOUS (Core: ConnectTip runs removeForBlock under
                %% cs_main): when connect_block / submitblock returns, the
                %% block's txs and their conflicts are out of the pool, so
                %% no RPC (getblocktemplate) can see them next to the new
                %% tip. The mempool reads tip, MTP and coins from ETS (only
                %% get_mtp/0's stale-entry fallback calls back here, bounded
                %% by a 5 s timeout the mempool survives), so
                %% chainstate -> mempool is a safe lock order.
                State4p = case State4#state.reorg_in_progress of
                    true  -> State4;
                    false ->
                        {RegularTxs, ConfirmedTxids} = case Block#block.transactions of
                            [] -> {[], []};
                            [_Coinbase | Rest] ->
                                {Rest,
                                 [beamchain_serialize:tx_hash(T) || T <- Rest]}
                        end,
                        mempool_call(remove_for_block_with_txs, [RegularTxs]),
                        %% Fee estimator: update confirmation latency stats for
                        %% every non-coinbase tx in this block.  Cast is
                        %% non-blocking so it cannot delay the connect path.
                        beamchain_fee_estimator:process_block(Height, ConfirmedTxids),
                        note_connect_for_disconnect_pool(ConfirmedTxids, State4)
                end,

                %% ZMQ notification for block connect
                beamchain_zmq:notify_block(Block, connect),

                %% Wake the wait-family RPCs on this tip advance (Core
                %% KernelNotifications blockTip / WaitTipChanged).  This is
                %% the single canonical connect site reached by IBD,
                %% post-IBD, submitblock/generate AND the reorg
                %% connect-new-branch half (do_reorganize_atomic reuses
                %% do_connect_block).  Best-effort: notify/0 never raises.
                beamchain_tip_notifier:notify(),

                %% BIP-157/158: extend the compact-block-filter chain.
                %% Best-effort — failure does not roll back the block.
                %% Default-off (no-op when the index isn't running).
                _ = (catch beamchain_blockfilter_index:add_block(
                        Block#block{hash = BlockHash}, Height)),

                %% coinstatsindex: extend the per-height running UTXO-set
                %% MuHash3072 commitment + scalar tallies (Core CustomAppend).
                %% Best-effort — failure does not roll back the block.
                %% Default-off (no-op when the index isn't running). The
                %% index reads this block's spent prevouts from the on-disk
                %% undo data (already written by connect_block above), so we
                %% pass SpentCoins=undefined and let it resolve them. This is
                %% the single canonical maintenance site (NOT a submitblock
                %% special-case) and is reused by reorg / invalidateblock /
                %% reconsiderblock, so the index stays correct across all of
                %% them — exactly like txindex / blockfilterindex.
                _ = (catch beamchain_coinstatsindex:add_block(
                        Block#block{hash = BlockHash}, Height)),

                %% txospenderindex: record spent_outpoint -> spending tx for
                %% every non-coinbase input of every tx (Core CustomAppend).
                %% Best-effort -- failure does not roll back the block.
                %% Default-off (no-op when the index isn't running). Same
                %% single canonical maintenance site as coinstats/txindex; it
                %% re-derives its keys from the block's own inputs, so the
                %% disconnect side erases exactly these on reorg /
                %% invalidateblock / reconsiderblock (all of which reuse
                %% do_connect_block / do_disconnect_block).
                _ = (catch beamchain_txospenderindex:add_block(
                        Block#block{hash = BlockHash}, Height)),

                %% Wallet UTXO ledger: scan the connected block for outputs
                %% paying wallet addresses (credit) and inputs spending wallet
                %% coins (debit).  Mirrors Core's CWallet::blockConnected
                %% notification.  Best-effort — a failure here must never roll
                %% back a fully-validated block (the wallet ledger is
                %% reconstructible via rescan / scantxoutset).  The wallet
                %% reads/writes its own public ETS table directly, so this is
                %% a pure function call with no gen_server round-trip and no
                %% deadlock risk against the chainstate process.  We pass the
                %% computed Height because Block#block.height is not populated
                %% on the connect path.  BlockHash + the header timestamp let
                %% the wallet record a Core-shaped transaction-history entry
                %% (blockhash / blockheight / blocktime) per wallet-relevant tx
                %% so listtransactions / gettransaction can surface it.
                _ = (catch beamchain_wallet:scan_block_for_wallet(
                        Block, Height, BlockHash,
                        Header#block_header.timestamp)),

                %% Restart-persistence: tell the wallet its ledger is now
                %% synced through this height so a node restart rescans only
                %% the gap above it (and so a debounced durable flush of
                %% last_synced_height is scheduled).  Async cast — never
                %% block the connect path on the wallet, and the wallet
                %% never calls back into chainstate here (no deadlock).
                %% Best-effort: a down/unstarted wallet is a no-op.
                _ = (catch beamchain_wallet:notify_block_connected(Height)),

                %% Notify peer manager that our tip advanced (stale tip detection)
                beamchain_peer_manager:notify_tip_updated(),

                %% Block relay (BIP-130): announce the new tip to every peer --
                %% `headers` to sendheaders peers, `inv` otherwise.  Core:
                %% PeerManagerImpl::UpdatedBlockTip (net_processing.cpp:2158)
                %% feeding SendMessages' announcement loop, skipped while
                %% fInitialDownload (tip-age gate, see should_announce_tip/2).
                %% announce_block used to be reached only from the miner, so
                %% P2P-received blocks were connected but never relayed: two
                %% Core peers linked only through beamchain never converged
                %% (regtest relay test 2026-09-26).  announce_block is
                %% ets:foldl + per-peer casts: non-blocking, safe from here.
                case should_announce_tip(Header#block_header.timestamp,
                                         erlang:system_time(second)) of
                    true ->
                        _ = (catch beamchain_peer_manager:announce_block(
                                Header, BlockHash)),
                        ok;
                    false ->
                        ok
                end,

                %% Pruning trigger (BIP-159 / Core auto-prune).
                %%
                %% Fire ONLY when:
                %%   * pruning is enabled in config (-prune=N with N>0), AND
                %%   * we are NOT mid-reorg (reorg_in_progress = false)
                %%
                %% In manual-only mode (-prune=1), the cast lands on a
                %% no-op handler in beamchain_db (see handle_cast trigger
                %% with prune_manual_mode=true). We still fire it so the
                %% trigger path is exercised; the gate lives in db.
                %%
                %% Done AFTER notify_tip_updated so the prune-induced
                %% file:delete + RocksDB writes don't sit in front of
                %% other downstream tip-event consumers.
                %%
                %% Reorg path: do_reorganize_atomic batches multiple
                %% connect_block calls under reorg_in_progress=true,
                %% then clears the flag and fires a single do_flush. We
                %% intentionally skip the prune cast for those connects
                %% because (a) the keep-window is computed from the
                %% post-reorg tip and (b) a half-completed reorg must
                %% not delete files that the rollback path may need.
                _ = case State4#state.reorg_in_progress of
                    false ->
                        try beamchain_config:prune_enabled() of
                            true  -> beamchain_db:trigger_pruning(Height);
                            false -> ok
                        catch
                            _:_ -> ok
                        end;
                    true ->
                        ok
                end,

                {ok, State4p}
            catch
                Class:Reason2:Stack ->
                    %% A post-validation step failed (e.g. atomic_connect_writes
                    %% timeout, RocksDB error).  Roll back UTXO changes to
                    %% prevent persisting a corrupted UTXO set.
                    logger:error("chainstate: post-validation failure at "
                                 "height ~B: ~p:~p~n~p",
                                 [Height, Class, Reason2, Stack]),
                    case erase(connect_block_undo) of
                        {UndoTxs, UndoCoins} ->
                            beamchain_validation:rollback_block_utxos(
                                UndoTxs, UndoCoins);
                        _ -> ok
                    end,
                    {error, {post_validation_failure, Reason2}}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% Gate 6 / Core (validation.cpp AcceptBlock -> FatalError "Failed to
%% write block"): the block body + index WriteBatch failing is a system
%% fault. Retry once; then latch (AbortNode) and raise -- the caller's
%% catch rolls the block's coin changes back and answers the non-verdict
%% {post_validation_failure, _}. The tip is published only after this
%% returns ok (write before forget).
connect_writes_or_abort(Block, Height, NewCW, BlockHash, Status) ->
    case beamchain_db:direct_atomic_connect_writes(Block, Height, NewCW,
                                                   BlockHash, Status) of
        ok ->
            ok;
        Err1 ->
            logger:error("chainstate: block write failed at height ~B (~p), "
                         "retrying once", [Height, Err1]),
            case beamchain_db:direct_atomic_connect_writes(
                   Block, Height, NewCW, BlockHash, Status) of
                ok ->
                    ok;
                Err2 ->
                    beamchain_fatal:abort_node({block_write_failed, Height,
                                                Err2}),
                    error({system_fault, {block_write_failed, Err2}})
            end
    end.

%% Append a new timestamp to the MTP window, keeping at most 11.
update_mtp_connect(Timestamp, Timestamps) ->
    Updated = Timestamps ++ [Timestamp],
    case length(Updated) > 11 of
        true -> tl(Updated);
        false -> Updated
    end.

%% Check if we've left IBD based on the tip timestamp.
maybe_check_ibd(State) ->
    maybe_check_ibd(State, true).

maybe_check_ibd(#state{mtp_timestamps = []} = State, _FlushOnExit) ->
    State;
maybe_check_ibd(#state{ibd = true, mtp_timestamps = Ts} = State, FlushOnExit) ->
    Latest = lists:last(Ts),
    Now = erlang:system_time(second),
    %% Match Bitcoin Core's DEFAULT_MAX_TIP_AGE (86400s = 24h).
    %% Once we cross this threshold, latch ibd=false permanently and shrink
    %% ETS + shared RocksDB LRU so their sum honours --dbcache (450 MiB default).
    case (Now - Latest) < 86400 of
        true ->
            #{total_mb := TotalMB,
              ets_mb := EtsMB,
              rocksdb_mb := RocksMB,
              configured := Configured} = beamchain_config:dbcache_split_mb(steady),
            EtsBytes = EtsMB * 1024 * 1024,
            RocksBytes = RocksMB * 1024 * 1024,
            MaxEntries = ets_max_cache_entries(EtsBytes),
            logger:info("chainstate: leaving IBD at height ~B; effective "
                        "steady-state dbcache cap ~B MiB (ETS ~B MiB / "
                        "~B max entries + RocksDB ~B MiB, ~s)",
                        [State#state.tip_height, TotalMB, EtsMB,
                         MaxEntries, RocksMB,
                         dbcache_source_label(Configured, steady)]),
            put_ibd_flag(false),
            State2 = case FlushOnExit of
                true  -> do_flush(State);
                false -> State
            end,
            case State2#state.chainstate_role of
                background -> ok;
                _ -> beamchain_db:set_coins_db_cache_bytes(RocksBytes)
            end,
            State3 = State2#state{
                ibd = false,
                max_cache_bytes = EtsBytes,
                max_cache_entries = MaxEntries
            },
            maybe_evict_cache(State3),
            State3;
        false ->
            State
    end;
maybe_check_ibd(State, _FlushOnExit) ->
    State.

%%% ===================================================================
%%% Internal: submit block (Pattern Y + Pattern A closure)
%%%
%%% Two-phase pipeline mirroring Bitcoin Core:
%%%   Phase 1 (AcceptBlock):    write block body + index entry to
%%%                              storage, regardless of whether the
%%%                              block is on the active chain or a
%%%                              side-branch.
%%%   Phase 2 (ActivateBestChain): if a candidate chain has strictly
%%%                              more cumulative work than the active
%%%                              tip, disconnect→connect to switch to
%%%                              the heaviest valid chain.
%%%
%%% Pre-fix, beamchain rejected any block whose prev_hash !== active
%%% tip with `bad_prevblk` — Phase 1 was inseparable from Phase 2 and
%%% side-branch storage did not exist. The reorganize/1 dispatcher
%%% (already present) could therefore never run from submit_block.
%%% See CORE-PARITY-AUDIT/_reorg-via-submitblock-fleet-result-2026-05-05.md
%%% (Pattern Y) and the rustoshi reference fix at 68a422b.
%%% ===================================================================

do_submit_block(#block{header = Header} = Block, MinPowChecked, State) ->
    case failed_block_or_parent(Header) of
        ok ->
            do_submit_block_unfailed(Block, MinPowChecked, State);
        {error, _} = Failed ->
            Failed
    end.

%% Core AcceptBlockHeader (validation.cpp): a block already marked failed
%% answers BLOCK_CACHED_INVALID "duplicate-invalid"; a block whose parent is
%% failed answers BLOCK_INVALID_PREV "bad-prevblk".  The failed set is the
%% hash-keyed verdict (is_known_invalid/1) that invalidateblock and P2P
%% verdicts write for the block and every descendant.
failed_block_or_parent(#block_header{prev_hash = PrevHash} = Header) ->
    case is_known_invalid(beamchain_serialize:block_hash(Header)) of
        true -> {error, duplicate_invalid};
        false ->
            case is_known_invalid(PrevHash) of
                true -> {error, invalid_prevblk};
                false -> ok
            end
    end.

do_submit_block_unfailed(#block{header = Header} = Block, MinPowChecked,
                         #state{tip_hash = TipHash, tip_height = TipHeight,
                                params = Params} = State) ->
    PrevHash = Header#block_header.prev_hash,
    %% G8 (W97): min_pow_checked gate.
    %% Mirror Core validation.cpp:4229-4232: if !min_pow_checked, reject with
    %% too-little-chainwork unless the new block's cumulative work meets the
    %% embedded minimum.
    %%
    %% MinPowChecked is now threaded from the CALL SITE, as Core threads it
    %% (see submit_block/2's doc comment).  The unsolicited-peer path passes
    %% false and is unchanged; `submitblock` / `generateblock` pass true,
    %% matching rpc/mining.cpp:1095 and :157, because a locally-authenticated
    %% RPC submission is not what the anti-DoS threshold defends against.
    MinPowResult = case MinPowChecked of
        true  -> ok;
        false -> check_min_pow_chainwork(Header, PrevHash, Params)
    end,
    case MinPowResult of
        ok ->
            %% If parent IS the active tip, take the happy path: validate+
            %% connect (UTXO update, atomic write).
            PrevIsTip = case TipHeight >= 0 of
                true  -> PrevHash =:= TipHash;
                false -> true   %% Genesis or empty chain
            end,
            case PrevIsTip of
                true ->
                    case do_connect_block(Block, State) of
                        {ok, State2} ->
                            %% Active-chain extension always wins; no reorg
                            %% evaluation needed.
                            {ok, active, State2};
                        {error, Reason} ->
                            index_failed_tip_extension(Block, Reason, State),
                            {error, Reason}
                    end;
                false ->
                    %% Side-branch arrival.  Find the parent in either index;
                    %% if not present, the block is a true orphan and we reject.
                    do_side_branch_accept(Block, State)
            end;
        {error, _} = Err ->
            Err
    end.

%% A submitted block extending the active tip failed to connect.  Core
%% (validation.cpp) has already indexed it by then: AcceptBlock (:4298) runs
%% AcceptBlockHeader -> AddToBlockIndex (:4233) and writes the body (:4373)
%% before ConnectTip, and a verdict from CheckBlock/ContextualCheckBlock
%% (:4349) or ConnectBlock (:3043) goes to InvalidBlockFound (:1988), which
%% sets BLOCK_FAILED_VALID unless the result is BLOCK_MUTATED.  So keep the
%% block as a failed side-branch entry: getchaintips lists it `invalid`, and a
%% resubmit answers duplicate-invalid (failed_block_or_parent/1).
%%
%% Only a verdict about the block body (beamchain_block_sync's allow-list)
%% does this.  A header verdict leaves no entry, as in Core, where
%% CheckBlockHeader / ContextualCheckBlockHeader fail in AcceptBlockHeader
%% before AddToBlockIndex (:4224).  A mutated body, a missing parent, or a
%% local fault is not a verdict and marks nothing.
index_failed_tip_extension(#block{header = Header} = Block, Reason,
                           #state{tip_height = TipHeight} = State) ->
    case is_body_verdict(Reason) of
        false ->
            ok;
        true ->
            BlockHash = beamchain_serialize:block_hash(Header),
            case build_prev_index(State) of
                {ok, PrevIndex} ->
                    PrevCWInt = binary:decode_unsigned(
                                  maps:get(chainwork, PrevIndex, <<0:256>>),
                                  big),
                    BlockWork = beamchain_pow:compute_work(
                                  Header#block_header.bits),
                    NewCW = encode_chainwork(PrevCWInt + BlockWork),
                    case persist_side_branch_block(Block, BlockHash,
                                                   TipHeight + 1, NewCW) of
                        ok ->
                            do_invalid_block_found(BlockHash);
                        Err ->
                            logger:warning("chainstate: could not index "
                                           "rejected block ~s: ~p",
                                           [hash_hex(BlockHash), Err]),
                            ok
                    end;
                not_found ->
                    ok
            end
    end.

is_body_verdict({check_block_failed, R}) ->
    is_body_verdict(R);
is_body_verdict(R) ->
    not is_header_verdict(R) andalso
        beamchain_block_sync:is_consensus_verdict(R).

%% CheckBlockHeader (high-hash) and ContextualCheckBlockHeader (bad-diffbits,
%% time-too-old, time-timewarp-attack) verdicts.
is_header_verdict(R) ->
    lists:member(R, [high_hash, bad_diffbits, time_too_old,
                     time_timewarp_attack]).

%% Header-only acceptance, mirroring Bitcoin Core AcceptBlockHeader
%% (validation.cpp).  Used by the submitheader RPC.  No body, no UTXO
%% mutation — just PoW + contextual header validation against the parent's
%% index entry, then a header-only block-index insert (status=1, BLOCK_VALID
%% _HEADER).  Every step reuses an existing function used by the production
%% header-first (beamchain_header_sync) and submitblock side-branch paths.
%%
%% Order of checks matches Core ProcessNewBlockHeaders + AcceptBlockHeader:
%%   1. idempotency  — header already in the index  -> {ok, accepted}
%%   2. parent known — LookupBlockIndex(hashPrevBlock); missing -> unknown_prev
%%   3. CheckBlockHeader  (context-free PoW + bits-in-powlimit)
%%   4. ContextualCheckBlockHeader (difficulty match, MTP, BIP94, versions)
%%   5. AddToBlockIndex   (header-only store via store_block_index/5)
do_submit_header(#block_header{prev_hash = PrevHash} = Header,
                 #state{params = Params, tip_height = TipHeight,
                         tip_hash = TipHash}) ->
    BlockHash = beamchain_serialize:block_hash(Header),
    %% (0) Core AcceptBlockHeader: duplicate-invalid / bad-prevblk for a
    %% failed block or a child of one.
    case failed_block_or_parent(Header) of
        ok -> do_submit_header_unfailed(Header, BlockHash, PrevHash, Params,
                                        {TipHeight, TipHash});
        {error, _} = Failed -> Failed
    end.

do_submit_header_unfailed(Header, BlockHash, PrevHash, Params, Tip) ->
    %% (1) Idempotency.  Core's AcceptBlockHeader returns the existing index
    %% entry (success) when the header is already known.  Any index hit
    %% (active or side-branch, header-only or with body) counts as known.
    case lookup_block_index_anywhere(BlockHash) of
        {ok, _Existing} ->
            {ok, accepted};
        not_found ->
            %% (2) Parent must be in the block index (Core LookupBlockIndex).
            case lookup_block_index_anywhere(PrevHash) of
                not_found ->
                    {error, unknown_prev};
                {ok, ParentEntry} ->
                    do_accept_new_header(Header, BlockHash, ParentEntry, Params,
                                         Tip)
            end
    end.

%% Validate a not-yet-known header whose parent IS in the index, then store
%% it header-only.  Same validators + same store as the side-branch path
%% (do_side_branch_accept_with_parent) and beamchain_header_sync.
do_accept_new_header(Header, BlockHash, ParentEntry, Params, Tip) ->
    %% (3) Context-free header check: proof-of-work + bits within pow_limit.
    %% Core CheckBlockHeader (validation.cpp), fCheckPOW=true.
    case beamchain_validation:check_block_header(Header, Params) of
        {error, Reason} ->
            {error, Reason};
        ok ->
            ParentHeight = maps:get(height, ParentEntry),
            ParentCW = maps:get(chainwork, ParentEntry, <<0:256>>),
            ParentIndex = ParentEntry#{height => ParentHeight,
                                       chainwork => ParentCW},
            %% (4) Contextual header check against the parent's index entry.
            %% Core ContextualCheckBlockHeader: expected difficulty, timestamp
            %% > MTP, BIP94 timewarp, BIP34/66/65 version gates.  Exactly the
            %% predicate the submitblock side-branch path runs.
            case beamchain_validation:contextual_check_block_header(
                   Header, ParentIndex, Params) of
                {error, Reason} ->
                    {error, Reason};
                ok ->
                    Height = ParentHeight + 1,
                    ParentCWInt = binary:decode_unsigned(ParentCW, big),
                    BlockWork = beamchain_pow:compute_work(
                                  Header#block_header.bits),
                    NewCW = encode_chainwork(ParentCWInt + BlockWork),
                    %% (5) AddToBlockIndex — header-only entry.  Status 1 =
                    %% BLOCK_VALID_HEADER (no HAVE_DATA), identical to what
                    %% beamchain_header_sync writes for a synced header.
                    ok = store_header_only(Height, BlockHash, Header, NewCW,
                                           Tip),
                    {ok, accepted}
            end
    end.

%% Core AcceptBlockHeader adds a hash-keyed index entry and never touches
%% the active chain.  A height slot at or below the tip IS the active chain
%% here (getblockhash, connect, undo read it), so a fork header for such a
%% height goes to the hash-keyed side-branch index only; writing the slot
%% would replace the active block there with a header-only fork block.
%% Above the tip the slots are the header chain, so the header goes there
%% (any header it displaces is kept, beamchain_db:displaced_entry_ops/5).
%%
%% The one exception is the active tip's own header.  A node whose tip came
%% from a snapshot import without ancestry (beamchain import-utxo on an
%% assumeutxo entry with no base_header) has NO index row for the tip, and
%% Core always has one for the active tip: the header is the tip itself, not
%% a fork, so it fills the empty slot (getblockhash(tip) answers).  A
%% different header at the tip's height still goes hash-keyed only.
store_header_only(Height, BlockHash, Header, CW, {TipHeight, BlockHash})
  when Height =:= TipHeight ->
    beamchain_db:store_block_index(Height, BlockHash, Header, CW, 1);
store_header_only(Height, BlockHash, Header, CW, {TipHeight, _TipHash})
  when is_integer(TipHeight), Height =< TipHeight ->
    beamchain_db:store_side_branch_index(
      BlockHash, #{height => Height, header => Header, chainwork => CW,
                   status => 1, n_tx => 0});
store_header_only(Height, BlockHash, Header, CW, _Tip) ->
    beamchain_db:store_block_index(Height, BlockHash, Header, CW, 1).

%% G8 outer wrapper: look up the parent chainwork from the DB and delegate
%% to the pure inner predicate.
%%
%% If the parent is not yet in the index (true orphan), we skip the check and
%% let the subsequent bad_prevblk rejection handle it — there is nothing to
%% accumulate work against.
check_min_pow_chainwork(Header, PrevHash, Params) ->
    MinChainwork = maps:get(min_chainwork, Params, <<0:256>>),
    MinCWInt = binary:decode_unsigned(MinChainwork, big),
    case MinCWInt of
        0 ->
            %% No minimum configured (regtest / fresh testnet) — always passes.
            ok;
        _ ->
            ParentCWInt = case lookup_block_index_anywhere(PrevHash) of
                {ok, PE} ->
                    binary:decode_unsigned(
                        maps:get(chainwork, PE, <<0:256>>), big);
                not_found ->
                    %% True orphan — skip the check; bad_prevblk fires later.
                    undefined
            end,
            case ParentCWInt of
                undefined -> ok;
                _         -> check_min_pow_work_int(
                                 ParentCWInt,
                                 Header#block_header.bits,
                                 MinCWInt)
            end
    end.

%% G8 pure inner predicate (exported for EUnit).
%%
%% Given the parent's accumulated chainwork (ParentCWInt), the new block's
%% nBits, and the network-minimum chainwork (MinCWInt), returns ok when the
%% new block's cumulative work meets the minimum, or {error, too_little_chainwork}
%% otherwise.
%%
%% Mirrors Core validation.cpp:4229-4232 ("too-little-chainwork").
-spec check_min_pow_work_int(non_neg_integer(), non_neg_integer(), non_neg_integer()) ->
    ok | {error, too_little_chainwork}.
check_min_pow_work_int(ParentCWInt, Bits, MinCWInt) ->
    BlockWork = beamchain_pow:compute_work(Bits),
    NewCWInt = ParentCWInt + BlockWork,
    case NewCWInt >= MinCWInt of
        true  -> ok;
        false ->
            logger:debug("chainstate: reject header — too-little-chainwork "
                         "(work=~B min=~B)", [NewCWInt, MinCWInt]),
            {error, too_little_chainwork}
    end.

%% Accept a block whose parent is in the block index but is NOT the
%% active tip.  Stores the block + side-branch index entry, then
%% evaluates whether the new chain has strictly more work than the
%% active chain — if yes, dispatches to do_reorganize to flip the tip.
do_side_branch_accept(#block{header = Header} = Block, State) ->
    PrevHash = Header#block_header.prev_hash,
    case lookup_block_index_anywhere(PrevHash) of
        {ok, ParentEntry} ->
            do_side_branch_accept_with_parent(Block, ParentEntry, State);
        not_found ->
            %% Parent is unknown — true orphan.  bad_prevblk maps to
            %% Core's AcceptBlockHeader token "prev-blk-not-found"
            %% (validation.cpp:4217) in beamchain_rpc:bip22_result/1.
            {error, bad_prevblk}
    end.

do_side_branch_accept_with_parent(#block{header = Header} = Block,
                                   ParentEntry, State) ->
    case failed_block_or_parent(Header) of
        ok ->
            do_side_branch_accept_unfailed(Block, ParentEntry, State);
        {error, _} = Failed ->
            Failed
    end.

do_side_branch_accept_unfailed(#block{header = Header} = Block,
                               ParentEntry,
                               #state{params = Params} = State) ->
    BlockHash = beamchain_serialize:block_hash(Header),
    %% Idempotency: skip ONLY when the block's BODY is already stored
    %% (BLOCK_HAVE_DATA) — i.e. it was actually connected/activated.
    %% Mirrors Core's AlreadyHaveBlock (validation.cpp), which gates on
    %% BLOCK_HAVE_DATA, NOT header presence.  Header-first P2P sync
    %% pre-populates the active height-keyed index with the HEADERS of a
    %% heavier competing chain (status=BLOCK_VALID_HEADER, body absent)
    %% BEFORE its bodies arrive over P2P; the old header-presence check
    %% (any index hit) then short-circuited every fork block to
    %% {ok, side_branch} and never reached maybe_reorg_to_side_branch's
    %% work comparison, so a P2P-delivered heavier chain whose headers
    %% were already synced could never flip the tip (the reorg-drop
    %% blocker).  Checking HAVE_DATA lets the body-arrival run the reorg
    %% evaluation while still being idempotent for genuinely-connected
    %% blocks.
    %% Core AcceptBlock (validation.cpp:4318,4335) returns early for
    %% fAlreadyHave without setting new_block, and submitblock then answers
    %% "duplicate" (rpc/mining.cpp:1097-1099).  A side-branch body stored
    %% earlier counts too: Core gave it BLOCK_HAVE_DATA when it stored it.
    %% beamchain keeps such bodies at status VALID_TREE (no HAVE_DATA), so
    %% that path still runs the work comparison below and only an outcome
    %% that leaves the tip alone is reported as duplicate.
    case block_already_has_body(BlockHash) of
        true ->
            %% Body already stored + connected — genuinely a no-op.
            {ok, duplicate, State};
        false ->
            %% A side-branch entry can be header-only (a header displaced
            %% from its height slot, beamchain_db:displaced_entry_ops/5);
            %% only a stored body makes this submit a duplicate (Core
            %% AcceptBlock: fAlreadyHave = nStatus & BLOCK_HAVE_DATA).
            StoredBefore = beamchain_db:get_side_branch_index(BlockHash)
                               =/= not_found
                           andalso beamchain_db:has_block(BlockHash) =:= true,
            ParentHeight = maps:get(height, ParentEntry),
            Height = ParentHeight + 1,
            ParentCW = maps:get(chainwork, ParentEntry, <<0:256>>),
            ParentCWInt = binary:decode_unsigned(ParentCW, big),
            BlockWork = beamchain_pow:compute_work(Header#block_header.bits),
            NewCWInt = ParentCWInt + BlockWork,
            NewCW = encode_chainwork(NewCWInt),

            %% Contextual header check against the parent — same
            %% predicate the active-chain path runs in
            %% do_connect_block_inner via beamchain_validation:connect_block,
            %% but applied here without UTXO mutation since we are not
            %% (yet) connecting on the active chain.
            ParentIndex = ParentEntry#{height => ParentHeight,
                                       chainwork => ParentCW},
            case beamchain_validation:contextual_check_block_header(
                   Header, ParentIndex, Params) of
                ok ->
                    %% BIP-141 witness commitment / malleation gate.
                    %% check_block (run by beamchain_miner:do_submit_block
                    %% before this) covers PoW/merkle/sigops/weight but NOT
                    %% the witness commitment, which lives in
                    %% contextual_check_block — and the side-branch store
                    %% path never runs contextual_check_block. Core's
                    %% CheckBlock (via IsBlockMutated on submitblock) rejects
                    %% a corrupted witness commitment before storing ANY
                    %% block, including a non-tip-extending sibling, so run
                    %% the same gate here before persisting. Reuses the
                    %% validator contextual_check_block uses on the connect
                    %% path — no second engine.
                    %% See CORE-PARITY-AUDIT/submitblock-path-differential-2026-07-11.md.
                    case beamchain_validation:check_witness_malleation(
                           Block, Height, Params) of
                        ok ->
                            case persist_side_branch_block(
                                   Block, BlockHash, Height, NewCW) of
                                ok ->
                                    case maybe_reorg_to_side_branch(
                                           BlockHash, NewCWInt, State) of
                                        {ok, side_branch, State2}
                                          when StoredBefore ->
                                            {ok, duplicate, State2};
                                        Other ->
                                            Other
                                    end;
                                {error, _} = Err ->
                                    Err
                            end;
                        {error, Reason} ->
                            {error, Reason}
                    end;
                {error, Reason} ->
                    {error, Reason}
            end
    end.

%% Look up a block index entry by hash, checking the active-chain
%% (height-keyed) index first, then the side-branch (hash-keyed)
%% index.  Returns {ok, EntryWithHeight} or not_found.
lookup_block_index_anywhere(Hash) ->
    case beamchain_db:get_block_index_by_hash(Hash) of
        {ok, Entry} ->
            {ok, Entry};
        not_found ->
            case beamchain_db:get_side_branch_index(Hash) of
                {ok, Entry} -> {ok, Entry};
                not_found   -> not_found
            end
    end.

%% True only when the block's BODY is already stored (BLOCK_HAVE_DATA set),
%% as opposed to merely having its HEADER in some index.  Header-first sync
%% writes headers with status=BLOCK_VALID_HEADER (no HAVE_DATA); a connected
%% block carries BLOCK_VALID_SCRIPTS|HAVE_DATA|HAVE_UNDO.  Gating idempotency
%% on the body (Core AlreadyHaveBlock, validation.cpp) lets a body arriving
%% for an already-known header still run the work comparison + reorg.
block_already_has_body(Hash) ->
    case lookup_block_index_anywhere(Hash) of
        {ok, Entry} ->
            (maps:get(status, Entry, 0) band ?BLOCK_HAVE_DATA) =/= 0;
        not_found ->
            false
    end.

%% Pad/encode a chainwork bignum to a 32-byte big-endian binary,
%% matching the on-disk format used by store_block_index.
encode_chainwork(0) ->
    <<0:256>>;
encode_chainwork(N) when is_integer(N), N > 0 ->
    Bin = binary:encode_unsigned(N, big),
    case byte_size(Bin) < 32 of
        true  -> <<0:((32 - byte_size(Bin)) * 8), Bin/binary>>;
        false -> Bin
    end.

%% Persist a side-branch block: store the block body (hash-keyed in
%% cf_blocks; idempotent) and a side-branch index entry (hash-keyed in
%% meta CF under "sbidx:" prefix).  No UTXO mutation — that happens
%% only if/when the block is later activated via reorg.
persist_side_branch_block(Block, BlockHash, Height, Chainwork) ->
    case beamchain_db:store_block(Block, Height) of
        ok ->
            Entry = #{
                height    => Height,
                header    => Block#block.header,
                chainwork => Chainwork,
                %% VALID_TREE only: header is well-formed and contextual
                %% header checks passed, but transactions have not been
                %% connect-validated against UTXOs yet.  Promotion to
                %% VALID_SCRIPTS + HAVE_DATA + HAVE_UNDO happens when
                %% the block is activated via reorg.
                status    => 2,
                n_tx      => length(Block#block.transactions)
            },
            beamchain_db:store_side_branch_index(BlockHash, Entry);
        Error ->
            Error
    end.

%% After persisting a side-branch block, evaluate whether the new
%% chain has strictly more work than the active tip.  If yes, build
%% the chain from fork→tip and dispatch to do_reorganize.  If no,
%% return side_branch (BIP-22 "inconclusive").
maybe_reorg_to_side_branch(NewTipHash, NewChainWork,
                           #state{tip_hash = ActiveTipHash} = State) ->
    ActiveCWInt = active_tip_chainwork(ActiveTipHash),
    case NewChainWork > ActiveCWInt of
        true ->
            %% Heavier chain — promote.
            logger:info("chainstate: side-branch ~s overtook active "
                        "tip ~s (new_cw=~B active_cw=~B); reorging",
                        [hash_hex(NewTipHash), hash_hex(ActiveTipHash),
                         NewChainWork, ActiveCWInt]),
            do_promote_side_branch(NewTipHash, State);
        false ->
            %% Stored as side-branch; tip unchanged.
            {ok, side_branch, State}
    end.

active_tip_chainwork(undefined) ->
    0;
active_tip_chainwork(TipHash) ->
    case beamchain_db:get_block_index_by_hash(TipHash) of
        {ok, #{chainwork := CW}} ->
            binary:decode_unsigned(CW, big);
        not_found ->
            0
    end.

%% Walk back from NewTipHash collecting blocks (loaded from cf_blocks)
%% until we hit the active chain.  Then call do_reorganize/2 with the
%% list of blocks in fork→tip order.  After the reorg, the new
%% active-chain entries have been persisted via direct_atomic_connect_writes
%% (in do_connect_block_inner), so the side-branch index entries for
%% the now-active blocks are stale and should be removed.
do_promote_side_branch(NewTipHash, State) ->
    case build_side_branch_chain_to_active(NewTipHash, State#state.tip_hash,
                                           State#state.tip_height) of
        {ok, []} ->
            %% Already on the active chain.  Shouldn't happen given
            %% the chainwork comparison above, but defend anyway.
            {ok, side_branch, State};
        {ok, NewBlocks} ->
            KnownBad = known_invalid_hashes(NewBlocks),
            case do_reorganize(NewBlocks, State) of
                {ok, State2, DisconnectedTxs} ->
                    %% The promoted blocks now have entries in the
                    %% active-chain block_index (written by
                    %% do_connect_block_inner during the reorg), so
                    %% their side-branch index entries are stale.
                    lists:foreach(
                      fun(#block{header = Hdr}) ->
                          H = beamchain_serialize:block_hash(Hdr),
                          beamchain_db:delete_side_branch_index(H)
                      end, NewBlocks),
                    %% Pattern B (mempool refill on reorg, Core
                    %% MaybeUpdateMempoolForReorg parity): thread the
                    %% non-coinbase txs of the disconnected blocks back
                    %% to the caller of submit_block/1 so the caller
                    %% (running in a different process) can re-feed
                    %% them to mempool.  Performing the mempool
                    %% gen_server:call from inside the chainstate
                    %% gen_server would deadlock — beamchain_mempool
                    %% calls back into chainstate (get_tip / get_mtp /
                    %% get_utxo) during accept_to_memory_pool.  See
                    %% CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md
                    %% Pattern B1 closure for beamchain.
                    {ok, {reorg, DisconnectedTxs}, State2};
                {error, Reason, RolledBackState} ->
                    %% Reorg failed — atomicity rollback already
                    %% restored ETS to pre-reorg state; on-disk state
                    %% is the pre-reorg baseline thanks to the
                    %% pre-flush. Side-branch storage still holds the
                    %% candidate block, so a future call may retry.
                    logger:warning("chainstate: side-branch reorg "
                                   "failed: ~p (rolled back)", [Reason]),
                    NewlyBad = known_invalid_hashes(NewBlocks) -- KnownBad,
                    activate_after_failed_reorg(
                      {reorg_failed,
                       failed_connect_reason(Reason, NewlyBad, NewTipHash)},
                      NewlyBad,
                      RolledBackState);
                {error, Reason} ->
                    %% Defensive: legacy error path (e.g. from the
                    %% MAX_REORG_DEPTH guard before any state mutation).
                    logger:warning("chainstate: side-branch reorg "
                                   "failed: ~p", [Reason]),
                    {error, {reorg_failed, Reason}}
            end;
        {error, Reason} ->
            logger:warning("chainstate: side-branch chain-walk "
                           "failed: ~p", [Reason]),
            {error, {reorg_walk_failed, Reason}}
    end.

%% Core ActivateBestChain (validation.cpp:3418-3442): when
%% ActivateBestChainStep reports fInvalidFound, pindexMostWork is cleared and
%% the next pass asks FindMostWorkChain (:3161-3216) again, which returns the
%% most-work candidate with no BLOCK_FAILED_VALID block on its path.  When the
%% failed branch's valid prefix has more work than the old tip, that is the
%% prefix.  Core never leaves it: ActivateBestChainStep returns after the first
%% connect that beats the old tip (:3302-3306), and a failing ConnectTip only
%% marks the block (InvalidBlockFound :3090, InvalidChainFound :3284-3291).
%% beamchain's reorg is atomic and has rolled back to the old tip, so promoting
%% the best remaining candidate reaches the same chain.
%%
%% Only when this reorg marked a block invalid (NewlyBad).  A system error
%% marks nothing and Core returns false without another pass (:3292-3298,
%% :3433-3436); each retry marks a new block, so the recursion ends.  The
%% submit still answers the original error.
activate_after_failed_reorg(Err, [], State) ->
    {error, Err, State};
activate_after_failed_reorg(Err, _NewlyBad, State) ->
    case best_candidate(side_branch_entries(), State) of
        none ->
            {error, Err, State};
        Best ->
            case do_promote_side_branch(Best, State) of
                {ok, {reorg, DisconnectedTxs}, State2} ->
                    {error, Err, DisconnectedTxs, State2};
                {error, _, DisconnectedTxs, State2} ->
                    {error, Err, DisconnectedTxs, State2};
                {ok, _, State2} ->
                    {error, Err, State2};
                {error, _, State2} ->
                    {error, Err, State2};
                {error, _} ->
                    {error, Err, State}
            end
    end.

%% Which block's ConnectBlock produced a failed reorg's verdict.  Core's
%% submitblock (rpc/mining.cpp submitblock_StateCatcher) answers the reject
%% reason only when BlockChecked fired for the SUBMITTED block; a verdict on
%% one of its ancestors during ActivateBestChain (validation.cpp ConnectTip
%% :3038-3039) never reaches the catcher, so the submitted block answers
%% "inconclusive".  NewlyBad is fork->tip ordered and starts with the block
%% whose connect failed (rollback_failed_reorg/4 marks it, then
%% do_invalid_block_found marks its descendants), so a head other than the
%% branch tip means an ancestor failed.  An empty NewlyBad (not a verdict:
%% nothing was marked) keeps the reason unchanged.
failed_connect_reason({reorg_connect_failed, ConnErr}, [Failed | _], TipHash)
  when Failed =/= TipHash ->
    {ancestor_connect_failed, Failed, ConnErr};
failed_connect_reason(Reason, _NewlyBad, _TipHash) ->
    Reason.

known_invalid_hashes(Blocks) ->
    [H || #block{header = Hdr} <- Blocks,
          is_known_invalid(H = beamchain_serialize:block_hash(Hdr))].

%% Walk from NewTipHash back through side-branch / active entries
%% until we find a hash that's on the active chain (i.e. its hash
%% matches the active block_index entry at its height).  Returns the
%% blocks in fork→tip order, loaded from cf_blocks.
build_side_branch_chain_to_active(StartHash, ConnTipHash, ConnTipHeight) ->
    build_side_branch_chain_to_active(StartHash, ConnTipHash, ConnTipHeight, []).

build_side_branch_chain_to_active(Hash, ConnTipHash, ConnTipHeight, Acc) ->
    case beamchain_db:get_block(Hash) of
        {ok, Block} ->
            PrevHash = (Block#block.header)#block_header.prev_hash,
            %% Fork point = the first ancestor on the CONNECTED chain.  We must
            %% navigate the connected chain (reachable from the chainstate tip
            %% via block bodies), NOT the height-keyed active block index:
            %% header-first sync overwrites that index with a heavier
            %% not-yet-connected competing chain BEFORE the chainstate switches,
            %% so is_on_active_chain/1 (which reads it) would report the
            %% unconnected fork itself as "active" and stop the walk at a bogus
            %% fork point (the reorg_walk_failed / ForkPointNotInIndex bug).
            case is_on_connected_chain_at(PrevHash, ConnTipHash,
                                          ConnTipHeight) of
                true ->
                    %% Found fork point — PrevHash is the last common
                    %% ancestor.  Acc was prepended on each recursion
                    %% (recursion proceeds tip → fork), so prepending
                    %% Block one more time and returning Acc directly
                    %% yields fork→tip order, which is what
                    %% do_reorganize/2 expects (it reads
                    %% NewBlocks[0]'s prev_hash as the fork point).
                    {ok, [Block | Acc]};
                false ->
                    case lookup_block_index_anywhere(PrevHash) of
                        {ok, _} ->
                            build_side_branch_chain_to_active(
                              PrevHash, ConnTipHash, ConnTipHeight,
                              [Block | Acc]);
                        not_found ->
                            %% Broken chain — parent gone.
                            {error, {broken_chain, PrevHash}}
                    end
            end;
        not_found ->
            {error, {block_data_missing, Hash}}
    end.

%% True iff Hash is on the CONNECTED chain — reachable from the chainstate tip
%% ConnTipHash by walking block bodies' prev_hash (bounded by MAX_REORG_DEPTH).
%% Block bodies (get_block, hash-keyed in CF_BLOCKS) are never overwritten by
%% header acceptance, so unlike is_on_active_chain/1 (height-keyed active
%% index) this stays correct after header-first sync has repointed the active
%% header chain at a heavier not-yet-connected competing chain.  Genesis is
%% recognised as the prev_hash of the deepest walkable connected block (its
%% body may be absent from CF_BLOCKS) and via the all-zero pre-genesis sentinel.
is_on_connected_chain(<<0:256>>, _ConnTipHash) ->
    true;
is_on_connected_chain(Hash, ConnTipHash) ->
    %% Reorg-cap SITE A. The walk is bounded ONLY when pruning (see
    %% reorg_depth_limit/0): on an archive node it must reach the true fork
    %% point at ANY depth, otherwise a >?MAX_REORG_DEPTH-deep fork point is
    %% mis-classified as "not on the connected chain" and the side-branch
    %% builder walks past it (into genesis / the wrong fork point), which is
    %% exactly why gating only do_reorganize/2 was necessary-but-not-sufficient.
    Limit = case reorg_depth_limit() of
                infinity -> infinity;
                N        -> N + 1   %% preserve the historical +1 pruned bound
            end,
    walk_connected_chain(ConnTipHash, Hash, 0, Limit).

%% Same answer as is_on_connected_chain/2, bounded by the target's height:
%% the connected block at height H is exactly ConnTipHeight - H body hops
%% below the tip, so a target above the tip is answered without a walk and
%% any other target with at most that many hops.  The unbounded walk ran to
%% GENESIS for every off-chain hash on an archive node -- once per block of
%% the branch being promoted (reconsiderblock / side-branch reorg cost
%% O(branch x chain height)).
is_on_connected_chain_at(<<0:256>>, _ConnTipHash, _ConnTipHeight) ->
    true;
is_on_connected_chain_at(Hash, ConnTipHash, ConnTipHeight)
  when is_integer(ConnTipHeight) ->
    case lookup_block_index_anywhere(Hash) of
        {ok, #{height := H}} when is_integer(H), H > ConnTipHeight ->
            false;
        {ok, #{height := H}} when is_integer(H) ->
            Bound = ConnTipHeight - H,
            Limit = case reorg_depth_limit() of
                        infinity -> Bound;
                        N        -> min(Bound, N + 1)
                    end,
            walk_connected_chain(ConnTipHash, Hash, 0, Limit);
        _ ->
            is_on_connected_chain(Hash, ConnTipHash)
    end;
is_on_connected_chain_at(Hash, ConnTipHash, _) ->
    is_on_connected_chain(Hash, ConnTipHash).

walk_connected_chain(_Cur, _Target, Depth, Limit)
  when is_integer(Limit), Depth > Limit ->
    false;
walk_connected_chain(Cur, Target, _Depth, _Limit) when Cur =:= Target ->
    true;
walk_connected_chain(Cur, Target, Depth, Limit) ->
    case beamchain_db:get_block(Cur) of
        {ok, Block} ->
            Prev = (Block#block.header)#block_header.prev_hash,
            %% Catch genesis here: the deepest connected block's prev is the
            %% genesis hash, whose body may be absent from CF_BLOCKS (so the
            %% next get_block would fail) — recognise it as on-chain.
            if Prev =:= Target -> true;
               true -> walk_connected_chain(Prev, Target, Depth + 1, Limit)
            end;
        not_found ->
            false
    end.

%% A hash is on the active chain iff the height-indexed entry for its
%% recorded height has the same hash.  Genesis-parent (32 bytes of
%% zero) is treated as "on active chain" — it represents the fork
%% point at genesis when a side-branch shares only the genesis block
%% with the active chain.
is_on_active_chain(<<0:256>>) ->
    true;
is_on_active_chain(Hash) ->
    case beamchain_db:get_block_index_by_hash(Hash) of
        {ok, #{height := H}} ->
            case beamchain_db:get_block_index(H) of
                {ok, #{hash := ActiveHash}} -> ActiveHash =:= Hash;
                _ -> false
            end;
        _ ->
            false
    end.

%%% ===================================================================
%%% Internal: disconnect block
%%% ===================================================================

do_disconnect_block(#state{tip_hash = undefined}) ->
    {error, no_tip};
do_disconnect_block(#state{tip_hash = TipHash, tip_height = TipHeight,
                            params = Params,
                            reorg_in_progress = ReorgInProgress,
                            pending_undo_deletes = PendingUndo} = State) ->
    %% Get the tip block from DB
    case beamchain_db:get_block(TipHash) of
        {ok, Block} ->
            %% Call validation to reverse the block's UTXO changes.
            %% Validation now returns {ok, BlockHash} and does NOT touch
            %% chain_tip / undo data on disk — those are batched into
            %% the next flush via pending_undo_deletes (Pattern D
            %% atomicity hardening).
            case beamchain_validation:disconnect_block(Block, TipHeight, Params) of
                {ok, DiscHash} ->
                    %% Move tip back to previous block
                    PrevHash = Block#block.header#block_header.prev_hash,
                    PrevHeight = TipHeight - 1,

                    %% Update MTP: drop newest, restore oldest if possible
                    NewMTP = update_mtp_disconnect(PrevHeight,
                                                    State#state.mtp_timestamps),

                    publish_mtp(PrevHash, NewMTP),
                    ets:insert(?CHAIN_META, {tip, PrevHash, PrevHeight}),

                    %% ZMQ notification for block disconnect
                    beamchain_zmq:notify_block(Block, disconnect),

                    %% Wake the wait-family RPCs on this tip change (the
                    %% reorg disconnect-to-fork half, also invalidateblock).
                    %% A disconnect changes the tip hash, so a waitfornewblock
                    %% / waitforblock waiter must re-evaluate.  Best-effort.
                    beamchain_tip_notifier:notify(),

                    %% BIP-157/158: roll back the filter index entry for
                    %% the disconnected block.  Best-effort, default-off.
                    _ = (catch beamchain_blockfilter_index:remove_block(
                            TipHash, TipHeight)),

                    %% coinstatsindex: roll back the disconnected tip block
                    %% (Core CustomRemove + RevertBlock). Best-effort,
                    %% default-off. The index copies the disconnected
                    %% block's DBVal to its hash index (so a later query by
                    %% the now-orphan hash still resolves) and rolls its tip
                    %% back to TipHeight-1, whose stored DBVal is already the
                    %% correct rolled-back state. No undo data needed here.
                    _ = (catch beamchain_coinstatsindex:remove_block(
                            TipHash, TipHeight)),

                    %% txospenderindex: roll back the disconnected block by
                    %% RE-DERIVING its spend keys from its OWN inputs and
                    %% erasing them (Core CustomRemove(BuildSpenderPositions)).
                    %% Best-effort, default-off. This is the SAME canonical
                    %% disconnect site the LIVE reorg path
                    %% (do_reorganize_atomic -> disconnect_to ->
                    %% do_disconnect_block) and invalidateblock both reuse,
                    %% disconnect-before-connect, so the index follows the
                    %% active chain across every reorg. We pass the full Block
                    %% (already loaded above) so the index can re-derive the
                    %% keys without undo data.
                    _ = (catch beamchain_txospenderindex:remove_block(
                            Block, TipHeight)),

                    %% Wallet UTXO ledger: reverse this block's credits so the
                    %% ledger does not over-count coins that no longer exist on
                    %% the active chain after a reorg.  Best-effort, symmetric
                    %% to the scan_block_for_wallet credit on connect.
                    _ = (catch beamchain_wallet:unscan_block_for_wallet(
                            Block, TipHeight)),

                    State2 = State#state{
                        tip_hash = PrevHash,
                        tip_height = PrevHeight,
                        mtp_timestamps = NewMTP,
                        pending_undo_deletes = [DiscHash | PendingUndo]
                    },
                    case ReorgInProgress of
                        true ->
                            %% Defer flush until end of reorg so the
                            %% entire multi-block disconnect+reconnect
                            %% commits atomically (Pattern D).
                            {ok, State2};
                        false ->
                            %% Single-block disconnect: flush now so
                            %% UTXO rollback + tip update + undo delete
                            %% all land in one WriteBatch.
                            State3 = do_flush(State2),
                            {ok, State3}
                    end;
                {error, Reason} ->
                    {error, Reason}
            end;
        not_found ->
            {error, tip_block_not_found}
    end.

%% Remove the newest timestamp from MTP window and try to restore
%% the oldest one that fell off when we connected this block.
update_mtp_disconnect(_NewTipHeight, []) ->
    [];
update_mtp_disconnect(NewTipHeight, Timestamps) ->
    %% Drop the last timestamp (the disconnected block's)
    Trimmed = lists:sublist(Timestamps, length(Timestamps) - 1),
    %% Try to restore the timestamp that was dropped when this block
    %% was originally connected. It would be at height NewTipHeight - 10.
    RestoreHeight = NewTipHeight - 10,
    case RestoreHeight >= 0 of
        true ->
            case beamchain_db:get_block_index(RestoreHeight) of
                {ok, #{header := Hdr}} ->
                    [Hdr#block_header.timestamp | Trimmed];
                not_found ->
                    Trimmed
            end;
        false ->
            Trimmed
    end.

%%% ===================================================================
%%% Internal: chain reorganization
%%% ===================================================================

%% Reorganize the chain to include NewBlocks.
%% NewBlocks must be ordered from fork_point+1 to new tip.
%%
%% Multi-block atomicity (Pattern D — beamchain audit row in
%% CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md):
%%
%% Pre-fix, each per-block disconnect+connect committed its UTXO + tip
%% + undo-data side effects to RocksDB independently. A crash mid-reorg
%% therefore left the on-disk state in an arbitrary intermediate
%% configuration (fork_point + k disconnected, k+m partially connected,
%% with some `undo` rows already deleted). Restart could not distinguish
%% "we were mid-reorg" from "the chain genuinely wants this configuration".
%%
%% Post-fix, the reorg orchestrator:
%%   1. Pre-flushes the UTXO cache so the on-disk fork-point baseline is
%%      committed before any reorg work begins. This is the snapshot we
%%      can fall back to on validation failure or crash mid-reorg.
%%   2. Captures a small in-memory snapshot of the pre-reorg
%%      tip_hash / tip_height / mtp_timestamps in case validation throws
%%      mid-walk.
%%   3. Sets `reorg_in_progress = true` so per-block disconnects and
%%      connects defer their flush — they accumulate UTXO mutations in
%%      ETS and pending undo-deletes in `pending_undo_deletes` instead
%%      of writing per-block.
%%   4. Walks the disconnect side, then the connect side.
%%   5. On success: commits ONE final atomic flush via `do_flush/1`,
%%      which writes accumulated UTXO dirty/spent + final tip + all
%%      pending undo-deletes in a single RocksDB WriteBatch.
%%   6. On failure: rolls back ETS to the pre-reorg snapshot. Because
%%      step 1 ensured the disk holds the pre-reorg state, wiping the
%%      ETS dirty/fresh/spent tracking and the tainted UTXO_CACHE
%%      entries forces subsequent reads to reload from RocksDB — i.e.
%%      back to the pre-reorg state.
%%
%% Crash semantics:
%%   - Crash before the final flush (step 5) → restart sees the
%%     pre-reorg state on disk (tip + UTXO + undo-data all intact).
%%     The new-tip side-branch blocks remain in `cf_blocks` /
%%     side-branch index from `persist_side_branch_block`; subsequent
%%     `submit_block` / header-sync re-evaluation will re-trigger the
%%     reorg via `maybe_reorg_to_side_branch`.
%%   - Crash during the final flush → RocksDB WriteBatch is itself
%%     atomic, so either every op landed (post-reorg state) or none did
%%     (pre-reorg state).
%%   - Crash after the final flush → post-reorg state. ETS is rebuilt
%%     from disk on next start.
%%
%% MAX_REORG_DEPTH cap (reorg-cap SITES B + C): a reorg deeper than
%% ?MAX_REORG_DEPTH blocks is refused — but ONLY when pruning (see
%% reorg_depth_limit/0). Bitcoin Core has NO reorg-depth cap
%% (validation.cpp ActivateBestChainStep loops to the fork point unbounded;
%% MIN_BLOCKS_TO_KEEP=288 governs PRUNED undo retention only), so an archive
%% node (pruning off = default) follows the most-work valid chain to ANY
%% depth. Refusing a deep reorg on an archive node — which retains every undo
%% record — was a Class-A consensus divergence (beamchain would stay on a
%% lower-work minority chain that Core abandons). A pruned node keeps the cap:
%% reorging past the retained undo window is unreplayable, so ReorgTo returns
%% {reorg_too_deep, _} as controlled protection. SITE B is the connect side;
%% SITE C (the disconnect side) is bounded via count_disconnect_depth below.
do_reorganize([], State) ->
    {ok, State, []};
do_reorganize(NewBlocks, State) ->
    Limit = reorg_depth_limit(),
    ConnDepth = length(NewBlocks),
    if
        is_integer(Limit), ConnDepth > Limit ->
            %% SITE B — pruned node, connect side deeper than the retained
            %% undo window.
            logger:error("chainstate: refusing reorg of ~B blocks (max=~B; "
                         "pruned node — undo beyond the retained window is gone)",
                         [ConnDepth, Limit]),
            {error, {reorg_too_deep, ConnDepth}};
        true ->
            %% The first new block's prev_hash is our fork point
            [FirstBlock | _] = NewBlocks,
            ForkHash = FirstBlock#block.header#block_header.prev_hash,

            %% Walk the active chain from current tip back to ForkHash and count
            %% the disconnect side (bounded only when pruning — see SITE D).
            case count_disconnect_depth(ForkHash, State#state.tip_hash, 0, Limit) of
                {ok, DiscDepth} when is_integer(Limit), DiscDepth > Limit ->
                    %% SITE C — pruned node, disconnect side too deep.
                    logger:error("chainstate: refusing reorg with ~B-block "
                                 "disconnect (max=~B; pruned node)",
                                 [DiscDepth, Limit]),
                    {error, {reorg_too_deep, DiscDepth}};
                {ok, DiscDepth} ->
                    logger:info("chainstate: reorganizing to fork point ~s "
                                "(disconnect=~B, connect=~B; atomic-batch mode)",
                                [hash_hex(ForkHash), DiscDepth, ConnDepth]),
                    do_reorganize_atomic(NewBlocks, DiscDepth, State);
                {error, Reason} ->
                    {error, {reorg_walk_failed, Reason}}
            end
    end.

%% Effective reorg-depth cap. On a PRUNED node the retained undo window is only
%% MIN_BLOCKS_TO_KEEP (?MAX_REORG_DEPTH=288) deep, so reorgs deeper than that
%% cannot be replayed (the undo is gone) and are refused. On an ARCHIVE node
%% (pruning off, the default) every undo record is on disk, so — like Bitcoin
%% Core, which has no reorg-depth cap — we follow the most-work valid chain to
%% ANY depth: `infinity` disables the cap (in Erlang term order every integer <
%% every atom, and every guard site pairs the comparison with an is_integer/1
%% test, so an `infinity` limit never fires). Read live from beamchain_config so
%% the same flag that governs on-disk pruning (prune_enabled/0, used at the
%% block-connect prune trigger) governs the reorg cap — no separate wiring.
reorg_depth_limit() ->
    case beamchain_config:prune_enabled() of
        true  -> ?MAX_REORG_DEPTH;
        false -> infinity
    end.

%% Walk the active chain from CurrentTipHash back until we hit ForkHash,
%% counting steps. Returns {ok, Depth} or {error, Reason}.
%% Reorg-cap SITE D: when pruning (Limit is an integer) the walk short-circuits
%% at Limit+ so a too-deep reorg fails fast and SITE C then refuses it. When
%% archive (Limit = infinity) the walk is UNBOUNDED so it reaches the true fork
%% point and reports the real disconnect depth — otherwise a
%% >?MAX_REORG_DEPTH-deep archive reorg would stop early with a bogus depth.
count_disconnect_depth(ForkHash, ForkHash, Depth, _Limit) ->
    {ok, Depth};
count_disconnect_depth(_ForkHash, _Hash, Depth, Limit)
  when is_integer(Limit), Depth > Limit ->
    {ok, Depth};
count_disconnect_depth(_ForkHash, undefined, _Depth, _Limit) ->
    {error, fork_point_not_found_in_active_chain};
count_disconnect_depth(_ForkHash, <<0:256>>, _Depth, _Limit) ->
    {error, fork_point_not_found_in_active_chain};
count_disconnect_depth(ForkHash, Hash, Depth, Limit) ->
    %% Walk the CONNECTED chain from the chainstate tip via block bodies
    %% (get_block, hash-keyed), NOT the height-keyed active index which
    %% header-first sync may have repointed at the competing chain.  The
    %% ForkHash match (clause 1) fires before we ever get_block the fork point
    %% itself, so a genesis fork point (whose body may be absent) is fine.
    case beamchain_db:get_block(Hash) of
        {ok, Block} ->
            Prev = (Block#block.header)#block_header.prev_hash,
            count_disconnect_depth(ForkHash, Prev, Depth + 1, Limit);
        not_found ->
            {error, {missing_block, Hash}}
    end.

%% Run the multi-block disconnect+reconnect under a single atomic
%% commit. See do_reorganize/2 docstring.
do_reorganize_atomic(NewBlocks, DiscDepth,
                     #state{tip_height = TipHeight} = State) ->
    %% Connecting a block writes its height-keyed index slot, blkidx:
    %% reverse key and cumtx counter straight to RocksDB, not through the
    %% deferred flush. Copy every slot the walk can touch (fork+1 up to the
    %% higher of the old tip and the new branch's tip) so a failed reorg
    %% can put the old chain's entries back (KB-165).
    ForkHeight = TipHeight - DiscDepth,
    LastHeight = max(TipHeight, ForkHeight + length(NewBlocks)),
    case beamchain_db:read_height_slots(ForkHeight + 1, LastHeight) of
        {ok, Slots} ->
            do_reorganize_atomic_snap(NewBlocks, Slots, State);
        {error, ReadErr} ->
            %% Nothing mutated yet; a read failure is a system fault.
            {error, {reorg_snapshot_failed, ReadErr}}
    end.

do_reorganize_atomic_snap(NewBlocks, Slots, State) ->
    %% Snapshot pre-reorg in-memory state for rollback on failure.
    Snapshot = #{
        tip_hash       => State#state.tip_hash,
        tip_height     => State#state.tip_height,
        mtp_timestamps => State#state.mtp_timestamps,
        height_slots   => Slots
    },

    %% Step 1: pre-flush so disk holds a known good fork-point baseline.
    %% If we crash before the final commit, restart sees this state.
    StateFlushed = do_flush(State),
    case beamchain_fatal:is_aborted() of
        true ->
            %% Gate 6 (audit B3): the pre-flush failed and latched the node.
            %% The rollback below assumes disk holds the pre-reorg state; it
            %% does not, so wiping the ETS view would lose unflushed coins
            %% and turn the next valid block into missing_inputs (a verdict
            %% + a ban). Do not start the reorg; nothing has been mutated.
            {error, beamchain_fatal:refusal(), State};
        false ->
            do_reorganize_flushed(NewBlocks, Snapshot, State, StateFlushed)
    end.

do_reorganize_flushed(NewBlocks, Snapshot, State, StateFlushed) ->

    %% Step 2: enter reorg mode — per-block flushes are suppressed.
    StateReorg = StateFlushed#state{reorg_in_progress = true},

    %% Step 3: disconnect blocks from current tip back to fork point.
    [FirstBlock | _] = NewBlocks,
    ForkHash = FirstBlock#block.header#block_header.prev_hash,
    Result =
        try
            case disconnect_to(ForkHash, StateReorg, []) of
                {ok, State2, DisconnectedTxs} ->
                    %% Step 4: connect the new chain (still reorg mode).
                    case connect_blocks(NewBlocks, State2) of
                        {ok, State3} ->
                            %% Step 5: ONE final atomic commit.
                            State4 = State3#state{reorg_in_progress = false},
                            State5 = do_flush(State4),
                            State5a = maybe_check_ibd(State5, false),
                            %% Step 5b: Core ConnectTip -> removeForBlock for
                            %% every connected block, then
                            %% MaybeUpdateMempoolForReorg -- here, inside the
                            %% chainstate call, so the mempool agrees with
                            %% the new tip before any caller sees the reorg.
                            State6 = finish_reorg_mempool(NewBlocks,
                                                          DisconnectedTxs,
                                                          State5a),
                            {ok, State6, DisconnectedTxs};
                        {error, ConnectErr, FailedHash} ->
                            {error, {reorg_connect_failed, ConnectErr},
                             FailedHash}
                    end;
                {error, DiscErr} ->
                    {error, {reorg_disconnect_failed, DiscErr}}
            end
        catch
            Class:Why:Stack ->
                logger:error("chainstate: reorg crashed: ~p:~p~n~p",
                             [Class, Why, Stack]),
                {error, {reorg_exception, {Class, Why}}}
        end,
    case Result of
        {ok, _, _} = Ok ->
            Ok;
        {error, {reorg_connect_failed, ConnErr} = ErrReason, BadHash} ->
            rollback_failed_reorg(ErrReason, Snapshot, State,
                                  {ConnErr, BadHash});
        {error, ErrReason} ->
            rollback_failed_reorg(ErrReason, Snapshot, State, none)
    end.

%% Step 6: rollback on failure. The UTXO set, tip and undo data on disk are
%% still the pre-reorg ones (the pre-flush ran in step 1 and no further
%% commit landed), so wiping the ETS pollution from the partial walk and
%% restoring the tip pointer covers them. The block-index slots the connect
%% side wrote directly are put back from the snapshot.
%%
%% Core ActivateBestChainStep (validation.cpp): when ConnectTip fails with
%% state.IsInvalid(), InvalidChainFound marks the failing block (and through
%% SetBlockFailureFlags its descendants) BLOCK_FAILED_VALID, and the chain
%% goes back to the best valid candidate. A system error (state.IsError())
%% returns false and marks nothing. So only a consensus verdict about the
%% failing block marks it, and only once the restore has landed.
rollback_failed_reorg(ErrReason, Snapshot, State, Failed) ->
    logger:error("chainstate: reorg failed (~p), rolling back to "
                 "pre-reorg snapshot at ~s/~B",
                 [ErrReason,
                  hash_hex(maps:get(tip_hash, Snapshot)),
                  maps:get(tip_height, Snapshot)]),
    RolledBack = rollback_reorg(Snapshot, State),
    case beamchain_db:restore_height_slots(maps:get(height_slots, Snapshot)) of
        ok ->
            case Failed of
                {ConnectErr, FailedHash} ->
                    case beamchain_block_sync:is_consensus_verdict(ConnectErr) of
                        true  -> do_invalid_block_found(FailedHash);
                        false -> ok
                    end;
                none ->
                    ok
            end,
            {error, ErrReason, RolledBack};
        RestoreErr ->
            %% The old chain's index could not be put back: a resource
            %% error, never a verdict. Latch the node instead of running on
            %% an index that no longer names the tip.
            beamchain_fatal:abort_node({reorg_restore_failed, RestoreErr}),
            {error, {reorg_restore_failed, RestoreErr}, RolledBack}
    end.

%% Roll back the in-memory state to the pre-reorg snapshot. The on-disk
%% state still holds the pre-reorg tip + UTXO + undo data because
%% do_reorganize_atomic pre-flushed before mutating; what is left here is
%% the in-memory ETS pollution from the partial reorg walk (UTXO_CACHE
%% entries that were spent/added, dirty/fresh/spent tracking, the
%% in-progress pending_undo_deletes accumulator, and the CHAIN_META tip
%% pointer). The block-index slots are restored by rollback_failed_reorg/4.
rollback_reorg(Snapshot, OriginalState) ->
    %% Wipe ALL ETS UTXO state. UTXO_CACHE may contain entries that
    %% reflect the partial reorg walk (some UTXOs were spent by the
    %% disconnect-then-failed-connect path); rather than try to undo
    %% them surgically, drop the cache entirely. Subsequent reads will
    %% reload from RocksDB which still holds the pre-reorg state.
    ets:delete_all_objects(?UTXO_CACHE),
    reset_offheap_spk_bytes(),
    ets:delete_all_objects(?UTXO_DIRTY),
    ets:delete_all_objects(?UTXO_FRESH),
    ets:delete_all_objects(?UTXO_SPENT),

    %% Restore tip pointer in CHAIN_META.
    SnapTip = maps:get(tip_hash, Snapshot),
    SnapHeight = maps:get(tip_height, Snapshot),
    case SnapTip of
        undefined -> ets:delete(?CHAIN_META, tip);
        _ ->
            publish_mtp(SnapTip, maps:get(mtp_timestamps, Snapshot)),
            ets:insert(?CHAIN_META, {tip, SnapTip, SnapHeight})
    end,

    %% Return a state record matching the snapshot, with reorg flag
    %% cleared and pending_undo_deletes wiped.
    OriginalState#state{
        tip_hash             = SnapTip,
        tip_height           = SnapHeight,
        mtp_timestamps       = maps:get(mtp_timestamps, Snapshot),
        reorg_in_progress    = false,
        pending_undo_deletes = []
    }.

%% Disconnect blocks until tip_hash == TargetHash.
disconnect_to(TargetHash, #state{tip_hash = TargetHash} = State, AccTxs) ->
    {ok, State, AccTxs};
disconnect_to(_TargetHash, #state{tip_height = H} = _State, _AccTxs)
  when H < 0 ->
    {error, fork_point_not_found};
disconnect_to(TargetHash, State, AccTxs) ->
    %% Get the tip block to collect its transactions
    case beamchain_db:get_block(State#state.tip_hash) of
        {ok, Block} ->
            %% Collect non-coinbase txs for mempool re-submission
            NonCbTxs = [Tx || Tx <- Block#block.transactions,
                         not beamchain_validation:is_coinbase_tx(Tx)],
            case do_disconnect_block(State) of
                {ok, State2} ->
                    %% Earliest confirmed first: this block was confirmed
                    %% before every block disconnected so far.
                    disconnect_to(TargetHash, State2, NonCbTxs ++ AccTxs);
                {error, Reason} ->
                    {error, Reason}
            end;
        not_found ->
            {error, tip_block_not_found}
    end.

%%% ===================================================================
%%% Internal: mempool consistency (Core MaybeUpdateMempoolForReorg)
%%% ===================================================================

non_coinbase_txs(#block{transactions = [_Cb | Rest]}) -> Rest;
non_coinbase_txs(_) -> [].

%% Synchronous call into the mempool from inside this gen_server (Core:
%% cs_main -> mempool.cs). Never raises: a missing or wedged mempool must
%% not crash the chainstate (rest_for_one would take sync and peers down).
mempool_call(Fun, Args) ->
    try
        apply(beamchain_mempool, Fun, Args)
    catch
        exit:{noproc, _} -> ok;
        exit:{{nodedown, _}, _} -> ok;
        Class:Reason ->
            logger:warning("chainstate: mempool ~p failed: ~p:~p",
                           [Fun, Class, Reason]),
            ok
    end.

%% Always runs, even with nothing to connect or re-add: Core's
%% MaybeUpdateMempoolForReorg still does removeForReorg, and a disconnected
%% block with no spends can leave a pool tx immature or non-final at tip+1.
mempool_update_for_reorg(ConnectedBlocks, DisconnectedTxs) ->
    mempool_call(update_for_reorg,
                 [[non_coinbase_txs(B) || B <- ConnectedBlocks],
                  DisconnectedTxs]).

%% DisconnectTip + the per-block mempool update (InvalidateBlock shape).
%% Returns {ok, State2, NonCoinbaseTxs} | {error, Reason}.
disconnect_tip_update_mempool(#state{tip_hash = TipHash} = State) ->
    Txs = case TipHash of
        undefined -> [];
        _ ->
            case beamchain_db:get_block(TipHash) of
                {ok, Block} -> non_coinbase_txs(Block);
                not_found -> []
            end
    end,
    case do_disconnect_block(State) of
        {ok, State2} ->
            mempool_update_for_reorg([], Txs),
            {ok, State2, Txs};
        {error, _} = Err ->
            Err
    end.

%% After an atomic reorg: the new blocks' removeForBlock, then the re-accept
%% of the disconnected txs (plus any header-driven rollback still pending,
%% whose txs were confirmed before these), in one mempool call.
finish_reorg_mempool(NewBlocks, DisconnectedTxs, State) ->
    {Pool, State2} = case State#state.disconnect_pool of
        #{txs := P, work := W} ->
            case tip_chainwork(State) > W of
                true -> {P, State#state{disconnect_pool = undefined}};
                false -> {[], State}
            end;
        undefined ->
            {[], State}
    end,
    mempool_update_for_reorg(NewBlocks, Pool ++ DisconnectedTxs),
    State2.

%% A block was connected outside an atomic reorg. If a header-driven
%% rollback is pending: its txs confirmed by this block leave the pool, and
%% once the tip has more work than the tip the rollback started from, the
%% activation step is complete -- offer the rest to the mempool at the new
%% tip (Core MaybeUpdateMempoolForReorg at the end of ActivateBestChainStep).
note_connect_for_disconnect_pool(_ConfirmedTxids,
                                 #state{disconnect_pool = undefined} = State) ->
    State;
note_connect_for_disconnect_pool(ConfirmedTxids,
                                 #state{disconnect_pool = #{txs := Txs,
                                                            work := W}} = State) ->
    Confirmed = sets:from_list(ConfirmedTxids, [{version, 2}]),
    Txs2 = [T || T <- Txs,
                 not sets:is_element(beamchain_serialize:tx_hash(T), Confirmed)],
    case tip_chainwork(State) > W of
        true ->
            mempool_update_for_reorg([], Txs2),
            State#state{disconnect_pool = undefined};
        false ->
            State#state{disconnect_pool = #{txs => Txs2, work => W}}
    end.

%% Connect a list of blocks in order.
%% Each block is re-checked with check_block (context-free: PoW, merkle root,
%% weight, sigops, dup-txid scan) before being applied to the chain, matching
%% the sequence used by do_submit_block and process_pending_block.  This
%% guards against a tampered on-disk block silently re-entering the active
%% chain during a reorg replay.  Mirrors Bitcoin Core's ProcessNewBlock
%% pipeline (validation.cpp CheckBlock → ConnectBlock).
connect_blocks([], State) ->
    {ok, State};
connect_blocks([#block{header = Header} = Block | Rest],
               #state{params = Params} = State) ->
    %% A failure names the block that failed so the caller can mark it.
    case beamchain_validation:check_block(Block, Params) of
        {error, CheckErr} ->
            {error, {check_block_failed, CheckErr},
             beamchain_serialize:block_hash(Header)};
        ok ->
            case do_connect_block(Block, State) of
                {ok, State2} ->
                    connect_blocks(Rest, State2);
                {error, Reason} ->
                    {error, Reason, beamchain_serialize:block_hash(Header)}
            end
    end.

%% Format hash for logging.
hash_hex(<<H:4/binary, _/binary>>) ->
    lists:flatten([io_lib:format("~2.16.0b", [B]) || <<B:8>> <= H]) ++ "...";
hash_hex(_) -> "???".

%%% ===================================================================
%%% Internal: UTXO cache flush
%%% ===================================================================

%% Entry-count flush/eviction trigger scaled to the ETS byte budget
%% (~264 B/entry on 64-bit ERTS), capped at ?DEFAULT_MAX_CACHE_ENTRIES.
ets_max_cache_entries(EtsBytes) ->
    max(1, min(?DEFAULT_MAX_CACHE_ENTRIES,
               EtsBytes div ?ESTIMATED_UTXO_ENTRY_BYTES)).

dbcache_source_label(true, _Phase) -> "configured --dbcache";
dbcache_source_label(false, ibd) -> "default IBD";
dbcache_source_label(false, steady) -> "default post-IBD".

%% Decide whether to flush based on IBD interval, entry count, or memory size.
maybe_flush(#state{ibd = true, blocks_since_flush = N,
                   max_cache_bytes = MaxBytes,
                   max_cache_entries = MaxEntries} = State) ->
    %% Flush when EITHER the block-count interval is reached OR the in-memory
    %% coins cache exceeds its size budget. The size trigger mirrors Bitcoin
    %% Core's CoinsCacheSizeState (validation.cpp), where a flush is forced once
    %% CoinsTip().DynamicMemoryUsage() crosses LARGE/CRITICAL — Core's flush gate
    %% is size-driven, not purely periodic. Without this, eviction (which only
    %% runs inside do_flush) never fires between IBD_FLUSH_INTERVAL-block
    %% flushes, so the
    %% ETS cache grows unbounded within a window and blows past EVICT_HIGH_WATER
    %% (RSS/GC bloat + working set spills to disk). The entry-count check is the
    %% cheap O(1) primary gate (ets:info size is a counter read); cache_memory_usage
    %% (ets:info memory, comparatively expensive) is evaluated LAST so the common
    %% per-block path stays O(1). Read path and persisted chainstate are unchanged
    %% — only the flush cadence (hence cache residency / disk-read frequency).
    CacheEntries = ets:info(?UTXO_CACHE, size),
    NeedFlush =
        N >= ?IBD_FLUSH_INTERVAL
        orelse CacheEntries >= ?EVICT_HIGH_WATER
        orelse CacheEntries > MaxEntries
        orelse cache_memory_usage() > MaxBytes,
    case NeedFlush of
        true ->
            do_flush(State);
        false ->
            State
    end;
maybe_flush(#state{ibd = false, max_cache_bytes = MaxBytes,
                    max_cache_entries = MaxEntries} = State) ->
    %% In normal operation, flush if cache exceeds limits
    CacheEntries = ets:info(?UTXO_CACHE, size),
    CacheBytes = cache_memory_usage(),
    case CacheEntries > MaxEntries orelse CacheBytes > MaxBytes of
        true ->
            logger:info("chainstate: flushing cache (~B entries, ~.1fMB)",
                        [CacheEntries, CacheBytes / 1024 / 1024]),
            do_flush(State);
        false ->
            State
    end;
maybe_flush(State) ->
    State.

%% Flush dirty entries to RocksDB in a single write batch.
%% After flush, all entries become "clean" (match what's in RocksDB).
%%
%% Also commits any pending undo-data deletions accumulated by
%% do_disconnect_block (Pattern D atomicity hardening — see
%% CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md).
%% UTXO mutations + tip update + undo-data deletes ALL land in a single
%% RocksDB WriteBatch so a crash either preserves the pre-flush state in
%% full, or commits the post-flush state in full — never partial.
do_flush(#state{tip_hash = undefined} = State) ->
    State;
do_flush(State) ->
    case beamchain_fatal:is_aborted() of
        true ->
            %% Gate 6: never write the coins view after AbortNode (see
            %% terminate/2). Covers every flush entry point: the flush
            %% RPC / SIGTERM path, IBD-exit, compute_utxo_hash, reorg.
            logger:error("chainstate: flush skipped -- node aborted (~p)",
                         [beamchain_fatal:reason()]),
            State;
        false ->
            do_flush_live(State)
    end.

%% Core FlushStateToDisk: the coins cache is cleared only after the batch
%% write returned ok (write before forget -- already so here); a failed
%% write is FatalError (validation.cpp:2779-2836). Retry the WriteBatch
%% once; if it fails again, latch the node (AbortNode). The dirty/fresh/
%% spent tables are left intact either way.
flush_write_or_abort(Ops, TipHeight) ->
    case beamchain_db:direct_write_batch(Ops) of
        ok ->
            ok;
        Err1 ->
            logger:error("chainstate: flush failed at height ~B (~p), "
                         "retrying once", [TipHeight, Err1]),
            case beamchain_db:direct_write_batch(Ops) of
                ok ->
                    ok;
                Err2 ->
                    beamchain_fatal:abort_node({flush_failed, TipHeight,
                                                Err2}),
                    {error, Err2}
            end
    end.

do_flush_live(#state{tip_hash = TipHash, tip_height = TipHeight,
                     pending_undo_deletes = PendingUndo} = State) ->
    DirtyCount = ets:info(?UTXO_DIRTY, size),
    SpentCount = ets:info(?UTXO_SPENT, size),
    FreshCount = ets:info(?UTXO_FRESH, size),
    UndoDeleteOps = [{delete, undo, H} || H <- PendingUndo],
    HasPendingUndo = PendingUndo =/= [],
    case DirtyCount =:= 0 andalso SpentCount =:= 0
         andalso not HasPendingUndo of
        true ->
            %% No UTXO changes / no deferred undo deletes — but still
            %% write the tip so the on-disk tip stays consistent with
            %% state.
            TipValue = <<TipHash:32/binary, TipHeight:64/big>>,
            TipOps = [
                {put, meta, <<"chain_tip">>, TipValue},
                {put, meta, <<"utxo_flush_height">>,
                 <<TipHeight:64/big>>}
            ],
            case flush_write_or_abort(TipOps, TipHeight) of
                ok ->
                    maybe_evict_cache(State),
                    State#state{blocks_since_flush = 0};
                {error, _} ->
                    State
            end;
        false ->
            %% Build write batch
            Ops = build_flush_ops(),

            %% Add chain tip, flush height, HEAD_BLOCKS marker, and any
            %% deferred undo-data deletes ALL in the same atomic
            %% WriteBatch — no separate puts.
            Marker = <<TipHash/binary, TipHeight:64/big>>,
            TipValue = <<TipHash:32/binary, TipHeight:64/big>>,
            AllOps = Ops ++ UndoDeleteOps ++ [
                {put, meta, <<"chain_tip">>, TipValue},
                {put, meta, <<"utxo_flush_height">>,
                 <<TipHeight:64/big>>},
                {put, meta, <<"HEAD_BLOCKS">>, Marker}
            ],

            case flush_write_or_abort(AllOps, TipHeight) of
                ok ->
                    %% Clear dirty/fresh/spent tracking tables.
                    %% After flush, all cached entries match RocksDB (clean).
                    %% FRESH entries are no longer fresh (they're now in RocksDB).
                    ets:delete_all_objects(?UTXO_DIRTY),
                    ets:delete_all_objects(?UTXO_FRESH),
                    ets:delete_all_objects(?UTXO_SPENT),

                    %% Clear crash recovery marker (best-effort, not critical:
                    %% a gen_server:call timeout here must not crash the
                    %% chainstate after a successful flush).
                    _ = (catch beamchain_db:put_meta(<<"HEAD_BLOCKS">>, <<>>)),

                    logger:debug("chainstate: flushed ~B dirty (~B fresh), "
                                 "~B spent, ~B undo-deletes at height ~B",
                                 [DirtyCount, FreshCount, SpentCount,
                                  length(PendingUndo), TipHeight]),
                    %% Verify a sample of cached entries are in RocksDB.
                    %% This catches flush bugs where writes silently fail.
                    verify_flush_sample(),

                    %% Evict clean entries if the cache is too large.
                    %% After flush, all remaining entries are clean (on disk).
                    maybe_evict_cache(State),
                    State#state{blocks_since_flush = 0,
                                pending_undo_deletes = []};
                {error, Reason} ->
                    %% Dirty/fresh/spent kept (nothing forgotten); the node
                    %% is latched by flush_write_or_abort/2.
                    logger:error("chainstate: flush failed: ~p", [Reason]),
                    State
            end
    end.

%% Build the list of write batch operations from dirty/spent tables.
build_flush_ops() ->
    %% Dirty entries: write UTXO to chainstate CF
    DirtyOps = ets:foldl(fun({Key}, Acc) ->
        case ets:lookup(?UTXO_CACHE, Key) of
            [{Key, Utxo}] ->
                {Txid, Vout} = Key,
                OutpointKey = <<Txid:32/binary, Vout:32/big>>,
                Value = encode_utxo(Utxo),
                [{put, chainstate, OutpointKey, Value} | Acc];
            [] ->
                %% Entry was removed between dirty mark and flush
                Acc
        end
    end, [], ?UTXO_DIRTY),

    %% Spent entries: delete from chainstate CF
    SpentOps = ets:foldl(fun({Key}, Acc) ->
        {Txid, Vout} = Key,
        OutpointKey = <<Txid:32/binary, Vout:32/big>>,
        [{delete, chainstate, OutpointKey} | Acc]
    end, [], ?UTXO_SPENT),

    DirtyOps ++ SpentOps.

%% @doc Chunked, memory-bounded flush used ONLY by the snapshot-import
%% path (handle_call {load_snapshot, _}).
%%
%% Why this exists separately from do_flush/1: a freshly imported mainnet
%% assumeutxo snapshot at height 944183 leaves ~180M coins in the UTXO_CACHE
%% / UTXO_DIRTY / UTXO_FRESH ETS tables. do_flush/1 folds the entire DIRTY
%% table into one Ops list and submits a single rocksdb:write WriteBatch.
%% At 180M coins that single list + native batch is multiple GB of transient
%% allocation on top of the already-resident ETS tables — an OOM / long-stall
%% hazard. Here we stream the DIRTY coins to the chainstate CF in
%% ?SNAPSHOT_FLUSH_CHUNK-sized rocksdb:write batches, deleting the DIRTY /
%% FRESH markers as we go so the live op-list never exceeds one chunk.
%%
%% A snapshot import only ADDS coins (no spends), so UTXO_SPENT is empty and
%% there is no spent/undo handling to do — this is purely puts to the
%% chainstate CF. The chain_tip / utxo_flush_height / HEAD_BLOCKS meta keys
%% are written LAST, in their own small batch, so the durable tip only
%% becomes visible after every coin is on disk: if the process dies mid-flush
%% the next `start` sees no chain_tip (genesis re-sync, safe) rather than a
%% tip at 944183 over a partial UTXO set (silent corruption).
%%
%% Durability note: rocksdb:write/3 here uses default (async) write options,
%% matching do_flush/1 and every other write path in beamchain_db. The bytes
%% reach the RocksDB WAL via the OS write() syscall before each call returns,
%% so a clean halt(0) (the import-utxo exit path) is recovered on reopen.
%% This is NOT power-loss durable (no fsync), which is fine for the import
%% workflow but means an OS-level crash between import and the next start
%% could lose the import.
flush_snapshot_chunked(#state{tip_hash = undefined} = State) ->
    State;
flush_snapshot_chunked(#state{tip_hash = TipHash,
                              tip_height = TipHeight} = State) ->
    DirtyCount = ets:info(?UTXO_DIRTY, size),
    logger:info("chainstate: snapshot flush starting — ~B dirty coins "
                "in chunks of ~B", [DirtyCount, ?SNAPSHOT_FLUSH_CHUNK]),
    Written = flush_snapshot_loop(ets:first(?UTXO_DIRTY), [], 0, 0),

    %% Clear the dirty/fresh/spent tracking tables in one shot AFTER the
    %% read-only sweep above (flush_snapshot_loop must not mutate ?UTXO_DIRTY
    %% mid-traversal — see its header comment; doing so on a `set` table skips
    %% keys). The coins themselves stay resident in ?UTXO_CACHE for serving.
    ets:delete_all_objects(?UTXO_DIRTY),
    ets:delete_all_objects(?UTXO_FRESH),
    ets:delete_all_objects(?UTXO_SPENT),

    %% Final small batch: durable chain tip + flush height + crash marker.
    %% Written AFTER all coins so a partial flush never advertises a tip.
    TipValue = <<TipHash:32/binary, TipHeight:64/big>>,
    Marker = <<TipHash/binary, TipHeight:64/big>>,
    TipOps = [
        {put, meta, <<"chain_tip">>, TipValue},
        {put, meta, <<"utxo_flush_height">>, <<TipHeight:64/big>>},
        {put, meta, <<"HEAD_BLOCKS">>, Marker}
    ],
    case beamchain_db:direct_write_batch(TipOps) of
        ok ->
            %% Clear crash-recovery marker (best-effort, matches do_flush/1).
            beamchain_db:put_meta(<<"HEAD_BLOCKS">>, <<>>),
            logger:info("chainstate: snapshot flush complete — ~B coins "
                        "persisted, tip set to height ~B",
                        [Written, TipHeight]),
            State#state{blocks_since_flush = 0};
        {error, Reason} ->
            logger:error("chainstate: snapshot tip flush failed: ~p — "
                         "coins were written but tip NOT set; next start "
                         "will re-sync from genesis", [Reason]),
            State
    end.

%% Stream the UTXO_DIRTY table to the chainstate CF in bounded batches.
%% Accumulates put-ops until ?SNAPSHOT_FLUSH_CHUNK, writes them, then
%% continues. The BEAM heap never holds more than one chunk of ops at a time.
%%
%% READ-ONLY TRAVERSAL: ?UTXO_DIRTY is a `set` (hash) table — see ets:new in
%% init/1. On a `set`/`bag` table the ets:first/ets:next traversal order is
%% only guaranteed stable if the table is NOT mutated during the sweep; any
%% insert/delete may rehash and silently skip or repeat keys (Erlang ets(3),
%% "Traversal … is only safe on ordered_set, or if no … delete happens").
%% An earlier version of this loop deleted each key from ?UTXO_DIRTY right
%% after staging it, which corrupted the saved Next cursor and dropped ~2.4%
%% of coins (165,095,935 loaded -> 161,087,309 persisted on the 944183 mainnet
%% snapshot); the first post-base block then failed to connect with
%% missing_inputs because the coins it spent were never written. So we do NOT
%% mutate ?UTXO_DIRTY/?UTXO_FRESH here — flush_snapshot_chunked/1 clears both
%% tables in one ets:delete_all_objects after the sweep returns.
flush_snapshot_loop('$end_of_table', Batch, BatchLen, Written) ->
    case BatchLen of
        0 -> Written;
        _ ->
            ok = snapshot_write_chunk(Batch),
            Written + BatchLen
    end;
flush_snapshot_loop(Key, Batch, BatchLen, Written) ->
    %% Read-only: get the next key, never delete during the traversal.
    Next = ets:next(?UTXO_DIRTY, Key),
    {NewBatch, NewLen} = case ets:lookup(?UTXO_CACHE, Key) of
        [{Key, Utxo}] ->
            {Txid, Vout} = Key,
            OutpointKey = <<Txid:32/binary, Vout:32/big>>,
            {[{put, chainstate, OutpointKey, encode_utxo(Utxo)} | Batch],
             BatchLen + 1};
        [] ->
            %% Coin vanished between mark and flush — skip (matches
            %% build_flush_ops/0's empty-lookup branch).
            {Batch, BatchLen}
    end,
    case NewLen >= ?SNAPSHOT_FLUSH_CHUNK of
        true ->
            ok = snapshot_write_chunk(NewBatch),
            flush_snapshot_loop(Next, [], 0, Written + NewLen);
        false ->
            flush_snapshot_loop(Next, NewBatch, NewLen, Written)
    end.

snapshot_write_chunk([]) ->
    ok;
snapshot_write_chunk(Ops) ->
    case beamchain_db:direct_write_batch(Ops) of
        ok -> ok;
        {error, Reason} ->
            logger:error("chainstate: snapshot flush chunk write failed: ~p",
                         [Reason]),
            error({snapshot_flush_write_failed, Reason})
    end.

%% Verify that a random sample of ETS cache entries exist in RocksDB.
%% Called after flush to detect silent write failures.
verify_flush_sample() ->
    CacheSize = ets:info(?UTXO_CACHE, size),
    case CacheSize > 0 of
        false -> ok;
        true ->
            %% Check up to 10 random entries
            SampleSize = min(10, CacheSize),
            verify_flush_entries(ets:first(?UTXO_CACHE), SampleSize, 0, 0,
                                CacheSize)
    end.

verify_flush_entries('$end_of_table', _Remaining, Checked, Failures, _Total) ->
    case Failures > 0 of
        true ->
            logger:error("chainstate: FLUSH VERIFICATION FAILED: "
                         "~B/~B entries NOT in RocksDB after flush!",
                         [Failures, Checked]);
        false -> ok
    end;
verify_flush_entries(_Key, 0, Checked, Failures, _Total) ->
    case Failures > 0 of
        true ->
            logger:error("chainstate: FLUSH VERIFICATION FAILED: "
                         "~B/~B entries NOT in RocksDB after flush!",
                         [Failures, Checked]);
        false -> ok
    end;
verify_flush_entries(Key, Remaining, Checked, Failures, Total) ->
    %% Skip some entries to spread the sample across the table
    Skip = max(1, Total div 10),
    Next = skip_entries(Key, Skip),
    {Txid, Vout} = Key,
    InDb = beamchain_db:has_utxo(Txid, Vout),
    NewFailures = case InDb of
        true -> Failures;
        false ->
            logger:error("chainstate: MISSING from RocksDB after flush: "
                         "~s:~B",
                         [binary:encode_hex(
                             beamchain_serialize:reverse_bytes(Txid)), Vout]),
            Failures + 1
    end,
    verify_flush_entries(Next, Remaining - 1, Checked + 1, NewFailures, Total).

skip_entries('$end_of_table', _N) -> '$end_of_table';
skip_entries(Key, 0) -> Key;
skip_entries(Key, N) ->
    skip_entries(ets:next(?UTXO_CACHE, Key), N - 1).

%% Trim the clean UTXO cache to the configured entry AND byte budget.
%% Enforces both max_cache_entries and max_cache_bytes (targeting a 75%
%% residency window). Evicts in bounded ?EVICT_CHUNK_SIZE safe_fixtable/2
%% batches, unfixing after each chunk so ERTS immediately frees deleted
%% HashDbTerms (and bounds transient fixdel nodes to <= 8 KiB) before
%% cache_memory_usage/0 is re-sampled.
maybe_evict_cache(#state{max_cache_bytes = MaxBytes,
                         max_cache_entries = MaxEntries}) ->
    Size0 = ets:info(?UTXO_CACHE, size),
    Mem0 = cache_memory_usage(),
    OverEntries = Size0 > MaxEntries orelse Size0 > ?EVICT_HIGH_WATER,
    OverBytes = Size0 > 0 andalso Mem0 > MaxBytes,
    case OverEntries orelse OverBytes of
        true ->
            TargetEntries = case OverEntries of
                true ->
                    max(1, min(MaxEntries * 3 div 4, ?EVICT_LOW_WATER));
                false ->
                    Size0
            end,
            TargetBytes = MaxBytes * 3 div 4,
            Evicted = evict_chunks(TargetEntries, TargetBytes,
                                   OverEntries, OverBytes, 0),
            case Evicted of
                0 ->
                    ok;
                _ ->
                    logger:info("chainstate: evicted ~B clean UTXO cache "
                                "entries (~B -> ~B, ~.1fMB)",
                                [Evicted, Size0,
                                 ets:info(?UTXO_CACHE, size),
                                 cache_memory_usage() / 1024 / 1024])
            end;
        false ->
            ok
    end.

evict_chunks(TargetEntries, TargetBytes, OverEntries, OverBytes, TotalEvicted) ->
    Size = ets:info(?UTXO_CACHE, size),
    EntriesDone = (not OverEntries) orelse Size =< TargetEntries,
    BytesDone = (not OverBytes) orelse Size =:= 0
                orelse cache_memory_usage() =< TargetBytes,
    case EntriesDone andalso BytesDone of
        true ->
            TotalEvicted;
        false ->
            MaxStep = case {EntriesDone, OverBytes} of
                {false, false} ->
                    min(?EVICT_CHUNK_SIZE, max(1, Size - TargetEntries));
                _ ->
                    ?EVICT_CHUNK_SIZE
            end,
            ets:safe_fixtable(?UTXO_CACHE, true),
            ChunkEvicted =
                try
                    evict_chunk_step(ets:first(?UTXO_CACHE), MaxStep, 0)
                after
                    ets:safe_fixtable(?UTXO_CACHE, false)
                end,
            case ChunkEvicted of
                0 ->
                    TotalEvicted;
                _ ->
                    evict_chunks(TargetEntries, TargetBytes,
                                 OverEntries, OverBytes,
                                 TotalEvicted + ChunkEvicted)
            end
    end.

evict_chunk_step('$end_of_table', _Remaining, Deleted) ->
    Deleted;
evict_chunk_step(_Key, 0, Deleted) ->
    Deleted;
evict_chunk_step(Key, Remaining, Deleted) ->
    Next = ets:next(?UTXO_CACHE, Key),
    case ets:member(?UTXO_DIRTY, Key) of
        true ->
            evict_chunk_step(Next, Remaining, Deleted);
        false ->
            case ets:take(?UTXO_CACHE, Key) of
                [{Key, Utxo}] ->
                    adjust_offheap_spk_bytes(-spk_offheap_bytes(Utxo)),
                    evict_chunk_step(Next, Remaining - 1, Deleted + 1);
                [] ->
                    evict_chunk_step(Next, Remaining, Deleted)
            end
    end.

%% Encode UTXO to binary (same format as beamchain_db).
encode_utxo(#utxo{value = Value, script_pubkey = Script,
                   is_coinbase = IsCoinbase, height = Height}) ->
    CoinbaseFlag = case IsCoinbase of true -> 1; false -> 0 end,
    <<Value:64/little, Height:32/little, CoinbaseFlag:8, Script/binary>>.

%%% ===================================================================
%%% UTXO cache statistics
%%% ===================================================================

%% @doc Get cache statistics.
-spec cache_stats() -> map().
cache_stats() ->
    CacheSize = ets:info(?UTXO_CACHE, size),
    DirtyCount = ets:info(?UTXO_DIRTY, size),
    FreshCount = ets:info(?UTXO_FRESH, size),
    SpentCount = ets:info(?UTXO_SPENT, size),
    MemoryBytes = cache_memory_usage(),
    #{
        cache_entries => CacheSize,
        dirty_entries => DirtyCount,
        fresh_entries => FreshCount,
        pending_deletes => SpentCount,
        memory_bytes => MemoryBytes,
        memory_mb => MemoryBytes / 1024 / 1024
    }.

%% @doc Get approximate cache memory usage in bytes.
%% Uses ETS memory info * word size plus tracked off-heap refc scriptPubKey
%% bytes (binaries > ?ONHEAP_BIN_LIMIT live in ERTS binary_alloc, outside
%% ets:info(T, memory)).
-spec cache_memory_usage() -> non_neg_integer().
cache_memory_usage() ->
    WordSize = erlang:system_info(wordsize),
    CacheMem = ets:info(?UTXO_CACHE, memory) * WordSize,
    DirtyMem = ets:info(?UTXO_DIRTY, memory) * WordSize,
    FreshMem = ets:info(?UTXO_FRESH, memory) * WordSize,
    SpentMem = ets:info(?UTXO_SPENT, memory) * WordSize,
    CacheMem + DirtyMem + FreshMem + SpentMem + offheap_spk_bytes().

spk_offheap_bytes(#utxo{script_pubkey = SPK})
  when byte_size(SPK) > ?ONHEAP_BIN_LIMIT ->
    byte_size(SPK);
spk_offheap_bytes(_) ->
    0.

adjust_offheap_spk_bytes(0) ->
    ok;
adjust_offheap_spk_bytes(Delta) ->
    case ets:info(?CHAIN_META) of
        undefined -> ok;
        _ ->
            _ = ets:update_counter(?CHAIN_META, offheap_spk_bytes,
                                   Delta, {offheap_spk_bytes, 0}),
            ok
    end.

reset_offheap_spk_bytes() ->
    case ets:info(?CHAIN_META) of
        undefined -> ok;
        _ ->
            ets:insert(?CHAIN_META, {offheap_spk_bytes, 0}),
            ok
    end.

offheap_spk_bytes() ->
    case ets:info(?UTXO_CACHE, size) of
        0 -> 0;
        undefined -> 0;
        _ ->
            case ets:info(?CHAIN_META) of
                undefined -> 0;
                _ ->
                    case ets:lookup(?CHAIN_META, offheap_spk_bytes) of
                        [{offheap_spk_bytes, N}] when is_integer(N), N > 0 -> N;
                        _ -> 0
                    end
            end
    end.

%%% ===================================================================
%%% Internal: MTP computation
%%% ===================================================================

%% Compute the median of a list of timestamps.
compute_mtp([]) ->
    0;
compute_mtp(Timestamps) ->
    Sorted = lists:sort(Timestamps),
    lists:nth((length(Sorted) div 2) + 1, Sorted).

%%% ===================================================================
%%% Internal: assumeUTXO support
%%% ===================================================================

%% Load a UTXO snapshot from file.
%%
%% Implements the nine precondition + per-coin guards from Core
%% validation.cpp:5588-5883 (ActivateSnapshot / PopulateAndValidateSnapshot):
%%
%%   G1  network_magic from file must match running node (validation.cpp:5605).
%%   G2  per-coin height > base_height rejected (validation.cpp:5814-5818).
%%   G3  per-coin vout >= UINT32_MAX rejected (validation.cpp:5815).
%%   G4  per-coin value > MAX_MONEY rejected (validation.cpp:5820-5822).
%%   G5  trailing bytes after all coins rejected (validation.cpp:5872-5882).
%%   G6  double-load guard — "Can't activate more than once" (v.cpp:5600).
%%   G7  non-empty mempool rejected (validation.cpp:5626-5628).
%%   G8  BLOCK_FAILED_VALID on base block rejected (validation.cpp:5617-5619).
%%   G9  snapshot chainwork must exceed active tip chainwork (v.cpp:5703-5708).
%%
%% After the streamed write, HASH_SERIALIZED is computed over the CF
%% (compute_utxo_hash_stream/0, kernel/coinstats.cpp ComputeUTXOStats)
%% and compared via verify_hash_serialized/3. On mismatch: wipe the CF
%% and return {snapshot_content_hash_mismatch, BinMsg} with Core wording.
do_load_snapshot(Path, State) ->
    Network = beamchain_config:network(),
    Params = beamchain_chain_params:params(Network),
    NetworkMagic = maps:get(magic, Params),

    %% G6: double-load guard — Core validation.cpp:5600-5601.
    case State#state.chainstate_role of
        snapshot ->
            {error, snapshot_already_active};
        _ ->
            %% G7: non-empty mempool guard — Core validation.cpp:5626-5628.
            MempoolInfo = beamchain_mempool:get_info(),
            case maps:get(size, MempoolInfo, 0) of
                MempoolSize when MempoolSize > 0 ->
                    {error, {mempool_not_empty, MempoolSize}};
                _ ->
                    do_load_snapshot_inner(Path, State, Network, NetworkMagic)
            end
    end.

do_load_snapshot_inner(Path, State, Network, NetworkMagic) ->
    %% First pass: read metadata only to get base_hash, then look up base_height
    %% from assumeutxo table.  We need base_height before parsing coins (G2).
    case beamchain_snapshot:read_metadata(Path) of
        {ok, #{base_hash := BaseHash}} ->
            case beamchain_chain_params:get_assumeutxo_by_hash(BaseHash, Network) of
                not_found ->
                    %% HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: development-only
                    %% escape from the chainparams assumeutxo whitelist.
                    %% loadtxoutset is a trust shortcut for end users, which
                    %% is why Core hardcodes the anchors. This project needs
                    %% to validate arbitrary block ranges in parallel from a
                    %% locally generated snapshot ladder; correctness is
                    %% established by checking each range's OUTPUT utxo hash
                    %% against an independent commitment, not by trusting the
                    %% input snapshot. The env var supplies the base height
                    %% the whitelist entry normally would -- every other gate
                    %% (G1-G5 magic/per-coin, G8 block status, G9 chainwork)
                    %% still runs against it. Unset (the default, and what
                    %% ships) keeps production trust semantics intact.
                    case beamchain_chain_params:unsafe_snapshot_height() of
                        {ok, UnsafeHeight} ->
                            beamchain_chain_params:warn_unsafe_snapshot(
                              "beamchain_chainstate:do_load_snapshot_inner/4 "
                              "(assumeutxo whitelist)",
                              UnsafeHeight, BaseHash),
                            do_load_snapshot_with_height(Path, State, Network,
                                                         NetworkMagic, BaseHash,
                                                         UnsafeHeight);
                        undefined ->
                            {error, {unknown_snapshot_base, BaseHash}}
                    end;
                {ok, BaseHeight, _} ->
                    do_load_snapshot_with_height(Path, State, Network,
                                                 NetworkMagic, BaseHash,
                                                 BaseHeight)
            end;
        {error, Reason} ->
            {error, {snapshot_load_failed, Reason}}
    end.

do_load_snapshot_with_height(Path, State, Network, NetworkMagic, BaseHash, BaseHeight) ->
    %% G8: check that the base block's block-index status does not have
    %% BLOCK_FAILED_VALID set — Core validation.cpp:5617-5619.
    BlockStatusOk =
        case beamchain_db:get_block_index_by_hash(BaseHash) of
            {ok, #{status := Status}} ->
                (Status band ?BLOCK_FAILED_VALID) =:= 0;
            not_found ->
                %% Block index not yet known (node hasn't seen the header).
                %% Allow proceeding; Core handles this via
                %% snapshot_start_block == nullptr check, but here we permit it
                %% for nodes still performing IBD.
                true
        end,
    case BlockStatusOk of
        false ->
            {error, snapshot_base_block_failed_valid};
        true ->
            %% G9: snapshot chainwork must exceed active tip chainwork —
            %% Core validation.cpp:5703-5708. Use the trusted assumeutxo/
            %% campaign chainwork (the same scalar the graft writes) when
            %% the base is unindexed or the index entry is a zero-work
            %% stub. Core has no SnapCW=0 bypass for a known value.
            ActiveTipCWInt = active_tip_chainwork(State#state.tip_hash),
            SnapCWInt = snapshot_trusted_chainwork(BaseHash, BaseHeight, Network),
            case check_snapshot_chainwork(SnapCWInt, ActiveTipCWInt) of
                {error, _} = Err ->
                    Err;
                ok ->
                    %% Parse snapshot with all per-coin guards (G1-G5) applied.
                    do_load_snapshot_parse(Path, State, Network,
                                          NetworkMagic, BaseHash, BaseHeight)
            end
    end.

do_load_snapshot_parse(Path, State, Network, NetworkMagic, BaseHash, BaseHeight) ->
    %% G1 (network_magic), G2 (per-coin height), G3 (vout), G4 (MoneyRange),
    %% G5 (trailing bytes) are enforced inside fold_snapshot_groups_validated/5.
    %% STREAMING-HASH: one txid group is parsed, written, flushed, discarded.
    %% The previous load_snapshot_validated/3 returned a `coins` list of
    %% every UTXO; that is the 8G HIT_CAP. Do not restore it here.
    ets:delete_all_objects(?UTXO_CACHE),
    reset_offheap_spk_bytes(),
    ets:delete_all_objects(?UTXO_DIRTY),
    ets:delete_all_objects(?UTXO_FRESH),
    ets:delete_all_objects(?UTXO_SPENT),
    %% The HASH_SERIALIZED gate walks this CF after the stream. Leftover
    %% coins from a crashed prior import (or genesis) would mix into the
    %% digest. Wipe first so the hashed set is exactly the snapshot.
    _ = beamchain_db:clear_chainstate_cf(),

    Acc0 = #{batch => [], batch_len => 0, coins => 0, peak => 0},
    case beamchain_snapshot:fold_snapshot_groups_validated(
           Path, NetworkMagic, BaseHeight,
           fun snapshot_import_group/3, Acc0) of
        {ok, #{num_coins := NumCoins}, Acc1} ->
            ok = snapshot_write_chunk(maps:get(batch, Acc1)),
            logger:info("chainstate: streamed ~B coins from snapshot "
                        "(peak txid group ~B) at height ~B",
                        [maps:get(coins, Acc1), maps:get(peak, Acc1),
                         BaseHeight]),
            %% HASH_SERIALIZED over the coins just written, one txid group
            %% at a time (kernel/coinstats.cpp ComputeUTXOStats). Must not
            %% call compute_utxo_hash_from_list/1 — that materialises the set.
            Computed = beamchain_snapshot:compute_utxo_hash_stream(),
            case beamchain_snapshot:verify_hash_serialized(
                   BaseHash, Computed, Network) of
                ok ->
                    finish_snapshot_load(State, Network, BaseHash, BaseHeight,
                                         NumCoins);
                {error, BinMsg} when is_binary(BinMsg) ->
                    _ = beamchain_db:clear_chainstate_cf(),
                    {error, {snapshot_content_hash_mismatch, BinMsg}};
                {error, Reason} ->
                    _ = beamchain_db:clear_chainstate_cf(),
                    {error, {snapshot_verification_failed, Reason}}
            end;
        {error, Reason} ->
            _ = beamchain_db:clear_chainstate_cf(),
            {error, {snapshot_load_failed, Reason}}
    end.

%% Write one txid group into the current RocksDB batch and flush when the
%% batch hits ?SNAPSHOT_FLUSH_CHUNK. The live op-list never exceeds one
%% chunk plus the current group — Core flushes the snapshot cache every
%% ~120k coins (validation.cpp:5840).
snapshot_import_group(Txid, Coins, #{batch := Batch, batch_len := Len,
                                     coins := N, peak := Peak} = Acc) ->
    G = length(Coins),
    Ops = [{put, chainstate, <<Txid:32/binary, Vout:32/big>>, encode_utxo(Utxo)}
           || {Vout, Utxo} <- Coins],
    Batch1 = Ops ++ Batch,
    Len1 = Len + G,
    N1 = N + G,
    case N1 rem 1000000 < G of
        true when N1 > 0 ->
            logger:info("chainstate: [snapshot] ~B coins loaded", [N1]);
        _ ->
            ok
    end,
    Acc1 = Acc#{coins := N1, peak := max(Peak, G)},
    case Len1 >= ?SNAPSHOT_FLUSH_CHUNK of
        true ->
            ok = snapshot_write_chunk(Batch1),
            Acc1#{batch := [], batch_len := 0};
        false ->
            Acc1#{batch := Batch1, batch_len := Len1}
    end.

finish_snapshot_load(State, Network, BaseHash, BaseHeight, NumCoins) ->
    logger:info("chainstate: loading ~B coins from snapshot at height ~B",
                [NumCoins, BaseHeight]),
    %% Duplicate G9 (Core validation.cpp:5703 after PopulateAndValidateSnapshot).
    case check_snapshot_chainwork(
           snapshot_trusted_chainwork(BaseHash, BaseHeight, Network),
           active_tip_chainwork(State#state.tip_hash)) of
        {error, _} = Err ->
            _ = beamchain_db:clear_chainstate_cf(),
            Err;
        ok ->
            case graft_snapshot_base_index(BaseHash, BaseHeight, Network, State) of
                {error, GraftReason} ->
                    _ = beamchain_db:clear_chainstate_cf(),
                    {error, {snapshot_base_graft_failed, GraftReason}};
                {ok, MTPTimestamps} ->
                    State2 = State#state{
                        tip_hash = BaseHash,
                        tip_height = BaseHeight,
                        chainstate_role = snapshot,
                        snapshot_base_height = BaseHeight,
                        snapshot_base_hash = BaseHash,
                        snapshot_validation = pending,
                        mtp_timestamps = MTPTimestamps
                    },
                    publish_mtp(BaseHash, MTPTimestamps),
                    ets:insert(?CHAIN_META, {tip, BaseHash, BaseHeight}),
                    spawn(fun() -> start_background_validation(BaseHeight) end),
                    {ok, State2, BaseHeight}
            end
    end.

%% Populate the UTXO cache from snapshot coins.
%% Used only by init_chainstate/2 for an in-memory snapshot-role start
%% (small fixtures). Production import-utxo streams groups to RocksDB
%% via snapshot_import_group/3 and does not call this.
populate_utxo_cache_from_snapshot(Coins) ->
    ets:delete_all_objects(?UTXO_CACHE),
    reset_offheap_spk_bytes(),
    ets:delete_all_objects(?UTXO_DIRTY),
    ets:delete_all_objects(?UTXO_FRESH),
    ets:delete_all_objects(?UTXO_SPENT),
    lists:foreach(fun({Txid, Vout, Utxo}) ->
        Key = {Txid, Vout},
        Detached = detach_spk(Utxo),
        ets:insert(?UTXO_CACHE, {Key, Detached}),
        adjust_offheap_spk_bytes(spk_offheap_bytes(Detached)),
        ets:insert(?UTXO_DIRTY, {Key}),
        ets:insert(?UTXO_FRESH, {Key})
    end, Coins),
    logger:info("chainstate: loaded ~B coins into cache", [length(Coins)]),
    ok.

%%% -------------------------------------------------------------------
%%% AssumeUTXO: make the snapshot base a real, usable PARENT.
%%%
%%% Bitcoin Core never has to do this.  ActivateSnapshot REFUSES a snapshot
%%% whose base header is not already in the headers chain:
%%%
%%%     snapshot_start_block = m_blockman.LookupBlockIndex(base_blockhash);
%%%     if (!snapshot_start_block) { return util::Error{... "The base block
%%%         header (%s) must appear in the headers chain..."}; }
%%%                             (bitcoin-core/src/validation.cpp:5611-5616)
%%%
%%% so by the time it reaches
%%% `snapshot_chainstate.m_chain.SetTip(*snapshot_start_block)`
%%% (validation.cpp:5917) the base already has a real CBlockIndex with a real
%%% pprev chain, and every contextual check of the next block — expected
%%% nBits, median-time-past, cumulative work — reads it straight off that
%%% entry.
%%%
%%% beamchain's `import-utxo` deliberately accepts a snapshot with NO synced
%%% headers: that is the premise of the range-validation ladder, which
%%% fast-forwards a scratch node to an arbitrary rung.  Before this function
%%% the load promoted the base in the CHAINSTATE only — coins flushed, ETS
%%% CHAIN_META tip, the durable `chain_tip` meta key — and wrote no block
%%% index entry for it at all.  The base was the tip and simultaneously
%%% unknown to the index, so the first block above it died in
%%% do_connect_block_inner/2 with `{missing_prev_index, BaseHeight}`.
%%%
%%% So beamchain has to materialise the base itself, from the ancestry the
%%% campaign entry carries (base_header / base_tail_headers / chainwork —
%%% see beamchain_chain_params:parse_campaign_ancestry/3).  A campaign band
%%% is 2027 headers: 2016 so the next retarget's ancestor walk lands on a
%%% real header, plus the 11 of the median-time-past window.
%%%
%%% Degrades LOUDLY, never silently: an entry with no ancestry (every
%%% built-in production entry, which is only ever activated on a node that
%%% has already synced headers) leaves the index untouched and says so at
%%% warning volume.  Ancestry that is present but internally inconsistent —
%%% bad PoW, broken linkage, chainwork too small for the band — fails the
%%% load outright, because these bytes are spliced straight into the block
%%% index.
%%% -------------------------------------------------------------------

%% @doc Splice the snapshot base (and its pre-base header band) into the
%% block index, writing the trusted assumeutxo/campaign chainwork.  A
%% zero-work stub already in the index is overlaid, not left as a silent
%% accumulator-from-zero.  Real header-sync chainwork is left untouched.
-spec graft_snapshot_base_index(binary(), non_neg_integer(), atom()) ->
    {ok, [non_neg_integer()]} | {error, term()}.
graft_snapshot_base_index(BaseHash, BaseHeight, Network) ->
    graft_snapshot_base_index(BaseHash, BaseHeight, Network,
                              beamchain_chain_params:params(Network)).

graft_snapshot_base_index(BaseHash, BaseHeight, Network,
                          #state{params = Params}) ->
    graft_snapshot_base_index(BaseHash, BaseHeight, Network, Params);
graft_snapshot_base_index(BaseHash, BaseHeight, Network, Params) when is_map(Params) ->
    AuData = snapshot_base_ancestry(BaseHash, BaseHeight, Network),
    Trusted = trusted_chainwork_int(AuData),
    case beamchain_db:get_block_index_by_hash(BaseHash) of
        {ok, #{height := BaseHeight} = Entry} ->
            CW = maps:get(chainwork, Entry, <<0:256>>),
            Indexed = binary:decode_unsigned(CW, big),
            case {Indexed > 0, Trusted > 0} of
                {true, _} ->
                    %% Header-sync already wrote real work. Core's path.
                    {ok, load_mtp_timestamps(BaseHeight)};
                {false, true} ->
                    overlay_trusted_chainwork(
                      BaseHash, BaseHeight, Trusted, AuData, Params, Entry);
                {false, false} ->
                    {ok, load_mtp_timestamps(BaseHeight)}
            end;
        {ok, #{height := Other}} ->
            {error, {snapshot_base_indexed_at_height, Other, BaseHeight}};
        not_found ->
            do_graft_snapshot_base(BaseHash, BaseHeight, AuData, Params)
    end.

%% Chainwork the graft will write, and G9 must compare against. Prefer
%% the assumeutxo/campaign trusted scalar (cannot be derived from the
%% header band). Fall back to the block-index entry (Core path: headers
%% already synced). Never invent.
-spec snapshot_trusted_chainwork(binary(), non_neg_integer(), atom()) ->
    non_neg_integer().
snapshot_trusted_chainwork(BaseHash, BaseHeight, Network) ->
    case trusted_chainwork_int(snapshot_base_ancestry(BaseHash, BaseHeight, Network)) of
        N when N > 0 ->
            N;
        _ ->
            case beamchain_db:get_block_index_by_hash(BaseHash) of
                {ok, #{chainwork := CW}} -> binary:decode_unsigned(CW, big);
                _ -> 0
            end
    end.

%% Core validation.cpp:5703-5708 / 5787-5788: snapshot work must exceed
%% the active tip. Zero means "unknown" — HASHHOG_UNSAFE_SNAPSHOT_HEIGHT
%% with no ancestry, which does not graft. A positive trusted value is
%% never bypassed.
-spec check_snapshot_chainwork(non_neg_integer(), non_neg_integer()) ->
    ok | {error, snapshot_chainwork_not_greater}.
check_snapshot_chainwork(0, _ActiveCW) ->
    ok;
check_snapshot_chainwork(SnapCW, ActiveCW) when SnapCW > ActiveCW ->
    ok;
check_snapshot_chainwork(_SnapCW, _ActiveCW) ->
    {error, snapshot_chainwork_not_greater}.

trusted_chainwork_int(AuData) ->
    case maps:get(chainwork, AuData, undefined) of
        CW when is_binary(CW), byte_size(CW) =:= 32 ->
            binary:decode_unsigned(CW, big);
        _ ->
            0
    end.

overlay_trusted_chainwork(BaseHash, BaseHeight, Trusted, AuData, Params, Entry) ->
    case maps:get(base_tail_headers, AuData, undefined) of
        Band when is_list(Band), Band =/= [] ->
            case maps:get(chainwork, AuData, undefined) of
                undefined ->
                    {error, {snapshot_base_ancestry_without_chainwork, BaseHeight}};
                CW ->
                    graft_snapshot_band(Band, BaseHash, BaseHeight, CW, AuData, Params)
            end;
        _ ->
            Header = maps:get(header, Entry),
            Status = maps:get(status, Entry, ?BLOCK_VALID_SCRIPTS),
            NTx = maps:get(n_tx, Entry, 0),
            ok = beamchain_db:store_block_index(
                   BaseHeight, BaseHash, Header,
                   encode_chainwork(Trusted), Status, NTx),
            logger:notice(
              "chainstate: stamped trusted chainwork ~.16b onto snapshot "
              "base ~s at height ~B (index had zero work)",
              [Trusted, hash_hex(BaseHash), BaseHeight]),
            {ok, load_mtp_timestamps(BaseHeight)}
    end.

%% The assumeutxo entry for this base, looked up by hash first (the
%% authoritative key) and by height as a fallback for the
%% HASHHOG_UNSAFE_SNAPSHOT_HEIGHT path, where the base is not in any
%% whitelist by hash.  #{} when there is no entry at all.
snapshot_base_ancestry(BaseHash, BaseHeight, Network) ->
    case beamchain_chain_params:get_assumeutxo_by_hash(BaseHash, Network) of
        {ok, BaseHeight, Data} ->
            Data;
        _ ->
            case beamchain_chain_params:get_assumeutxo(BaseHeight, Network) of
                {ok, #{block_hash := BH} = D} when BH =:= BaseHash -> D;
                _ -> #{}
            end
    end.

do_graft_snapshot_base(BaseHash, BaseHeight, AuData, Params) ->
    case {maps:get(base_tail_headers, AuData, undefined),
          maps:get(chainwork, AuData, undefined)} of
        {undefined, _} ->
            logger:warning(
              "chainstate: assumeutxo base ~s at height ~B carries no "
              "base_header/base_tail_headers — the coins are loaded and "
              "durable, but the base block is NOT in the block index, so "
              "nothing can be connected on top of it until header sync "
              "reaches height ~B",
              [hash_hex(BaseHash), BaseHeight, BaseHeight]),
            {ok, load_mtp_timestamps(BaseHeight)};
        {_, undefined} ->
            %% Cumulative work at the base cannot be derived from the band
            %% (the work below it is missing) and must never be invented: it
            %% decides every future best-chain comparison.
            {error, {snapshot_base_ancestry_without_chainwork, BaseHeight}};
        {Band, CW} ->
            graft_snapshot_band(Band, BaseHash, BaseHeight, CW, AuData, Params)
    end.

graft_snapshot_band(Band, BaseHash, BaseHeight, CW, AuData, Params) ->
    Len = length(Band),
    FirstHeight = BaseHeight - (Len - 1),
    case check_band_shape(Band, BaseHash, FirstHeight) of
        {error, _} = Err -> Err;
        ok ->
            case check_band_pow(Band, Params) of
                {error, _} = Err -> Err;
                ok ->
                    CWInt = binary:decode_unsigned(CW, big),
                    case band_chainworks(Band, CWInt) of
                        {error, _} = Err -> Err;
                        {ok, Works} ->
                            write_snapshot_band(
                              lists:zip3(lists:seq(FirstHeight, BaseHeight),
                                         Band, Works),
                              BaseHeight),
                            record_snapshot_base_tx_count(BaseHeight, AuData),
                            logger:notice(
                              "chainstate: grafted assumeutxo base ~s at "
                              "height ~B into the block index with ~B "
                              "pre-base headers (~B..~B), chainwork=~.16b",
                              [hash_hex(BaseHash), BaseHeight, Len - 1,
                               FirstHeight, BaseHeight, CWInt]),
                            {ok, load_mtp_timestamps(BaseHeight)}
                    end
            end
    end.

%% Re-verified AT THE SPLICE, not only at parse time: linkage, the band's
%% last header being the base, and that the band sits above genesis.
check_band_shape(Band, BaseHash, FirstHeight) when FirstHeight >= 0 ->
    case beamchain_serialize:block_hash(lists:last(Band)) =:= BaseHash of
        false -> {error, snapshot_base_band_does_not_end_at_base};
        true  -> check_band_links(Band)
    end;
check_band_shape(_Band, _BaseHash, _FirstHeight) ->
    {error, snapshot_base_band_runs_below_genesis}.

check_band_links([_]) ->
    ok;
check_band_links([A, B | Rest]) ->
    case B#block_header.prev_hash =:= beamchain_serialize:block_hash(A) of
        true  -> check_band_links([B | Rest]);
        false -> {error, snapshot_base_band_unlinked}
    end.

%% Proof-of-work + bits-in-powlimit on every band header.  The CONTEXTUAL
%% gates (expected difficulty, MTP) are deliberately not re-run: their
%% inputs live below the band by construction, which is exactly the state
%% this graft exists to represent.
check_band_pow([], _Params) ->
    ok;
check_band_pow([H | Rest], Params) ->
    case beamchain_validation:check_block_header(H, Params) of
        ok -> check_band_pow(Rest, Params);
        {error, Reason} ->
            {error, {snapshot_base_band_bad_header,
                     hash_hex(beamchain_serialize:block_hash(H)), Reason}}
    end.

%% Cumulative work descends from the base: work(prev) = work(h) - work_of(h).
%% Returns one chainwork integer per band header, ASCENDING (same order as
%% the band).  A band longer than the supplied work can account for is a
%% broken fixture, not something to clamp.
band_chainworks(Band, BaseCWInt) ->
    band_chainworks_walk(lists:reverse(Band), BaseCWInt, []).

band_chainworks_walk([_Oldest], CW, Acc) when CW > 0 ->
    {ok, [CW | Acc]};
band_chainworks_walk([_Oldest], _CW, _Acc) ->
    {error, snapshot_base_chainwork_too_small_for_band};
band_chainworks_walk([H | Rest], CW, Acc) when CW > 0 ->
    PrevCW = CW - beamchain_pow:compute_work(H#block_header.bits),
    band_chainworks_walk(Rest, PrevCW, [CW | Acc]);
band_chainworks_walk([_H | _Rest], _CW, _Acc) ->
    {error, snapshot_base_chainwork_too_small_for_band}.

%% Status: the pre-base band is header-only and says so (BLOCK_VALID_HEADER,
%% no BLOCK_HAVE_DATA — those bodies are genuinely not on disk).  The base
%% itself is BLOCK_VALID_SCRIPTS because the snapshot IS its post-ConnectBlock
%% state, which is what Core's BLOCK_ASSUMED_VALID means for a snapshot
%% chainstate — but still WITHOUT BLOCK_HAVE_DATA/BLOCK_HAVE_UNDO, because
%% the base's body and undo data were never fetched and claiming otherwise
%% would make getblock/prune promise bytes that do not exist.
write_snapshot_band([], _BaseHeight) ->
    ok;
write_snapshot_band([{Height, Header, CWInt} | Rest], BaseHeight) ->
    Status = case Height =:= BaseHeight of
        true  -> ?BLOCK_VALID_SCRIPTS;
        false -> ?BLOCK_VALID_HEADER
    end,
    Hash = beamchain_serialize:block_hash(Header),
    ok = beamchain_db:store_block_index(Height, Hash, Header,
                                        encode_chainwork(CWInt), Status, 0),
    write_snapshot_band(Rest, BaseHeight).

%% Core validation.cpp:5949 — `index->m_chain_tx_count = au_data.m_chain_tx_count;`
%% The cumulative transaction count up to the base cannot be recomputed from a
%% snapshot (there are no bodies below it); the assumeutxo entry supplies it,
%% and getchaintxstats reads it straight back out.
record_snapshot_base_tx_count(BaseHeight, AuData) ->
    case maps:get(chain_tx_count, AuData, undefined) of
        undefined -> ok;
        Count when is_integer(Count), Count >= 0 ->
            beamchain_db:store_cumulative_tx_count(BaseHeight, Count),
            ok;
        _ -> ok
    end.

%% HASH_SERIALIZED / MuHash over the UTXO set are computed by
%% beamchain_snapshot:compute_utxo_hash_stream/0 and compute_utxo_stats/1
%% after do_flush/1 (handle_call compute_utxo_hash / compute_utxo_muhash).
%% Those walk the chainstate CF one txid group at a time. Do not tab2list
%% ?UTXO_CACHE or call compute_utxo_hash_from_list/1 on this path.

%% Walk one flushed coins snapshot. Runs in the caller, not the
%% chainstate process. {Success, CoinsVisited, Matches}.
fold_scan_snapshot(Snap, ScriptSet, Opts) ->
    try beamchain_db:fold_utxos(
           fun(Coin, Acc) -> scan_visit(Coin, Acc, ScriptSet, Opts) end,
           {0, []},
           [{snapshot, Snap}]) of
        {error, Reason} ->
            error({utxo_scan_failed, Reason});
        {N, Matches} ->
            {true, N, lists:reverse(Matches)}
    catch
        throw:{scantxoutset_abort, {N, Matches}} ->
            {false, N, lists:reverse(Matches)}
    end.

scan_visit({Txid, Vout, #utxo{script_pubkey = SPK} = U}, {N, Acc},
           ScriptSet, Opts) ->
    scantxoutset_fold_hook({Txid, Vout}),
    case scan_aborted(Opts) of
        true ->
            throw({scantxoutset_abort, {N, Acc}});
        false ->
            N1 = N + 1,
            scan_progress(N1, Txid, Opts),
            Acc1 = case sets:is_element(SPK, ScriptSet) of
                       true -> [{Txid, Vout, U} | Acc];
                       false -> Acc
                   end,
            {N1, Acc1}
    end.

scan_aborted(#{aborted := Fun}) when is_function(Fun, 0) ->
    Fun() =:= true;
scan_aborted(_) ->
    false.

scan_progress(N, <<B0:8, B1:8, _/binary>>, #{progress := Fun})
  when is_function(Fun, 1), N rem 256 =:= 0 ->
    Pct = round((B0 * 256 + B1) * 100 / 65536),
    _ = (catch Fun(Pct)),
    ok;
scan_progress(_, _, _) ->
    ok.

scan_note_progress(#{progress := Fun}, Pct) when is_function(Fun, 1) ->
    _ = (catch Fun(Pct)),
    ok;
scan_note_progress(_, _) ->
    ok.

%% Holds Snap until Fun returns, or until the caller dies.
with_utxo_snapshot(Snap, Fun) ->
    Parent = self(),
    Guard = spawn(fun() -> utxo_snapshot_guard(Parent, Snap) end),
    MRef = monitor(process, Guard),
    try Fun()
    after
        Guard ! {release, Parent},
        receive
            {'DOWN', MRef, process, Guard, _} -> ok
        after 10000 ->
            exit(Guard, kill),
            beamchain_db:release_utxo_snapshot(Snap)
        end
    end.

utxo_snapshot_guard(Parent, Snap) ->
    Ref = monitor(process, Parent),
    receive
        {release, Parent} -> ok;
        {'DOWN', Ref, process, Parent, _} -> ok
    end,
    beamchain_db:release_utxo_snapshot(Snap).

%% Park point for the scantxoutset coin walk. Inert unless a test arms
%% beamchain_fault:scantxoutset_fold or BEAMCHAIN_TEST_HOOK_DIR names a
%% scantxoutset.fold file (the regtest reproducer deletes that file to
%% release the first coin).
scantxoutset_fold_hook(Coin) ->
    _ = beamchain_fault:fire(scantxoutset_fold, [Coin]),
    scantxoutset_file_hook().

scantxoutset_file_hook() ->
    case get(scantxoutset_file_hook_done) of
        true -> ok;
        _ ->
            case os:getenv("BEAMCHAIN_TEST_HOOK_DIR") of
                false -> ok;
                "" -> ok;
                Dir ->
                    F = filename:join(Dir, "scantxoutset.fold"),
                    case filelib:is_file(F) of
                        false -> ok;
                        true ->
                            put(scantxoutset_file_hook_done, true),
                            _ = file:write_file(F ++ ".hit", <<>>),
                            wait_scantxoutset_hook_file(F)
                    end
            end
    end.

wait_scantxoutset_hook_file(F) ->
    case filelib:is_file(F) of
        true ->
            timer:sleep(20),
            wait_scantxoutset_hook_file(F);
        false ->
            ok
    end.

%% @doc Run the REAL AssumeUTXO background validation for a loaded
%% snapshot at BaseHeight. This rebuilds the UTXO set from genesis to the
%% base in a SEPARATE coins store (beamchain_bg_validation, with its own
%% private ETS table + aliasing guard), recomputes the HASH_SERIALIZED
%% commitment, and compares it to the hard-coded au_data hash_serialized.
%% The verdict (validated | {invalid, _, _} | {error, _}) is reported back
%% to the chainstate gen_server so getchainstates surfaces it.
%%
%% Mirrors Core ChainstateManager::MaybeCompleteSnapshotValidation
%% (validation.cpp:5967) running over the background chainstate's OWN coins
%% db (validation.cpp:6020 validated_cs.CoinsDB()).
start_background_validation(BaseHeight) ->
    %% Wait briefly for the main chainstate to be fully initialized.
    timer:sleep(1000),
    Network = beamchain_config:network(),
    logger:info("chainstate: starting REAL background validation "
                "(genesis->~B re-derivation in a separate store)",
                [BaseHeight]),
    Result = beamchain_bg_validation:run(Network, BaseHeight),
    %% Report the verdict to the snapshot chainstate gen_server. Core
    %% never leaves this silent: a mismatch is a fatal, observable event.
    catch gen_server:call(?SERVER, {set_snapshot_validation, Result}, 60000),
    case Result of
        {validated, _Hash} ->
            logger:info("chainstate: background validation VALIDATED "
                        "snapshot at height ~B", [BaseHeight]),
            ok;
        {invalid, Computed, Expected} ->
            logger:error("chainstate: background validation found the "
                         "snapshot INVALID at height ~B "
                         "(computed=~p expected=~p) — the active chain is "
                         "built on an unvalidated snapshot",
                         [BaseHeight, Computed, Expected]),
            {error, {snapshot_invalid, BaseHeight}};
        {error, Reason} ->
            logger:warning("chainstate: background validation could not "
                           "complete for height ~B: ~p", [BaseHeight, Reason]),
            {error, Reason}
    end.

%%% ===================================================================
%%% Internal: Block invalidation and reconsideration
%%% ===================================================================

%% @doc Invalidate a block and all its descendants.
%% Disconnects the block from the active chain if present, marks it invalid,
%% and switches to the best valid alternative chain.
do_invalidate_block(Hash, State) ->
    %% Look up the block — check both active-chain and side-branch indexes
    %% (BUG-8 fix: use lookup_block_index_anywhere instead of
    %% get_block_index_by_hash so side-branch blocks are reachable).
    case lookup_block_index_anywhere(Hash) of
        {ok, #{height := BlockHeight, status := Status}} ->
            %% Genesis block cannot be invalidated
            case BlockHeight of
                0 ->
                    {error, cannot_invalidate_genesis};
                _ ->
                    %% Already invalidated?  FAILED_VALID alone is not
                    %% enough: header sync's mark_orphaned_blocks writes the
                    %% same bit on VALID blocks that lost a header reorg, so
                    %% the hash-keyed verdict (is_known_invalid) is what
                    %% says "this block was failed".
                    case (Status band ?BLOCK_FAILED_VALID) =/= 0
                         andalso is_known_invalid(Hash) of
                        true ->
                            %% Already invalid, nothing to do
                            {ok, State};
                        false ->
                            do_invalidate_block_impl(Hash, BlockHeight, State)
                    end
            end;
        not_found ->
            {error, block_not_found}
    end.

do_invalidate_block_impl(Hash, BlockHeight, #state{tip_height = TipHeight} = State) ->
    %% Step 1: Disconnect blocks from tip back to block's parent if needed.
    %% BUG-2 fix: guard with is_on_active_chain(Hash) before disconnecting.
    %% Without this check, a side-branch block at height H would cause the
    %% active chain to be unnecessarily unwound to H-1 even though the active
    %% block at height H is a completely different block.  Core guards with
    %% m_chain.Contains(pindex) before calling DisconnectTip.
    State2 = case TipHeight >= BlockHeight andalso is_on_active_chain(Hash) of
        true ->
            %% Block is on the active chain; disconnect to just before it
            disconnect_to_height(BlockHeight - 1, State);
        false ->
            %% Block is not on the active chain (side branch or ahead of tip)
            State
    end,

    %% Step 2: Mark the block and all its descendants as invalid
    %% (BLOCK_FAILED_VALID in the index AND the hash-keyed verdict that
    %% header sync, block download and every connect path honour).
    mark_block_invalid(Hash, BlockHeight),

    %% Step 3: Find and switch to the best valid chain.  Core keeps
    %% setBlockIndexCandidates in memory; InvalidateBlock only adds the
    %% out-of-chain blocks with at least the new tip's work.  Here the
    %% descendants of the invalidated block are failed, so the only possible
    %% candidates are side-branch entries -- never a walk of the whole
    %% block index (the old find_best_valid_chain read every index entry and
    %% then searched that list linearly per hop).
    {ok, State3} = activate_best_candidate(side_branch_entries(), State2),

    %% Step 4: Core InvalidChainFound -> RecalculateBestHeader.  The best
    %% header can no longer be on the failed branch; without this the header
    %% tip stayed at the old tip, block download (find_start_height /
    %% stale_tip_rearm) re-fetched the invalidated blocks by height and the
    %% next announcement reconnected them (BC-1).
    notify_chain_invalidated(State3),
    {ok, State3}.

%% Tell header sync and block download that a branch was failed by
%% invalidateblock.  Casts: chainstate never waits on either.
notify_chain_invalidated(#state{tip_hash = TipHash, tip_height = TipHeight}) ->
    _ = (catch beamchain_header_sync:best_header_invalidated(TipHash, TipHeight)),
    _ = (catch beamchain_block_sync:chain_invalidated()),
    ok.

side_branch_entries() ->
    case beamchain_db:get_all_side_branch_indexes() of
        {ok, SB} -> SB;
        _ -> []
    end.

%% Core ActivateBestChain over an explicit candidate set: the most-work
%% candidate that has its body, is not failed, and has strictly more work
%% than the active tip is promoted (do_promote_side_branch walks back to the
%% connected chain by block bodies and runs the atomic reorg, whose connects
%% refuse any known-invalid block).  Cost: O(candidates + promoted branch).
activate_best_candidate(Candidates, State) ->
    case best_candidate(Candidates, State) of
        none ->
            {ok, State};
        Best ->
            case do_promote_side_branch(Best, State) of
                {ok, _, State2} ->
                    {ok, State2};
                {error, Reason, _DisconnectedTxs, State2} ->
                    logger:warning("chainstate: activating best chain "
                                   "failed: ~p (on the best valid prefix)",
                                   [Reason]),
                    {ok, State2};
                {error, Reason, RolledBack} ->
                    logger:warning("chainstate: activating best chain "
                                   "failed: ~p (rolled back)", [Reason]),
                    {ok, RolledBack};
                {error, Reason} ->
                    logger:warning("chainstate: activating best chain "
                                   "failed: ~p", [Reason]),
                    {ok, State}
            end
    end.

%% The most-work eligible candidate, or none.
%% Core CBlockIndexWorkComparator (node/blockstorage.cpp:174-192): more work
%% wins, then the lower nSequenceId.  So an equal-work candidate beats the tip
%% when it was received first (reconsiderblock of a block that was displaced
%% by an equal-work branch goes back to it, KB-190).
best_candidate(Candidates, #state{tip_hash = TipHash} = State) ->
    Tip = {tip_chainwork(State), -seq_id(TipHash, State)},
    Eligible = lists:filtermap(fun(#{hash := H}) ->
        case H =/= TipHash andalso lookup_block_index_anywhere(H) of
            {ok, #{status := S, chainwork := CW}}
              when (S band ?BLOCK_FAILED_VALID) =:= 0 ->
                Key = {binary:decode_unsigned(CW, big), -seq_id(H, State)},
                case Key > Tip andalso not is_known_invalid(H)
                     andalso have_block_data(H, S) of
                    true -> {true, {Key, H}};
                    false -> false
                end;
            _ ->
                false
        end
    end, Candidates),
    case Eligible of
        [] -> none;
        _ -> element(2, lists:max(Eligible))
    end.

seq_id(Hash, #state{tip_hash = TipHash, block_seqs = Seqs,
                    precious_seqids = Precious}) ->
    case Precious of
        #{Hash := P} -> P;
        _ ->
            case Seqs of
                #{Hash := N} -> N;
                _ when Hash =:= TipHash -> 0;
                _ -> 1
            end
    end.

%% Give a newly received block the next sequence id.  Only the newest
%% ?MAX_BLOCK_SEQS ids are kept; an older block falls back to the
%% from-disk value, which can only matter for an equal-work tie that deep.
note_received(#block{header = Header}, #state{block_seqs = Seqs,
                                              block_seq_next = N} = State) ->
    Hash = beamchain_serialize:block_hash(Header),
    case Seqs of
        #{Hash := _} ->
            State;
        _ ->
            Seqs1 = case map_size(Seqs) >= ?MAX_BLOCK_SEQS of
                true ->
                    maps:filter(fun(_, V) -> V > N - ?MAX_BLOCK_SEQS div 2 end,
                                Seqs);
                false ->
                    Seqs
            end,
            State#state{block_seqs = Seqs1#{Hash => N},
                        block_seq_next = N + 1}
    end.

%% Core FindMostWorkChain skips a candidate without BLOCK_HAVE_DATA
%% (validation.cpp:3187), and ReceivedBlockTransactions sets that bit as soon
%% as the body is written (:3832).  A submitted side-branch block is stored
%% with its body but its index entry only says VALID_TREE
%% (persist_side_branch_block/4), so ask the block store as well.
have_block_data(_Hash, Status) when (Status band ?BLOCK_HAVE_DATA) =/= 0 ->
    true;
have_block_data(Hash, _Status) ->
    beamchain_db:has_block(Hash) =:= true.

%% Disconnect blocks until tip is at TargetHeight
disconnect_to_height(TargetHeight, #state{tip_height = TipHeight} = State)
  when TipHeight =< TargetHeight ->
    State;
disconnect_to_height(TargetHeight, State) ->
    %% Core InvalidateBlock: DisconnectTip, then MaybeUpdateMempoolForReorg
    %% after EACH disconnected block.
    case disconnect_tip_update_mempool(State) of
        {ok, State2, _Txs} ->
            disconnect_to_height(TargetHeight, State2);
        {error, Reason} ->
            logger:error("chainstate: disconnect failed during invalidation: ~p", [Reason]),
            State
    end.

%% Mark a block and all its descendants as invalid in the block index.
%% Handles both active-chain (height-indexed) and side-branch (hash-keyed)
%% block index entries.
mark_block_invalid(Hash, BlockHeight) ->
    case lookup_block_index_anywhere(Hash) of
        {ok, #{status := Status}} ->
            _ = set_known_invalid(Hash, 1),
            set_block_status(Hash, Status bor ?BLOCK_FAILED_VALID),
            logger:info("chainstate: marked block at height ~B as invalid",
                        [BlockHeight]),

            %% Mark all descendants as invalid
            mark_descendants_invalid(Hash, BlockHeight);
        not_found ->
            ok
    end.

%% P2P consensus-invalid verdict (see invalid_block_found/1). The block is
%% not on the active chain (its connect just failed), so unlike
%% do_invalidate_block nothing is disconnected; the index flags + the
%% hash-keyed verdict are the whole effect.
do_invalid_block_found(Hash) ->
    _ = set_known_invalid(Hash, 1),
    case lookup_block_index_anywhere(Hash) of
        {ok, #{height := Height, status := Status}} ->
            set_block_status(Hash, Status bor ?BLOCK_FAILED_VALID),
            lists:foreach(fun(#{hash := DescHash, status := DS}) ->
                _ = set_known_invalid(DescHash, 1),
                case (DS band ?BLOCK_FAILED_VALID) =:= 0 of
                    true  -> set_block_status(DescHash, DS bor ?BLOCK_FAILED_VALID);
                    false -> ok
                end
            end, find_descendants(Hash, Height)),
            logger:warning("chainstate: block ~s at height ~B is consensus-"
                           "invalid; marked failed with its descendants",
                           [hash_hex(Hash), Height]);
        not_found ->
            logger:warning("chainstate: block ~s is consensus-invalid "
                           "(no index entry); verdict recorded",
                           [hash_hex(Hash)])
    end,
    ok.

%% Persist a block-index status: the height-keyed entry when this block owns
%% its height, else its side-branch entry.
set_block_status(Hash, NewStatus) ->
    case beamchain_db:update_block_status(Hash, NewStatus) of
        ok ->
            ok;
        {error, _} ->
            case beamchain_db:get_side_branch_index(Hash) of
                {ok, SideEntry} ->
                    beamchain_db:store_side_branch_index(
                      Hash, SideEntry#{status => NewStatus});
                _ ->
                    ok
            end
    end.

%% Mark all descendants of a block as invalid (Core marks every block whose
%% ancestor at the invalidated height is the invalidated block).
mark_descendants_invalid(ParentHash, ParentHeight) ->
    lists:foreach(fun(#{hash := DescHash, status := Status}) ->
        %% Core BLOCK_FAILED_CHILD / SetBlockFailureFlags: a descendant of a
        %% failed block is failed too -- recorded hash-keyed so its header
        %% is refused and it is never requested or connected again.
        _ = set_known_invalid(DescHash, 1),
        case (Status band ?BLOCK_FAILED_VALID) =:= 0 of
            true  -> set_block_status(DescHash, Status bor ?BLOCK_FAILED_VALID);
            false -> ok
        end
    end, find_descendants(ParentHash, ParentHeight)),
    ok.

%% All index entries descending from AncestorHash (height AncestorHeight):
%%  - the height-keyed index holds one block per height, so its descendants
%%    are the contiguous run above AncestorHeight whose prev links chain back;
%%  - side-branch entries whose ancestor at AncestorHeight is AncestorHash;
%%  - the height-slot run above each such side entry: a header displaced from
%%    its slot is kept as a side entry (beamchain_db:displaced_entry_ops/5)
%%    while its children above it still own their slots, so that run hangs
%%    off the side entry, not off the contiguous run.
%% The previous implementation rebuilt a list of the WHOLE index for every
%% parent hop of every entry — quadratic in the chain length, i.e. a hung
%% chainstate on a mainnet-sized index.  Each run read here is a run of
%% actual descendants, so the cost stays O(descendants + side entries).
find_descendants(AncestorHash, AncestorHeight) ->
    Run = index_run_above(AncestorHash, AncestorHeight + 1, []),
    Side = case beamchain_db:get_all_side_branch_indexes() of
        {ok, SB} ->
            [E || E = #{height := H} <- SB, H > AncestorHeight,
                  ancestor_at(E, AncestorHeight) =:= AncestorHash];
        _ ->
            []
    end,
    AboveSide = lists:flatmap(
                  fun(#{hash := H, height := Ht}) ->
                          index_run_above(H, Ht + 1, [])
                  end, Side),
    dedup_by_hash(Run ++ Side ++ AboveSide).

dedup_by_hash(Entries) ->
    {Out, _} = lists:foldl(
                 fun(#{hash := H} = E, {Acc, Seen}) ->
                         case sets:is_element(H, Seen) of
                             true -> {Acc, Seen};
                             false -> {[E | Acc], sets:add_element(H, Seen)}
                         end
                 end, {[], sets:new([{version, 2}])}, Entries),
    lists:reverse(Out).

index_run_above(PrevHash, Height, Acc) ->
    case beamchain_db:get_block_index(Height) of
        {ok, #{hash := H, header := #block_header{prev_hash = PrevHash}} = E} ->
            index_run_above(H, Height + 1, [E | Acc]);
        _ ->
            lists:reverse(Acc)
    end.

%% Hash of the ancestor of index entry E at TargetHeight (or undefined).
ancestor_at(#{hash := H, height := Ht}, TargetHeight) when Ht =:= TargetHeight ->
    H;
ancestor_at(#{height := Ht, header := #block_header{prev_hash = Prev}}, TargetHeight)
  when Ht > TargetHeight ->
    case lookup_block_index_anywhere(Prev) of
        {ok, PE} -> ancestor_at(PE#{hash => Prev, height => Ht - 1}, TargetHeight);
        not_found -> undefined
    end;
ancestor_at(_, _) ->
    undefined.

%% (find_best_valid_chain, which read EVERY block-index entry and then
%% searched that list linearly per hop, is gone: invalidate / reconsider
%% activate through activate_best_candidate/2 over an explicit O(fork)
%% candidate set -- Core InvalidateBlock / ResetBlockFailureFlags +
%% ActivateBestChain.)

%% @doc Reconsider a previously invalidated block.
%% Clears the invalid flag from the block and all its descendants/ancestors,
%% then checks if it should become the new best chain.
do_reconsider_block(Hash, State) ->
    case lookup_block_index_anywhere(Hash) of
        {ok, #{height := BlockHeight, status := Status}} ->
            %% Check if the block is actually marked invalid
            case (Status band ?BLOCK_FAILED_VALID) =/= 0 of
                true ->
                    do_reconsider_block_impl(Hash, BlockHeight, State);
                false ->
                    %% Not invalid, nothing to do
                    {ok, State}
            end;
        not_found ->
            {error, block_not_found}
    end.

do_reconsider_block_impl(Hash, BlockHeight, State) ->
    %% Step 1: Clear invalid flag from this block and all related blocks
    %% (Core ResetBlockFailureFlags: the block, its descendants, its
    %% ancestors).  Returns the cleared descendants.
    Cleared = clear_invalid_flags(Hash, BlockHeight),

    %% Step 2: ActivateBestChain.  The candidates are exactly the blocks
    %% whose failure was just lifted (the block and its descendants) plus
    %% the side branches -- O(fork), not a walk of the whole block index.
    {ok, State2} = activate_best_candidate(
                     [#{hash => Hash} | Cleared] ++ side_branch_entries(),
                     State),
    case State2#state.tip_hash =/= State#state.tip_hash of
        true ->
            logger:info("chainstate: reconsidered block at height ~B; "
                        "tip now ~B", [BlockHeight, State2#state.tip_height]);
        false ->
            ok
    end,

    %% Step 3: Core RecalculateBestHeader: the best header may now be a
    %% reconsidered header beyond the connected tip.
    BestHdr = lists:foldl(fun(#{hash := H, height := Ht, chainwork := CW}, {_, _, BW} = Acc) ->
        W = binary:decode_unsigned(CW, big),
        case W > BW of true -> {H, Ht, W}; false -> Acc end
    end, {State2#state.tip_hash, State2#state.tip_height, tip_chainwork(State2)},
       [E || E = #{chainwork := _} <- Cleared]),
    {BH, BHt, _} = BestHdr,
    _ = (catch beamchain_header_sync:best_header_reconsidered(BH, BHt)),
    {ok, State2}.

%% Clear invalid flags from a block and all its ancestors/descendants
%% (Core ResetBlockFailureFlags).  Every write goes to the persisted index,
%% so the reconsideration survives a restart.
clear_invalid_flags(Hash, BlockHeight) ->
    case lookup_block_index_anywhere(Hash) of
        {ok, #{status := BlockStatus} = Entry} ->
            %% Ancestors: a flagged ancestor implies every block between it and
            %% Hash is flagged too (descendants of a failed block are marked),
            %% so the flagged ancestors are the run directly below Hash.
            clear_flagged_ancestors(maps:get(header, Entry)),
            set_block_status(Hash, BlockStatus band (bnot ?BLOCK_FAILED_VALID)),
            clear_known_invalid(Hash),
            Descendants = find_descendants(Hash, BlockHeight),
            lists:foreach(fun(#{hash := DescHash, status := DescStatus}) ->
                clear_known_invalid(DescHash),
                case (DescStatus band ?BLOCK_FAILED_VALID) =/= 0 of
                    true ->
                        set_block_status(DescHash,
                                         DescStatus band (bnot ?BLOCK_FAILED_VALID));
                    false ->
                        ok
                end
            end, Descendants),
            Descendants;
        not_found ->
            []
    end.

clear_flagged_ancestors(#block_header{prev_hash = Prev}) ->
    case lookup_block_index_anywhere(Prev) of
        {ok, #{status := S, header := PHdr}} when (S band ?BLOCK_FAILED_VALID) =/= 0 ->
            set_block_status(Prev, S band (bnot ?BLOCK_FAILED_VALID)),
            clear_known_invalid(Prev),
            clear_flagged_ancestors(PHdr);
        _ ->
            ok
    end;
clear_flagged_ancestors(_) ->
    ok.

%% reconsiderblock lifts a P2P verdict too (Core ResetBlockFailureFlags
%% clears the same nStatus bits the verdict set). Only rewrite a key that
%% exists, so reconsider never grows the meta CF.
clear_known_invalid(Hash) ->
    case is_known_invalid(Hash) of
        true -> _ = set_known_invalid(Hash, 0), ok;
        false -> ok
    end.

%%% ===================================================================
%%% Internal: preciousblock
%%% ===================================================================

%% @doc Mark a block as precious and re-activate the best chain.
%% Faithful port of Bitcoin Core's Chainstate::PreciousBlock
%% (validation.cpp):
%%
%%   if (pindex->nChainWork < m_chain.Tip()->nChainWork) return true; // no-op
%%   if (tip work > nLastPreciousChainwork) nBlockReverseSequenceId = -1;
%%   nLastPreciousChainwork = tip work;
%%   pindex->nSequenceId = nBlockReverseSequenceId;
%%   if (nBlockReverseSequenceId > INT32_MIN) nBlockReverseSequenceId--;
%%   ... add to setBlockIndexCandidates ...
%%   return ActivateBestChain();
%%
%% ActivateBestChain is modelled by force-promoting the precious block's branch
%% through do_promote_side_branch (the same side-branch-overtake machinery the
%% live block-arrival path uses), but allowing an EQUAL-work win — see
%% do_precious_block_impl/3.  The nSequenceId / precious_seqids bookkeeping is
%% retained for Core parity and visibility but is secondary to that forced
%% promotion; it is NOT consulted via find_best_valid_chain, whose height-keyed
%% candidate set cannot see a side-branch competitor in the first place.
do_precious_block(Hash, State) ->
    case lookup_block_index_anywhere(Hash) of
        {ok, Entry} ->
            BlockWork = binary:decode_unsigned(
                          maps:get(chainwork, Entry, <<0:256>>)),
            TipWork = tip_chainwork(State),
            case BlockWork < TipWork of
                true ->
                    %% Core early return: the block has strictly less work
                    %% than the tip, so it cannot be at the tip — nothing to
                    %% do, and (matching Core) the sequence-id counter is left
                    %% untouched. preciousblock returns success (null).
                    {ok, State};
                false ->
                    do_precious_block_impl(Hash, TipWork, State)
            end;
        not_found ->
            {error, block_not_found}
    end.

do_precious_block_impl(Hash, TipWork,
                       #state{last_precious_chainwork = LastPrecCW,
                              block_reverse_sequence_id = RevSeq0,
                              precious_seqids = Precious0} = State) ->
    %% Reset the reverse-sequence counter when the chain has been extended
    %% since the last precious call (Core: tip work > nLastPreciousChainwork).
    RevSeqBase = case TipWork > LastPrecCW of
        true  -> -1;
        false -> RevSeq0
    end,
    %% Assign this block the current (most-favorable) reverse seqid.
    Precious1 = maps:put(Hash, RevSeqBase, Precious0),
    %% Decrement so a *later* preciousblock call (more-negative seqid) wins
    %% over this one, with the INT32_MIN floor (Core's wrap guard).
    RevSeqNext = case RevSeqBase > ?INT32_MIN of
        true  -> RevSeqBase - 1;
        false -> RevSeqBase
    end,
    State1 = State#state{last_precious_chainwork = TipWork,
                         block_reverse_sequence_id = RevSeqNext,
                         precious_seqids = Precious1},
    %% ActivateBestChain (Core PreciousBlock tail): make the precious block win.
    %%
    %% find_best_valid_chain CANNOT be used here: its candidate set is the
    %% height-keyed active index (one block per height = the active chain), so a
    %% side-branch competitor — the exact block preciousblock exists to promote
    %% — is invisible to it and the call would silently no-op.  Instead route the
    %% promotion through the SAME machinery the live block-arrival path uses for a
    %% side-branch overtake (do_promote_side_branch -> build_side_branch_chain_to_
    %% active -> do_reorganize), but WITHOUT maybe_reorg_to_side_branch's strict
    %% '>' chainwork gate, so an EQUAL-work precious branch wins (Core's
    %% PreciousBlock + ActivateBestChain reorg onto an equal-work competitor).
    %% Because each call force-promotes its named branch, a later preciousblock
    %% call naturally overrides an earlier one (the previously-precious tip is now
    %% the side branch and is reorged away) — matching Core's "a later
    %% preciousblock call can override the effect of an earlier one".  The
    %% precious_seqids bookkeeping (set in State1 above) is retained for parity
    %% and visibility but is secondary to this forced promotion (cf. the
    %% committed haskoin/ouroboros ports, which likewise force the reorg).
    case is_on_connected_chain(Hash, State1#state.tip_hash) of
        true ->
            %% Already on the active chain.  Given the work>=tip gate in
            %% do_precious_block/2, the only on-chain block with work >= tip work
            %% is the active tip itself, so ActivateBestChain is a no-op (Core).
            {ok, State1};
        false ->
            case do_promote_side_branch(Hash, State1) of
                {ok, {reorg, DisconnectedTxs}, State2} ->
                    {ok, reorg, DisconnectedTxs, State2};
                {ok, side_branch, State2} ->
                    %% build_side_branch_chain_to_active found nothing to connect
                    %% (block already effectively active) — no tip change.
                    {ok, State2};
                {error, Reason, DisconnectedTxs, State2} ->
                    %% The reorg failed and the best valid prefix was
                    %% activated instead: a tip change all the same.
                    logger:warning("chainstate: preciousblock reorg failed: "
                                   "~p (on the best valid prefix)", [Reason]),
                    {ok, reorg, DisconnectedTxs, State2};
                {error, Reason, RolledBack} ->
                    %% Atomic reorg failed and rolled back to the pre-reorg tip;
                    %% keep the seqid mark (precious persists for a retry).  The
                    %% RPC still returns success, as Core only errors on an
                    %% invalid validation state.
                    logger:warning("chainstate: preciousblock reorg failed: "
                                   "~p (rolled back)", [Reason]),
                    {ok, RolledBack#state{
                        last_precious_chainwork = TipWork,
                        block_reverse_sequence_id = RevSeqNext,
                        precious_seqids = Precious1}};
                {error, Reason} ->
                    logger:error("chainstate: preciousblock reorg failed: ~p",
                                 [Reason]),
                    {ok, State1}
            end
    end.

%% Cumulative work (as an integer) of the current active tip; 0 when there is
%% no tip yet. Used to decide whether the precious block is at/above the tip.
tip_chainwork(#state{tip_hash = undefined}) ->
    0;
tip_chainwork(#state{tip_hash = TipHash}) ->
    case lookup_block_index_anywhere(TipHash) of
        {ok, Entry} ->
            binary:decode_unsigned(maps:get(chainwork, Entry, <<0:256>>));
        not_found ->
            0
    end.

%% @doc Whether a freshly connected tip with header time TipTime should be
%% relayed.  Core's PeerManagerImpl::UpdatedBlockTip returns early while
%% fInitialDownload; on a synced node the deciding clause of
%% IsInitialBlockDownload is the tip age vs DEFAULT_MAX_TIP_AGE (24h,
%% kernel/chainstatemanager_opts.h:24).
-spec should_announce_tip(non_neg_integer(), integer()) -> boolean().
should_announce_tip(TipTime, NowSecs) ->
    TipTime + 24 * 60 * 60 >= NowSecs.
