-module(beamchain_mempool).
-behaviour(gen_server).

%% Transaction memory pool — holds unconfirmed transactions with
%% fee-rate ordering, ancestor/descendant tracking, and RBF support.

-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

%% Dialyzer suppressions for false positives:
%% interpolate_diagram/2: empty-list base case is defensive; dialyzer infers
%% the argument is always non-empty from call sites.
-dialyzer({nowarn_function, interpolate_diagram/2}).

%% API
-export([start_link/0]).

%% Transaction submission
-export([accept_to_memory_pool/1, accept_to_memory_pool/2,
         add_transaction/1, add_transaction/2,
         accept_package/1]).
%% Dry-run variants (testmempoolaccept — validate without mutating mempool)
%% Process-dictionary key for testmempoolaccept package-member outputs.
-define(DRY_RUN_PKG_COINS, beamchain_dry_run_pkg_coins).
%% ...and the same members as mempool entries (txid -> #mempool_entry{}) and
%% the cluster each would join (txid -> [txid]), for the parent/TRUC/cluster
%% gates. Live only for the duration of dry_run_individual_accept/2.
-define(DRY_RUN_PKG_ENTRIES, beamchain_dry_run_pkg_entries).
-define(DRY_RUN_PKG_CLUSTERS, beamchain_dry_run_pkg_clusters).
-export([accept_to_memory_pool_dry_run/1, accept_package_dry_run/1]).
%% Unbroadcast set (Core CTxMemPool::m_unbroadcast_txids).
-export([add_unbroadcast/1, remove_unbroadcast/1, is_unbroadcast/1,
         unbroadcast_count/0]).
%% accept_package/1 plus which txs were admitted together as a CPFP package
%% (submitpackage reports their shared effective feerate).
-export([accept_package_info/1]).

%% Queries
-export([has_tx/1, get_tx/1, get_entry/1, get_wtxid/1]).
-export([find_spending_tx/2]).
-export([get_all_txids/0, get_all_entries/0, get_all_id_pairs/0, get_info/0]).
-export([fold_id_pairs/2]).
-export([get_all_orphans/0]).
-export([get_sorted_by_fee/0]).
-export([get_tx_fee_rate/1]).
-export([get_ancestors/1, get_descendants/1]).

%% Block interaction
-export([remove_for_block/1, remove_for_block_async/1]).
%% Block interaction with full tx data (preferred — enables proper conflict eviction)
-export([remove_for_block_with_txs/1, remove_for_block_with_txs_async/1]).
%% Reorg / invalidateblock: Core MaybeUpdateMempoolForReorg (+ the ConnectTip
%% removeForBlock calls of the same activation step), run synchronously by
%% beamchain_chainstate under its gen_server (the chain lock).
-export([update_for_reorg/2]).

%% Orphan cleanup — W103 BUG-10 + BUG-13 fix
-export([erase_orphans_for_block/1, erase_orphans_for_peer/1]).
%% W125: add_orphan/4 + orphan_count_for_peer/1 exported for unit tests of
%% the per-peer DoS-score eviction policy (not part of the public API).
%% W126: orphan_weight_for_peer/1 + orphan_announcers/1 exported for tests
%% of the byte-weight accounting + multi-announcer set additions.
-export([add_orphan/4, orphan_count_for_peer/1,
         orphan_weight_for_peer/1, orphan_announcers/1]).

%% Maintenance
-export([trim_to_size/1, expire_old/0]).

%% Persistence (Bitcoin Core mempool.dat compatible)
-export([dump_mempool/0, load_mempool/0, get_persistable_entries/0]).
%% Prioritisetransaction / getprioritisedtransactions
%% (Bitcoin Core mapDeltas — txmempool.cpp:630-688, rpc/mining.cpp:502-583).
-export([prioritise_transaction/2, get_prioritised_transactions/0,
         get_fee_delta/1, get_all_deltas/0, get_modified_fee/1,
         get_persistable_entries_with_delta/0]).
%% Internal helpers exported for unit-testing the prioritisation + mining
%% effect at the ETS level (no gen_server / rocksdb / chainstate needed).
-export([do_prioritise_transaction/2, do_prioritise_transaction/3,
         modified_fee_of_entry/1]).

%% UTXO lookups (called externally from validation)
-export([get_mempool_utxo/2]).

%% Cluster mempool API
-export([get_cluster/1, get_cluster_txids/1, get_cluster_linearization/1]).
-export([get_mining_order/0, get_all_clusters/0]).
-export([linearize_cluster/1]).  %% Exported for testing
-export([uf_union/3, uf_get_cluster_members/2]).  %% Union-find utilities for debugging
%% Policy constant accessors — for tests to verify Core parity without include leakage
-export([count_conflict_clusters/1]).
-export([cluster_count_limit/0, cluster_vbytes_limit/0, cluster_weight_limit/0]).
%% W86 eviction constant accessors — for tests (Core parity guards)
-export([incremental_relay_fee_constant/0,
         rolling_fee_halflife_constant/0,
         mempool_expiry_hours_constant/0]).
%% W86 eviction helpers exported for unit tests
-export([compute_chunk_feerate/1]).
%% Core CTxMemPool::DynamicMemoryUsage estimate (the quantity -maxmempool limits)
-export([dynamic_memory_usage/0, entry_dynamic_usage/1]).
-export([txgraph_cluster_usage/2, txgraph_chunk_count/1]).
-export([txns_randomized_replay/3]).
%% Internal functions exported for unit-testing
-export([compute_ancestors_for_test/3,
         check_descendant_limits_for_test/2,
         check_cluster_limits_for_test/2]).

%% TRUC (v3 transaction) policy checks - exported for testing
-export([check_truc_rules/3, check_truc_rules/4]).

%% Ephemeral anchor policy - exported for testing
-export([check_dust/2, find_ephemeral_anchor/2]).

%% Output standardness classifier and check_standard - exported for testing
-export([classify_output_standard/1, check_standard/1]).

%% Witness standardness (IsWitnessStandard) - exported for testing
-export([is_witness_standard/2]).

%% W96 ATMP gates - exported for unit testing
-export([validate_inputs_standardness/2,
         check_tx_inputs_money_range/2,
         is_dust_output/1,
         pre_check_ephemeral_tx/2,
         consensus_script_flags/0,
         check_tx_already_known/1,
         consensus_script_checks/2]).

%% Gate 2a/2b: BIP-339 wtxid/txid duplicate detection — exported for unit testing.
%% Tests seed the ETS table directly (it is public) and call this helper.
-export([lookup_entry_by_wtxid/1, get_tx_by_wtxid/1]).

-ifdef(TEST).
%% Drive the production entry writers (and so the wtxid index) from tests.
-export([test_insert_entry/1, test_remove_entry/1]).
-endif.

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

-define(SERVER, ?MODULE).
%% Core coins.h MEMPOOL_HEIGHT: the height ATMP gives a coin created by an
%% unconfirmed (mempool or package) transaction. Only the sequence-lock
%% check reads it, and maps it to tip+1 exactly as Core's
%% CalculatePrevHeights does.
-define(MEMPOOL_HEIGHT, 16#7FFFFFFF).

%%% -------------------------------------------------------------------
%%% Policy constants
%%% -------------------------------------------------------------------

-define(MIN_RELAY_TX_FEE, 1000).           % 1000 sat/kvB = 1 sat/vB
-define(DUST_RELAY_TX_FEE, 3000).          % 3000 sat/kvB for dust calc
-define(MAX_ORPHAN_TXS, 100).
-define(ORPHAN_TX_EXPIRE_TIME, 1200).      % 20 minutes
%% Per-peer reserved orphan weight (mirrors Core's
%% DEFAULT_RESERVED_ORPHAN_WEIGHT_PER_PEER = 404'000 in
%% bitcoin-core/src/node/txorphanage.h:20). A peer that holds more than
%% this many bytes (BIP-141 tx_weight) of orphans is considered to have
%% exceeded its share and becomes the preferred eviction target — Core's
%% ReservedPeerUsage. The count cap (MAX_ORPHAN_TXS) is unchanged; weight
%% is an additional axis, so a peer hitting EITHER limit qualifies as
%% "worst peer" for eviction. 404000 == 4 * 101000 = 4 max-weight
%% standard transactions (MAX_STANDARD_TX_WEIGHT). Smaller orphans let a
%% peer hold many before triggering the weight gate; larger orphans
%% trigger the gate at fewer items.
-define(ORPHAN_RESERVED_WEIGHT_PER_PEER, 404000).
%% MAX_RBF_EVICTIONS = 100 is now in beamchain_protocol.hrl as ?MAX_RBF_EVICTIONS.
%% Cluster limits — mirrors Bitcoin Core policy/policy.h:72-74 (DEFAULT_CLUSTER_LIMIT=64,
%% DEFAULT_CLUSTER_SIZE_LIMIT_KVB=101).
-define(MAX_CLUSTER_COUNT, 64).            % Max transactions per cluster (Core DEFAULT_CLUSTER_LIMIT)
-define(MAX_CLUSTER_VBYTES, 101000).       % Reported limit in VBYTES (Core rpc/mempool.cpp:1062
                                           % reports limits.cluster_size_vbytes = 101 kvB).
                                           % REPORTING ONLY — the enforcement gate is in weight
                                           % units, see MAX_CLUSTER_WEIGHT below.
%% Enforcement bound, in WEIGHT units.  Core txmempool.cpp:181 constructs the
%% TxGraph with max_cluster_size = cluster_size_vbytes * WITNESS_SCALE_FACTOR,
%% and the per-transaction quantity TxGraph sums is the UNROUNDED sigop-adjusted
%% weight (txmempool.cpp:1017 -> policy.cpp:390 GetSigOpsAdjustedWeight).
%% txgraph.cpp:2059 rejects on `total_size > max_size` (STRICT >).
%%   101000 vB * 4 = 404000 weight units.
%% Accumulating per-tx ceil(w/4) vbytes against 101000 instead would be
%% systematically STRICTER than Core (Sum(ceil(w_i/4)) >= ceil(Sum(w_i)/4)) —
%% up to 48 vB over a 64-tx cluster.  Do not reintroduce per-tx rounding here.
-define(MAX_CLUSTER_WEIGHT, ?MAX_CLUSTER_VBYTES * ?WITNESS_SCALE_FACTOR). % 404000
%% Legacy alias kept for recompute_cluster internal use; must equal MAX_CLUSTER_COUNT.
-define(MAX_CLUSTER_SIZE, 64).

%%% -------------------------------------------------------------------
%%% ETS table names
%%% -------------------------------------------------------------------

-define(MEMPOOL_TXS, mempool_txs).           %% txid -> mempool_entry
%% Rows per ets:select/3 chunk in fold_id_pairs/2.
-define(ID_SCAN_CHUNK, 1000).
%% wtxid -> txid secondary index (Core mapTx's index_by_wtxid). Maintained by
%% insert_entry/1 + remove_entry/1, the only writers that add or drop a
%% ?MEMPOOL_TXS key. lookup_entry_by_wtxid/1 used to emulate it with a
%% full-table ets:match_object: 8 ms at 20k entries, 32 ms at 80k, run by
%% beamchain_sync for EVERY MSG_WTX inv item from EVERY peer -- under box
%% load that alone outran the sync loop and wedged header/block download
%% (mainnet 2026-10-07, 970297 and 970314).
-define(MEMPOOL_WTXID, mempool_wtxid).
-define(MEMPOOL_BY_FEE, mempool_by_fee).     %% ordered {fee_rate, txid}
-define(MEMPOOL_OUTPOINTS, mempool_outpoints). %% {txid, vout} -> spending_txid
-define(MEMPOOL_ORPHANS, mempool_orphans).         %% wtxid -> {tx, expiry, announcers, weight}  (BIP-339 primary key)
-define(MEMPOOL_ORPHAN_BY_TXID, mempool_orphan_by_txid). %% txid -> wtxid  (secondary index)
%% Per-peer DoS eviction (W125 + W126 — mirrors Core TxOrphanage::PeerOrphanInfo).
%%  ORPHAN_PEER_COUNT:  peer_id -> non_neg_integer() — fast O(1) count lookup.
%%  ORPHAN_PEER_WEIGHT: peer_id -> non_neg_integer() — total tx_weight of this
%%                      peer's orphans (Core's UsageByPeer); compared to
%%                      ORPHAN_RESERVED_WEIGHT_PER_PEER (Core's ReservedPeerUsage).
%%  ORPHANS_BY_PEER:    ordered_set keyed by {peer_id, wtxid} so we can scan one
%%                      peer's orphans in O(k) on disconnect or random-evict.
%%
%% W126 (today): orphan record's 3rd field is now an ordsets:ordset(peer_id())
%% (Core's std::set<NodeId> announcers). A single orphan may be announced by
%% multiple peers; the by-peer index has one entry per (peer, wtxid) pair, and
%% the count/weight tables credit each announcer for the same orphan
%% independently (mirrors Core's per-peer accounting where the same orphan
%% contributes to every announcer's UsageByPeer).
-define(MEMPOOL_ORPHAN_PEER_COUNT, mempool_orphan_peer_count).
-define(MEMPOOL_ORPHAN_PEER_WEIGHT, mempool_orphan_peer_weight).
-define(MEMPOOL_ORPHANS_BY_PEER, mempool_orphans_by_peer).

%% Sentinel peer-id for orphans that arrived without a P2P attribution
%% (RPC sendrawtransaction, mempool.dat reload). Treated like any other peer
%% by the DoS-score eviction — `local` will likely accumulate orphans during
%% RPC stress tests, and that's accurate accounting, not a bug.
-define(ORPHAN_LOCAL_PEER, local).
-define(MEMPOOL_CLUSTERS, mempool_clusters). %% cluster_id -> cluster_data
-define(MEMPOOL_TX_CLUSTER, mempool_tx_cluster). %% txid -> cluster_id (+ '$clusters_tab_id')
-define(MEMPOOL_CLUSTERS_BY_FEE, mempool_clusters_by_fee). %% ordered {fee_rate, cluster_id} -> true
-define(MEMPOOL_EPHEMERAL, mempool_ephemeral). %% {parent_txid, anchor_index} -> child_txid
%% mapDeltas — txid -> i64 prioritisetransaction fee delta (signed satoshis).
%% Mirrors Bitcoin Core CTxMemPool::mapDeltas (txmempool.h:299). A txid may
%% have a delta WITHOUT being in ?MEMPOOL_TXS (pre-prioritised, not yet
%% admitted), so this is a separate table — never folded into the entry
%% record (keeps #mempool_entry{} arity stable for the miner's positional copy).
-define(MEMPOOL_UNBROADCAST, mempool_unbroadcast). %% txid -> true (Core m_unbroadcast_txids)
-define(MEMPOOL_DELTAS, mempool_deltas).     %% txid -> integer() (signed sat)
-define(MEMPOOL_USAGE, mempool_usage).       %% total -> integer() (Core DynamicMemoryUsage estimate, bytes)

%%% -------------------------------------------------------------------
%%% Mempool entry record
%%% -------------------------------------------------------------------

-record(mempool_entry, {
    txid              :: binary(),
    wtxid             :: binary(),
    tx                :: #transaction{},
    fee               :: non_neg_integer(),
    size              :: non_neg_integer(),
    vsize             :: non_neg_integer(),
    weight            :: non_neg_integer(),
    fee_rate          :: float(),              %% sat/vB
    time_added        :: integer(),
    height_added      :: integer(),
    ancestor_count    :: non_neg_integer(),
    ancestor_size     :: non_neg_integer(),
    ancestor_fee      :: non_neg_integer(),
    descendant_count  :: non_neg_integer(),
    descendant_size   :: non_neg_integer(),
    descendant_fee    :: non_neg_integer(),
    spends_coinbase   :: boolean(),
    rbf_signaling     :: boolean(),
    %% Sigop-adjusted WEIGHT, unrounded: max(tx_weight, sigop_cost * 20).
    %% Core policy.cpp:390 GetSigOpsAdjustedWeight — this is the per-tx quantity
    %% Core's TxGraph sums for the cluster size limit (txmempool.cpp:1017).
    %% Distinct from `weight` (raw BIP-141 weight, used for block assembly) and
    %% from `vsize` (= ceil(adj_weight/4), used for feerate / RPC / byte accounting).
    adj_weight        :: non_neg_integer()
}).

%%% -------------------------------------------------------------------
%%% Cluster mempool data structures
%%% -------------------------------------------------------------------

%% Cluster data stored in ETS: cluster_id -> cluster_data record
-record(cluster_data, {
    id            :: binary(),             %% cluster identifier (txid of first tx)
    txids         :: [binary()],           %% list of txids in this cluster
    total_fee     :: non_neg_integer(),    %% sum of all fees
    total_vsize   :: non_neg_integer(),    %% sum of all vsizes (feerate / eviction accounting)
    linearization :: [binary()],           %% ordered txids (highest feerate prefix first)
    fee_rate      :: float()               %% aggregate fee rate (total_fee / total_vsize)
    %% NOTE: the cluster SIZE axis (sigop-adjusted weight, gated against
    %% MAX_CLUSTER_WEIGHT) is deliberately NOT cached here.  It is derived on
    %% demand in check_cluster_limits/2 from live ?MEMPOOL_TXS membership, so it
    %% cannot go stale when transactions are evicted (RBF) between the eviction
    %% and the cluster rebuild.  One source of truth: mempool_entry.adj_weight.
}).

%%% -------------------------------------------------------------------
%%% gen_server state
%%% -------------------------------------------------------------------

-record(state, {
    max_size       :: non_neg_integer(),   %% max mempool bytes
    total_bytes    :: non_neg_integer(),   %% current total vbytes
    total_count    :: non_neg_integer(),   %% number of transactions
    %% Union-find: txid -> cluster_id (root txid of cluster)
    union_find     :: map(),               %% txid -> parent_txid (for find)
    cluster_count  :: non_neg_integer(),   %% number of clusters
    zmq_seq        :: non_neg_integer(),   %% ZMQ sequence number for mempool events
    %% Rolling minimum fee rate state (mirrors Bitcoin Core CTxMemPool):
    %%   rollingMinimumFeeRate  — current floor (sat/kvB), decays toward 0 after blocks
    %%   block_since_last_bump  — true after a block lands; triggers decay in GetMinFee
    %%   last_rolling_fee_update — wall-clock second of last decay computation
    %% Core: txmempool.h:196-197, txmempool.cpp:829-858, ROLLING_FEE_HALFLIFE=43200s
    rolling_min_fee    :: float(),         %% sat/kvB (Core rollingMinimumFeeRate)
    block_since_bump   :: boolean(),       %% Core blockSinceLastRollingFeeBump
    last_fee_update    :: integer()        %% Core lastRollingFeeUpdate (unix seconds)
}).

%%% ===================================================================
%%% API
%%% ===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [],
                          [{spawn_opt, [{fullsweep_after, 64}]}]).

%% @doc AcceptToMemoryPool — canonical entry point matching Bitcoin Core naming.
%% Validates and adds a transaction to the mempool with all policy checks
%% including BIP125 RBF, fee-rate validation, script verification, and
%% cluster mempool limits.
-spec accept_to_memory_pool(#transaction{}) -> {ok, binary()} | {error, term()}.
accept_to_memory_pool(Tx) ->
    add_transaction(Tx, ?ORPHAN_LOCAL_PEER).

%% @doc Peer-attributed AcceptToMemoryPool — when a P2P `tx` message arrives the
%% caller passes the originating peer's identity so any resulting orphan can be
%% attributed for DoS-score eviction (W125, mirrors Core TxOrphanage::AddTx).
-spec accept_to_memory_pool(#transaction{}, term()) ->
    {ok, binary()} | {error, term()}.
accept_to_memory_pool(Tx, PeerId) ->
    add_transaction(Tx, PeerId).

%% @doc Submit a transaction to the mempool (local/RPC path — no peer).
-spec add_transaction(#transaction{}) -> {ok, binary()} | {error, term()}.
add_transaction(Tx) ->
    add_transaction(Tx, ?ORPHAN_LOCAL_PEER).

%% @doc Submit a peer-attributed transaction. PeerId is recorded against any
%% resulting orphan so the per-peer DoS eviction policy can blame the right peer.
-spec add_transaction(#transaction{}, term()) ->
    {ok, binary()} | {error, term()}.
add_transaction(Tx, PeerId) ->
    gen_server:call(?SERVER, {add_tx, Tx, PeerId}, 30000).

%% @doc Submit a package of related transactions to the mempool.
%% Transactions must be topologically sorted (parents before children).
%% A child can pay fees for its low-fee parent (CPFP).
-spec accept_package([#transaction{}]) ->
    {ok, [binary()]} | {error, term()}.
accept_package(Package) ->
    gen_server:call(?SERVER, {accept_package, Package}, 60000).

%% @doc accept_package/1 that also reports how the package was admitted.
%% Info is #{cpfp := {Txids, Fee, VSize}} when some txs only entered as a
%% package (they failed the mempool min fee on their own), else #{}.
%% When some members were admitted before the package failed, the error is
%% {error, Reason, #{accepted := Txids, errors := #{Txid => Reason}}}.
-spec accept_package_info([#transaction{}]) ->
    {ok, [binary()], map()} | {error, term()} | {error, term(), map()}.
accept_package_info(Package) ->
    gen_server:call(?SERVER, {accept_package_info, Package}, 60000).

%% @doc Dry-run single-tx validation (testmempoolaccept).
%% Runs all 21 ATMP gates but does NOT insert into any ETS table.
%% Returns {ok, Txid, Wtxid, Fee, VSize, FeeRate} on would-accept,
%% or {error, Reason} on would-reject.
-spec accept_to_memory_pool_dry_run(#transaction{}) ->
    {ok, binary(), binary(), non_neg_integer(), non_neg_integer(), float()} |
    {error, term()}.
accept_to_memory_pool_dry_run(Tx) ->
    gen_server:call(?SERVER, {test_accept_tx, Tx}, 30000).

%% @doc Dry-run package validation (testmempoolaccept with multiple txs).
%% Mirrors Bitcoin Core's ProcessNewPackage(test_accept=true): evaluates
%% the package with CPFP but does NOT write anything to the mempool.
%% Returns {ok, [{Txid, Wtxid, Fee, VSize}]} or {error, Reason}.
-spec accept_package_dry_run([#transaction{}]) ->
    {ok, [{binary(), binary(), non_neg_integer(), non_neg_integer()}]} |
    {error, term()}.
accept_package_dry_run(Package) ->
    gen_server:call(?SERVER, {test_accept_package, Package}, 60000).

%% @doc Check if a transaction is in the mempool.
-spec has_tx(binary()) -> boolean().
has_tx(Txid) ->
    ets:member(?MEMPOOL_TXS, Txid).

%% @doc Get a transaction by txid.
-spec get_tx(binary()) -> {ok, #transaction{}} | not_found.
get_tx(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] -> {ok, Entry#mempool_entry.tx};
        [] -> not_found
    end.

%% @doc Find the mempool transaction (if any) that spends the outpoint
%% (Txid, Vout). Mirrors Bitcoin Core CTxMemPool::GetConflictTx, the
%% mempool reverse-index lookup that backs gettxspendingprevout's
%% mempool-first search: the MEMPOOL_OUTPOINTS table maps a spent outpoint
%% {txid, vout} -> the spending txid, so this is an O(1) lookup followed by
%% a fetch of the spending tx. Returns {ok, #transaction{}} for the
%% spending tx or not_found when no mempool tx spends the outpoint.
-spec find_spending_tx(binary(), non_neg_integer()) ->
    {ok, #transaction{}} | not_found.
find_spending_tx(Txid, Vout)
  when byte_size(Txid) =:= 32, is_integer(Vout), Vout >= 0 ->
    case ets:lookup(?MEMPOOL_OUTPOINTS, {Txid, Vout}) of
        [{{Txid, Vout}, SpendingTxid}] -> get_tx(SpendingTxid);
        [] -> not_found
    end;
find_spending_tx(_, _) -> not_found.

%% @doc Get the full mempool entry for a txid.
-spec get_entry(binary()) -> {ok, #mempool_entry{}} | not_found.
get_entry(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] -> {ok, Entry};
        [] -> not_found
    end.

%% @doc Get the wtxid for a txid (BIP-339: used when building MSG_WTX inv items).
-spec get_wtxid(binary()) -> {ok, binary()} | not_found.
get_wtxid(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] -> {ok, Entry#mempool_entry.wtxid};
        [] -> not_found
    end.

%% @doc Get the fee rate for a transaction in sat/kvB (for BIP133 feefilter).
-spec get_tx_fee_rate(binary()) -> {ok, non_neg_integer()} | not_found.
get_tx_fee_rate(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] ->
            %% fee_rate is in sat/vB, convert to sat/kvB (* 1000)
            FeeRateKvB = round(Entry#mempool_entry.fee_rate * 1000),
            {ok, FeeRateKvB};
        [] ->
            not_found
    end.

%% @doc Get all txids currently in the mempool.
-spec get_all_txids() -> [binary()].
get_all_txids() ->
    [Txid || {Txid, _} <- ets:tab2list(?MEMPOOL_TXS)].

%% @doc Get all entries currently in the mempool.
-spec get_all_entries() -> [#mempool_entry{}].
get_all_entries() ->
    [Entry || {_Txid, Entry} <- ets:tab2list(?MEMPOOL_TXS)].

%% @doc Get all (txid, wtxid) pairs currently in the mempool.
%% Used by the BIP35 mempool-message handler in beamchain_peer_manager
%% to build an inv response without leaking the full #mempool_entry{}
%% record across module boundaries.
-spec get_all_id_pairs() -> [{binary(), binary()}].
get_all_id_pairs() ->
    [{E#mempool_entry.txid, E#mempool_entry.wtxid}
     || {_Txid, E} <- ets:tab2list(?MEMPOOL_TXS)].

%% @doc Fold Fun over every {Txid, Wtxid} in the mempool, in chunks of
%% ?ID_SCAN_CHUNK, without copying any #mempool_entry{} or its tx out of ETS.
%% The match spec projects the two id binaries inside ETS, so the caller's
%% heap holds at most one chunk of pairs at a time, however large the mempool.
%% Used by compact-block reconstruction, which runs once per announcing peer
%% per block and only needs a tx when its short id matches (Core
%% PartiallyDownloadedBlock::InitData walks txmempool's wtxid vector the
%% same way). select/3 continuations fix the table for the traversal, so each
%% entry is visited at most once under concurrent mempool writes.
-spec fold_id_pairs(fun(({binary(), binary()}, Acc) -> Acc), Acc) -> Acc.
fold_id_pairs(Fun, Acc0) ->
    TxsSize = ets:info(?MEMPOOL_TXS, size),
    WtxSize = ets:info(?MEMPOOL_WTXID, size),
    case is_integer(TxsSize) andalso WtxSize =:= TxsSize of
        true ->
            MSW = [{{'$2', '$1'}, [], [{{'$1', '$2'}}]}],
            fold_id_chunks(ets:select(?MEMPOOL_WTXID, MSW, ?ID_SCAN_CHUNK),
                           Fun, Acc0);
        false ->
            MS = [{{'$1', #mempool_entry{wtxid = '$2', _ = '_'}}, [],
                   [{{'$1', '$2'}}]}],
            fold_id_chunks(ets:select(?MEMPOOL_TXS, MS, ?ID_SCAN_CHUNK),
                           Fun, Acc0)
    end.

fold_id_chunks('$end_of_table', _Fun, Acc) ->
    Acc;
fold_id_chunks({Pairs, Cont}, Fun, Acc) ->
    fold_id_chunks(ets:select(Cont), Fun, lists:foldl(Fun, Acc, Pairs)).

%% @doc Get all orphan-pool entries (BIP-339 wtxid-keyed). Returns the raw
%% records as stored by insert_orphan_entry/6:
%%   {Wtxid, Tx, Expiry, Announcers, Weight}
%% where Wtxid is the witness txid (internal byte order), Tx is the decoded
%% #transaction{}, Expiry is the unix second at which the orphan is dropped
%% (add-time + ?ORPHAN_TX_EXPIRE_TIME), Announcers is an ordsets:ordset() of
%% the peer ids that announced the orphan (Core's std::set<NodeId> announcers,
%% W126), and Weight is the cached BIP-141 tx weight.
%%
%% Mirrors the read-only ETS-scan style of get_all_entries/0 / get_all_txids/0
%% (no gen_server round-trip — ?MEMPOOL_ORPHANS is a public named_table).
%% Consumed by the getorphantxs RPC (Core rpc/mempool.cpp::getorphantxs →
%% PeerManager::GetOrphanTransactions, added in Core v28).
-spec get_all_orphans() ->
    [{binary(), #transaction{}, non_neg_integer(),
      ordsets:ordset(term()), non_neg_integer()}].
get_all_orphans() ->
    ets:tab2list(?MEMPOOL_ORPHANS).

%% @doc Get mempool summary info.
-spec get_info() -> map().
get_info() ->
    gen_server:call(?SERVER, get_info).

%% @doc Get mempool entries sorted by descending fee rate.
-spec get_sorted_by_fee() -> [#mempool_entry{}].
get_sorted_by_fee() ->
    %% ordered_set is ascending by key, so collect and reverse.
    %% Each returned entry has its prioritisetransaction delta FOLDED into the
    %% fee/ancestor_fee/fee_rate fields (see apply_delta_to_entry/1) so the
    %% block-template selection in beamchain_miner — which reads those fields
    %% via ancestor_fee_rate/1 and the blockMinFeeRate gate — ranks by the
    %% MODIFIED fee with no miner-side changes. Mirrors Core's mining selection
    %% over GetModifiedFee.
    collect_by_fee_desc(ets:last(?MEMPOOL_BY_FEE), []).

collect_by_fee_desc('$end_of_table', Acc) ->
    lists:reverse(Acc);
collect_by_fee_desc({_FeeRate, Txid} = Key, Acc) ->
    Acc2 = case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, E}] -> [apply_delta_to_entry(E) | Acc];
        [] -> Acc
    end,
    collect_by_fee_desc(ets:prev(?MEMPOOL_BY_FEE, Key), Acc2).

%% Fold any prioritisetransaction delta into a #mempool_entry{}'s fee-bearing
%% fields so downstream fee-rate readers (the miner's block-template
%% selection) see the modified fee. For a single-entry tx (no in-mempool
%% ancestors) the modified fee also replaces ancestor_fee and the cached
%% fee_rate. Multi-ancestor entries keep ancestor_fee on the raw basis (the
%% own-fee slice still reflects the delta) — the cross-ancestor delta fold is
%% a separate follow-up, matching rustoshi's W106 G8 / FIX-72 note. Returns the
%% entry unchanged when there is no delta (fast path).
apply_delta_to_entry(#mempool_entry{txid = Txid, fee = Fee} = E) ->
    case get_fee_delta(Txid) of
        0 ->
            E;
        _Delta ->
            ModFee = modified_fee_of_entry(E),
            VSize = E#mempool_entry.vsize,
            NewFeeRate = case VSize of
                0 -> E#mempool_entry.fee_rate;
                _ -> ModFee / VSize
            end,
            case E#mempool_entry.ancestor_count =< 1 of
                true ->
                    E#mempool_entry{fee = ModFee,
                                    ancestor_fee = ModFee,
                                    fee_rate = NewFeeRate};
                false ->
                    %% Has ancestors: shift ancestor_fee by the own-fee delta
                    %% so the package fee reflects this tx's prioritisation,
                    %% without attempting full cross-ancestor propagation.
                    AncFee = E#mempool_entry.ancestor_fee,
                    NewAncFee = max(0, AncFee + (ModFee - Fee)),
                    E#mempool_entry{fee = ModFee,
                                    ancestor_fee = NewAncFee,
                                    fee_rate = NewFeeRate}
            end
    end.

%% @doc Remove confirmed transactions from the mempool (synchronous).
%%
%% NOTE: this txid-only variant cannot perform Core-equivalent conflict
%% eviction — it has no way to compute which outpoints the confirmed txs
%% spent.  See remove_for_block_with_txs/1 for the preferred path.
-spec remove_for_block([binary()]) -> ok.
remove_for_block(Txids) ->
    gen_server:call(?SERVER, {remove_for_block, Txids}, 30000).

%% @doc Asynchronous variant: cast so the caller does not block on the
%% mempool gen_server and cannot trigger a chainstate ↔ mempool deadlock.
%% Used from beamchain_chainstate's connect-block path (W93/B3), mirroring
%% Bitcoin Core's ConnectTip post-step `m_mempool->removeForBlock(...)`
%% (validation.cpp:3073-3076).  An empty list short-circuits (no message).
-spec remove_for_block_async([binary()]) -> ok.
remove_for_block_async([]) ->
    ok;
remove_for_block_async(Txids) ->
    gen_server:cast(?SERVER, {remove_for_block, Txids}).

%% @doc Remove confirmed transactions from the mempool, supplying the full
%% block transactions so we can also evict mempool conflicts (txs that
%% double-spend an outpoint just consumed by the block).
%% Mirrors Bitcoin Core CTxMemPool::removeForBlock(vtx, height) which
%% iterates `tx->vin` to feed `removeConflicts` (txmempool.cpp:419).
-spec remove_for_block_with_txs([#transaction{}]) -> ok.
remove_for_block_with_txs(Txs) ->
    gen_server:call(?SERVER, {remove_for_block_with_txs, Txs}, 30000).

%% @doc Async variant of remove_for_block_with_txs. Preferred path from
%% chainstate's connect-block hook — avoids chainstate↔mempool deadlock.
-spec remove_for_block_with_txs_async([#transaction{}]) -> ok.
remove_for_block_with_txs_async([]) ->
    ok;
remove_for_block_with_txs_async(Txs) ->
    gen_server:cast(?SERVER, {remove_for_block_with_txs, Txs}).

%% @doc Bring the mempool back in line with the chain after blocks were
%% disconnected (reorg, invalidateblock, a header-driven rollback) and/or
%% connected as part of the same activation step.
%%
%% ConnectedBlocks: the NON-coinbase txs of every block connected in this
%% step, one list per block, in connect order (Core ConnectTip ->
%% removeForBlock, run here because beamchain defers it to the end of an
%% atomic reorg). Disconnected: the non-coinbase txs of the disconnected
%% blocks, EARLIEST CONFIRMED FIRST (Core iterates the disconnectpool in
%% reverse: queuedTx.get<insertion_order>().rbegin()).
%%
%% Mirrors Core validation.cpp MaybeUpdateMempoolForReorg(fAddToMempool=true):
%%   1. each disconnected tx not confirmed again is re-accepted through the
%%      normal ATMP with bypass_limits (no fee floor / cluster limit, every
%%      other check); a tx that fails is removeRecursive'd -- its in-mempool
%%      descendants go with it;
%%   2. UpdateTransactionsFromBlock: in-mempool children of re-added txs are
%%      kept and re-linked to their re-added parents;
%%   3. removeForReorg: every entry that is non-final at tip+1 (BIP113),
%%      sequence-locked at tip+1 (BIP68), spends an immature coinbase or a
%%      coin that no longer exists is removed with all its descendants;
%%   4. LimitMempoolSize.
%% Synchronous: when this returns, the mempool agrees with the chain tip.
-spec update_for_reorg([[#transaction{}]], [#transaction{}]) -> ok.
update_for_reorg(ConnectedBlocks, Disconnected) ->
    gen_server:call(?SERVER, {update_for_reorg, ConnectedBlocks, Disconnected},
                    600000).

%% @doc Trim mempool to fit within MaxBytes.
-spec trim_to_size(non_neg_integer()) -> ok.
trim_to_size(MaxBytes) ->
    gen_server:call(?SERVER, {trim_to_size, MaxBytes}, 30000).

%% @doc Expire transactions older than 14 days.
-spec expire_old() -> non_neg_integer().
expire_old() ->
    gen_server:call(?SERVER, expire_old, 30000).

%% @doc Dump the current mempool to <datadir>/mempool.dat (Bitcoin
%% Core-compatible binary format). Synchronous; safe to call from RPC
%% or shutdown.
-spec dump_mempool() -> {ok, non_neg_integer()} | {error, term()}.
dump_mempool() ->
    beamchain_mempool_persist:dump().

%% @doc Load <datadir>/mempool.dat and re-submit its transactions to the
%% running mempool. Returns a stats map: #{accepted, expired, failed,
%% already, total}.
-spec load_mempool() -> {ok, map()} | {error, term()}.
load_mempool() ->
    beamchain_mempool_persist:load().

%% @doc Snapshot the current mempool as `[{#transaction{}, Time}]` for
%% the persist module. Hides the private #mempool_entry{} record from
%% callers so they don't need an `-include` of beamchain_mempool's
%% internals.
-spec get_persistable_entries() -> [{#transaction{}, integer()}].
get_persistable_entries() ->
    [{E#mempool_entry.tx, E#mempool_entry.time_added}
     || {_Txid, E} <- ets:tab2list(?MEMPOOL_TXS)].

%% @doc Snapshot the mempool as `[{#transaction{}, Time, FeeDelta}]` so the
%% persist module can write each tx's nFeeDelta (the in-mempool slice of
%% mapDeltas) into mempool.dat, matching Bitcoin Core's
%% DumpMempool (node/mempool_persist.cpp) which serializes
%% `e.GetFee() - e.GetModifiedFee()`'s inverse, i.e. the applied delta.
-spec get_persistable_entries_with_delta() ->
    [{#transaction{}, integer(), integer()}].
get_persistable_entries_with_delta() ->
    [{E#mempool_entry.tx, E#mempool_entry.time_added,
      get_fee_delta(Txid)}
     || {Txid, E} <- ets:tab2list(?MEMPOOL_TXS)].

%%% ===================================================================
%%% Prioritisetransaction / getprioritisedtransactions (mapDeltas)
%%% Mirrors Bitcoin Core:
%%%   CTxMemPool::PrioritiseTransaction      (txmempool.cpp:630-655)
%%%   CTxMemPool::GetPrioritisedTransactions (txmempool.cpp:673-688)
%%%   CTxMemPoolEntry::GetModifiedFee        (kernel/mempool_entry.h)
%%% ===================================================================

%% @doc Stack a prioritisetransaction fee delta onto `Txid` (signed satoshis).
%% Saturating-additive onto any existing delta; erases the entry on net-zero;
%% updates the live mining/eviction ordering for an in-mempool tx; persists.
%% Returns the new cumulative delta. Core: PrioritiseTransaction.
-spec prioritise_transaction(binary(), integer()) -> integer().
prioritise_transaction(Txid, FeeDelta) ->
    gen_server:call(?SERVER, {prioritise_transaction, Txid, FeeDelta}, 30000).

%% @doc Snapshot of every tracked prioritisetransaction delta, with mempool
%% membership and the modified fee for in-mempool txs. Shape mirrors Core's
%% `delta_info` vector consumed by the getprioritisedtransactions RPC:
%%   [{Txid :: binary(), Delta :: integer(),
%%     InMempool :: boolean(), ModifiedFee :: integer() | undefined}]
%% ModifiedFee is `undefined` exactly when InMempool is false.
-spec get_prioritised_transactions() ->
    [{binary(), integer(), boolean(), integer() | undefined}].
get_prioritised_transactions() ->
    [begin
         case ets:lookup(?MEMPOOL_TXS, Txid) of
             [{Txid, Entry}] ->
                 %% RPC display uses the SIGNED modified fee (Core GetModifiedFee,
                 %% can be negative); selection/eviction keep the floored value.
                 {Txid, Delta, true, modified_fee_signed_of_entry(Entry)};
             [] ->
                 {Txid, Delta, false, undefined}
         end
     end
     || {Txid, Delta} <- ets:tab2list(?MEMPOOL_DELTAS)].

%% @doc Current cumulative prioritise delta for `Txid` (0 if none). Pure ETS
%% read — safe from any process. Core: ApplyDelta lookup (txmempool.cpp:657).
-spec get_fee_delta(binary()) -> integer().
get_fee_delta(Txid) ->
    %% Tolerate a missing table: the deltas ets is created by the mempool
    %% gen_server; callers that run before it (or direct-call test drivers)
    %% semantically have "no delta set" = 0.  A badarg here crashed every
    %% fee-sorted read on the bare-ets path (eunit triage 2026-08-27).
    case ets:info(?MEMPOOL_DELTAS) of
        undefined -> 0;
        _ ->
            case ets:lookup(?MEMPOOL_DELTAS, Txid) of
                [{Txid, Delta}] -> Delta;
                [] -> 0
            end
    end.

%% @doc All `{Txid, Delta}` pairs in mapDeltas (used by the persist module's
%% deltas trailer). Core: the mapDeltas dump in node/mempool_persist.cpp.
-spec get_all_deltas() -> [{binary(), integer()}].
get_all_deltas() ->
    ets:tab2list(?MEMPOOL_DELTAS).

%% @doc Modified fee of an in-mempool tx by txid (base fee + delta, floored at
%% 0). Returns not_found if the tx is not in the mempool. Core: GetModifiedFee.
-spec get_modified_fee(binary()) -> {ok, integer()} | not_found.
get_modified_fee(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] -> {ok, modified_fee_of_entry(Entry)};
        [] -> not_found
    end.

%% @doc Modified fee for a #mempool_entry{} = base fee + delta, floored at 0
%% (Core never lets the modified fee go negative for selection purposes;
%% GetModifiedFee returns a CAmount that mining/eviction treats as the
%% effective absolute fee). Pure — reads ?MEMPOOL_DELTAS by the entry's txid.
-spec modified_fee_of_entry(#mempool_entry{}) -> non_neg_integer().
modified_fee_of_entry(#mempool_entry{txid = Txid, fee = Fee}) ->
    Delta = get_fee_delta(Txid),
    max(0, Fee + Delta).

%% @doc SIGNED modified fee = base fee + delta, NOT floored — Core's
%% GetModifiedFee/m_modified_fee is a signed CAmount (nFee + nFeeDelta,
%% txmempool.h:120-128) and that exact value is what getprioritisedtransactions
%% reports (rpc/mining.cpp:574). Used for the RPC display ONLY; selection +
%% eviction keep the floored modified_fee_of_entry/1 (rustoshi-parity clamp).
-spec modified_fee_signed_of_entry(#mempool_entry{}) -> integer().
modified_fee_signed_of_entry(#mempool_entry{txid = Txid, fee = Fee}) ->
    Fee + get_fee_delta(Txid).

%% @doc Look up a mempool UTXO (output created by a mempool tx).
-spec get_mempool_utxo(binary(), non_neg_integer()) ->
    {ok, #utxo{}} | not_found.
get_mempool_utxo(Txid, Vout) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] ->
            Outputs = (Entry#mempool_entry.tx)#transaction.outputs,
            case Vout < length(Outputs) of
                true ->
                    Out = lists:nth(Vout + 1, Outputs),
                    {ok, #utxo{
                        value = Out#tx_out.value,
                        script_pubkey = Out#tx_out.script_pubkey,
                        is_coinbase = false,
                        height = 0   %% unconfirmed
                    }};
                false ->
                    not_found
            end;
        [] ->
            not_found
    end.

%%% ===================================================================
%%% Unbroadcast set
%%% ===================================================================
%% Core: a tx submitted through sendrawtransaction / submitpackage is added
%% to m_unbroadcast_txids (node/transaction.cpp BroadcastTransaction ->
%% AddUnbroadcastTx) and stays there until a peer requests it with getdata
%% (net_processing.cpp ProcessGetData -> RemoveUnbroadcastTx), it is mined,
%% or it leaves the pool (txmempool.cpp removeUnchecked).  getmempoolentry
%% reports `unbroadcast` and getmempoolinfo `unbroadcastcount` from it.

%% @doc Mark Txid unbroadcast.  Ignored unless Txid is in the pool (Core
%% AddUnbroadcastTx asserts the same via the callers).
-spec add_unbroadcast(binary()) -> ok.
add_unbroadcast(Txid) ->
    case ets:info(?MEMPOOL_UNBROADCAST) =/= undefined andalso
         ets:member(?MEMPOOL_TXS, Txid) of
        true ->
            ets:insert(?MEMPOOL_UNBROADCAST, {Txid, true}),
            %% A concurrent removal between the check and the insert would
            %% leave a stale flag (and a permanently high count); re-check.
            case ets:member(?MEMPOOL_TXS, Txid) of
                true -> ok;
                false -> ets:delete(?MEMPOOL_UNBROADCAST, Txid), ok
            end;
        false -> ok
    end.

-spec remove_unbroadcast(binary()) -> ok.
remove_unbroadcast(Txid) ->
    catch ets:delete(?MEMPOOL_UNBROADCAST, Txid),
    ok.

-spec is_unbroadcast(binary()) -> boolean().
is_unbroadcast(Txid) ->
    try ets:member(?MEMPOOL_UNBROADCAST, Txid) catch _:_ -> false end.

-spec unbroadcast_count() -> non_neg_integer().
unbroadcast_count() ->
    try ets:info(?MEMPOOL_UNBROADCAST, size) of
        N when is_integer(N) -> N;
        _ -> 0
    catch _:_ -> 0 end.

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

%% Create a named table only if it is not already there. Unguarded ets:new/2
%% in a gen_server init/1 turns a pre-existing public table into a badarg
%% crash; see the note in init/1.
ensure_table(Name, Opts) ->
    case ets:info(Name) of
        undefined -> ets:new(Name, Opts);
        _ -> Name
    end.

init([]) ->
    %% Trap exits so a supervisor-initiated shutdown runs terminate/2,
    %% which dumps mempool.dat (warm-restart parity with Bitcoin Core).
    %% Without this flag the gen_server is killed outright on the
    %% supervisor's exit signal and terminate/2 — the dump — never runs,
    %% silently losing the whole mempool across every restart. Pairs with
    %% the shutdown=>30000 timeout on the mempool child_spec in
    %% beamchain_node_sup so the dump has time to complete.
    process_flag(trap_exit, true),
    %% Create ETS tables
    %% Guarded create: these are `public' named tables, so another process
    %% (an eunit fixture, most often) may already have created them. An
    %% unguarded ets:new/2 raises badarg inside init/1; under eunit that kills
    %% the test process and CANCELS every module queued after it. Same idiom
    %% as beamchain_db:805 / beamchain_peer_manager:789.
    ensure_table(?MEMPOOL_TXS, [set, public, named_table,
                                {read_concurrency, true},
                                {write_concurrency, true}]),
    ensure_table(?MEMPOOL_WTXID, [set, public, named_table,
                                  {read_concurrency, true},
                                  {write_concurrency, true}]),
    ensure_table(?MEMPOOL_BY_FEE, [ordered_set, public, named_table]),
    ensure_table(?MEMPOOL_OUTPOINTS, [set, public, named_table,
                                      {write_concurrency, true}]),
    ensure_table(?MEMPOOL_ORPHANS, [set, public, named_table]),
    ensure_table(?MEMPOOL_ORPHAN_BY_TXID, [set, public, named_table]),
    ensure_table(?MEMPOOL_ORPHAN_PEER_COUNT, [set, public, named_table]),
    ensure_table(?MEMPOOL_ORPHAN_PEER_WEIGHT, [set, public, named_table]),
    ensure_table(?MEMPOOL_ORPHANS_BY_PEER, [ordered_set, public, named_table]),
    ensure_table(?MEMPOOL_CLUSTERS, [set, public, named_table,
                                     {read_concurrency, true}]),
    ensure_table(?MEMPOOL_TX_CLUSTER, [set, public, named_table,
                                       {read_concurrency, true}]),
    ensure_table(?MEMPOOL_CLUSTERS_BY_FEE, [ordered_set, public, named_table]),
    ensure_cluster_indexes(),
    ensure_table(?MEMPOOL_EPHEMERAL, [set, public, named_table]),
    ensure_table(?MEMPOOL_UNBROADCAST, [set, public, named_table,
                                        {read_concurrency, true}]),
    ensure_table(?MEMPOOL_DELTAS, [set, public, named_table,
                                   {read_concurrency, true}]),
    ensure_table(?MEMPOOL_USAGE, [set, public, named_table,
                                  {read_concurrency, true}]),
    reset_dynamic_usage(),

    %% Schedule periodic orphan expiry
    erlang:send_after(60000, self(), expire_orphans),

    %% Defer mempool.dat load until after the supervision tree has
    %% finished booting (chainstate, sig cache, etc.). 5s is generous
    %% but well below any user-visible RPC latency, and keeps the
    %% startup path identical for fresh datadirs (no file = no-op).
    erlang:send_after(5000, self(), load_persisted),

    logger:info("mempool: initialized"),
    {ok, #state{
        max_size = beamchain_config:maxmempool_bytes(),
        total_bytes = 0,
        total_count = 0,
        union_find = #{},
        cluster_count = 0,
        zmq_seq = 0,
        rolling_min_fee = 0.0,
        block_since_bump = false,
        last_fee_update = rolling_fee_now()
    }}.

handle_call({add_tx, Tx, PeerId}, _From, State) ->
    case beamchain_fatal:is_aborted() of
        true ->
            %% Gate 6: latched node (beamchain_fatal, Core AbortNode) --
            %% refuse; nothing remembered as rejected, nobody punished.
            {reply, {error, beamchain_fatal:refusal()}, State};
        false ->
            handle_add_tx(Tx, PeerId, State)
    end;
%% Backwards-compat clause for any in-flight {add_tx, Tx} message that crosses
%% a code-upgrade boundary or an older external caller. Attributes to ?ORPHAN_LOCAL_PEER.
handle_call({add_tx, Tx}, From, State) ->
    handle_call({add_tx, Tx, ?ORPHAN_LOCAL_PEER}, From, State);

handle_call({accept_package, Package}, _From, State) ->
    case beamchain_fatal:is_aborted() of
        true ->
            %% Gate 6: latched node -- refuse (see add_tx above).
            {reply, {error, beamchain_fatal:refusal()}, State};
        false ->
            handle_accept_package(Package, State, false)
    end;

handle_call({accept_package_info, Package}, _From, State) ->
    case beamchain_fatal:is_aborted() of
        true ->
            {reply, {error, beamchain_fatal:refusal()}, State};
        false ->
            handle_accept_package(Package, State, true)
    end;

%% Dry-run: validate a single tx through all 21 ATMP gates without
%% writing to any ETS table.  State is never mutated (reply uses
%% the original State regardless of outcome).
handle_call({test_accept_tx, Tx}, _From, State) ->
    case do_add_transaction_dry_run(Tx, State) of
        {ok, Txid, Wtxid, Fee, VSize, FeeRate} ->
            {reply, {ok, Txid, Wtxid, Fee, VSize, FeeRate}, State};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

%% Dry-run: validate a package through the full CPFP path without
%% writing to any ETS table.
handle_call({test_accept_package, Package}, _From, State) ->
    case do_accept_package_dry_run(Package, State) of
        {ok, Results} ->
            {reply, {ok, Results}, State};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_call(get_info, _From, State) ->
    {MinFee, State2} = get_min_fee(State),
    Info = #{
        size => State#state.total_count,
        bytes => State#state.total_bytes,
        max_size => State#state.max_size,
        min_fee => MinFee
    },
    {reply, Info, State2};

handle_call({remove_for_block, Txids}, _From, State) ->
    State2 = do_remove_for_block(Txids, State),
    {reply, ok, State2};

handle_call({remove_for_block_with_txs, Txs}, _From, State) ->
    State2 = do_remove_for_block_with_txs(Txs, State),
    {reply, ok, State2};

handle_call({update_for_reorg, ConnectedBlocks, Disconnected}, _From, State) ->
    {reply, ok, do_update_for_reorg(ConnectedBlocks, Disconnected, State)};

handle_call({trim_to_size, MaxBytes}, _From, State) ->
    State2 = do_trim_to_size(MaxBytes, State),
    {reply, ok, State2};

handle_call(expire_old, _From, State) ->
    {Count, State2} = do_expire_old(State),
    {reply, Count, State2};

handle_call({get_cluster, Txid}, _From, #state{union_find = UF} = State) ->
    case maps:is_key(Txid, UF) of
        true ->
            {Root, UF2} = uf_find(Txid, UF),
            {reply, {ok, Root}, State#state{union_find = UF2}};
        false ->
            {reply, not_found, State}
    end;

%% prioritisetransaction — stack a fee delta and, for an in-mempool tx,
%% refresh its cluster so the new modified fee immediately drives mining
%% selection (get_sorted_by_fee) AND eviction (cluster fee_rate / tail
%% linearization). Core: PrioritiseTransaction (txmempool.cpp:630-655).
handle_call({prioritise_transaction, Txid, FeeDelta}, _From, State) ->
    {NewDelta, State2} = do_prioritise_transaction({Txid, FeeDelta}, State),
    {reply, NewDelta, State2};

handle_call(get_prioritised_transactions, _From, State) ->
    {reply, get_prioritised_transactions(), State};

handle_call(_Request, _From, State) ->
    {reply, {error, not_implemented}, State}.

handle_add_tx(Tx, PeerId, State) ->
    case do_add_transaction(Tx, PeerId, State) of
        {ok, Txid, State2} ->
            %% Mirror Core AcceptToMemoryPool → LimitMempoolSize (validation.cpp):
            %% after a successful single-tx admission, trim the pool back down to
            %% the configured cap.  Relay policy only — never changes the validity
            %% of the just-admitted tx (it may evict the lowest-feerate tails,
            %% which can include this tx if it is the new worst).  Uses the
            %% configured max_size (the live analogue of m_opts.max_size_bytes),
            %% reusing do_trim_to_size/2 exactly as the trim_to_size RPC handler does.
            State3 = do_trim_to_size(State2#state.max_size, State2),
            {reply, {ok, Txid}, State3};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end.

handle_accept_package(Package, State, WithInfo) ->
    case do_accept_package(Package, State) of
        {ok, Txids, Info, State2} ->
            %% Mirror Core: package admission (ProcessNewPackage) is followed by
            %% LimitMempoolSize.  Trim once, after the whole package has landed,
            %% so we never double-apply per-tx within a single package operation.
            State3 = do_trim_to_size(State2#state.max_size, State2),
            case WithInfo of
                true  -> {reply, {ok, Txids, Info}, State3};
                false -> {reply, {ok, Txids}, State3}
            end;
        {partial, Reason, Info, State2} ->
            %% Some members were admitted before the package failed (Core's
            %% ProcessNewPackage keeps every individually-valid member).  The
            %% admitted ones live in ETS, so their accounting in State2 must
            %% survive the error reply.
            State3 = do_trim_to_size(State2#state.max_size, State2),
            case WithInfo of
                true  -> {reply, {error, Reason, Info}, State3};
                false -> {reply, {error, Reason}, State3}
            end;
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end.

%% Asynchronous remove_for_block (W93/B3 — invoked from chainstate's
%% connect-block path to avoid the synchronous chainstate↔mempool
%% deadlock).  Just reuses the existing synchronous handler logic.
handle_cast({remove_for_block, Txids}, State) ->
    State2 = do_remove_for_block(Txids, State),
    {noreply, State2};
%% Async variant of remove_for_block_with_txs — preferred path from
%% chainstate connect-block hook because it carries the full block
%% transactions, enabling proper double-spend conflict eviction.
handle_cast({remove_for_block_with_txs, Txs}, State) ->
    State2 = do_remove_for_block_with_txs(Txs, State),
    {noreply, State2};
%% Async orphan-promotion-after-block — cast from
%% erase_orphans_for_block/1 so promotion runs in a context that has
%% access to State (previously called add_transaction/1 directly which
%% gen_server:calls SELF → calling_self exception → cascade restart;
%% see CORE-PARITY-AUDIT/_bug-reports/beamchain-getblockcount-fails-
%% 2026-05-24.md). Fold each block-txid through reprocess_orphans/2,
%% threading State so promoted-orphan mutations accumulate.
handle_cast({reprocess_orphans_for_block, BlockTxids}, State) ->
    State2 = lists:foldl(
        fun(Txid, AccState) -> reprocess_orphans(Txid, AccState) end,
        State,
        BlockTxids),
    {noreply, State2};
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(expire_orphans, State) ->
    do_expire_orphans(),
    erlang:send_after(60000, self(), expire_orphans),
    {noreply, State};

handle_info(load_persisted, State) ->
    %% Best-effort: missing file is normal on a fresh datadir.
    case beamchain_mempool_persist:load() of
        {ok, Stats} ->
            logger:info("mempool: loaded mempool.dat ~p", [Stats]);
        {error, no_file} ->
            ok;
        {error, Reason} ->
            logger:warning("mempool: load failed: ~p", [Reason])
    end,
    {noreply, State};

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    Size = ets:info(?MEMPOOL_TXS, size),
    %% Persist mempool.dat on graceful shutdown so we can warm-restart
    %% with the same set of unconfirmed txs (matches Bitcoin Core).
    case Size > 0 of
        true ->
            try beamchain_mempool_persist:dump() of
                {ok, N} ->
                    logger:info("mempool: dumped ~B txs to mempool.dat", [N]);
                {error, R} ->
                    logger:warning("mempool: dump failed: ~p", [R])
            catch
                Class:Err ->
                    logger:warning("mempool: dump crashed: ~p:~p",
                                   [Class, Err])
            end;
        false ->
            ok
    end,
    logger:info("mempool: shutting down (~B transactions)", [Size]),
    ok.

%%% ===================================================================
%%% Internal: add transaction
%%% ===================================================================

%% Backwards-compat shim — callers without peer attribution land on `local`.
do_add_transaction(Tx, State) ->
    do_add_transaction(Tx, ?ORPHAN_LOCAL_PEER, State).

do_add_transaction(Tx, PeerId, State) ->
    do_add_transaction(Tx, PeerId, State, #{}).

%% Opts:
%%   bypass_limits => true  -- Core ATMP m_bypass_limits, used only for the
%%       reorg re-accept (MaybeUpdateMempoolForReorg): no fee-rate floor, no
%%       cluster limit unless enforce_cluster_limits => true (LimitMempoolSize
%%       runs afterwards), and a tx with a missing input is a plain failure,
%%       never an orphan.
%%   notify => false        -- re-linking an entry that was already in the
%%       pool (UpdateTransactionsFromBlock): no ZMQ add / fee-estimator track.
do_add_transaction(Tx, PeerId, State, Opts) ->
    Bypass = maps:get(bypass_limits, Opts, false),
    Notify = maps:get(notify, Opts, true),
    Txid = beamchain_serialize:tx_hash(Tx),
    Wtxid = beamchain_serialize:wtx_hash(Tx),

    try
        %% W96 GATE 1: basic structure check (Core CheckTransaction).
        case beamchain_validation:check_transaction(Tx) of
            ok -> ok;
            {error, E} -> throw({validation, E})
        end,

        %% W96 GATE 1b: coinbase rejected — coinbase is only valid in a block.
        %% Core validation.cpp:803-804: TX_CONSENSUS "coinbase".
        is_coinbase_tx(Tx#transaction.inputs)
            andalso throw('bad-txns-coinbase'),

        %% W96 GATE 2a: exists(wtxid) — exact tx already in mempool.
        %% Core validation.cpp:823-826: TX_CONFLICT "txn-already-in-mempool".
        case lookup_entry_by_wtxid(Wtxid) of
            {ok, _Existing} -> throw('txn-already-in-mempool');
            not_found -> ok
        end,
        %% W96 GATE 2b: exists(txid) but wtxid differs — same-txid-different-witness.
        %% Core validation.cpp:826-829: TX_CONFLICT "txn-same-nonwitness-data-in-mempool".
        case ets:lookup(?MEMPOOL_TXS, Txid) of
            [{_, _OtherEntry}] ->
                %% A tx with the same txid but a different wtxid is already in
                %% the mempool (witness was mutated).  Distinct error class.
                throw('txn-same-nonwitness-data-in-mempool');
            [] -> ok
        end,

        %% W96 GATE 3: check standardness (weight, version, scriptSig, OP_RETURN budget).
        check_standard(Tx),

        %% W96 GATE 4: IsFinalTx (BIP-113) — reject non-final transactions.
        %% Mempool holds txs for the *next* block, so we check against height+1 and
        %% the current chain MTP (MEDIAN_TIME_PAST of the last 11 blocks) per BIP-113.
        %% Mirrors Bitcoin Core MemPoolAccept::PreChecks → CheckFinalTxAtTip.
        {ok, {TipHash, TipHeight}} = beamchain_chainstate:get_tip(),
        Mtp = tip_mtp(),
        beamchain_validation:is_final_tx(Tx, TipHeight + 1, Mtp)
            orelse throw(non_final),

        %% W96 GATE 5: look up all inputs (UTXO set + mempool).
        %% If any prevout is missing, look for already-confirmed (txn-already-known)
        %% before returning bad-txns-inputs-missingorspent.
        {InputCoins, SpendsCoinbase} = lookup_inputs(Tx),

        %% W96 GATE 6: per-coin + accumulated MoneyRange check (Core CheckTxInputs).
        %% Core consensus/tx_verify.cpp:175-200: each coin's value must satisfy
        %% MoneyRange and the running sum must not exceed MAX_MONEY.  Without this,
        %% inputs summing to >MAX_MONEY can be hidden by a TotalIn>=TotalOut gate
        %% if the outputs also overflow silently.  We do this BEFORE expensive
        %% checks so a malicious peer can't burn CPU.
        check_tx_inputs_money_range(InputCoins, Txid),

        %% W96 GATE 7: witness standardness (IsWitnessStandard) — requires prevout coins.
        %% Mirrors Bitcoin Core policy/policy.cpp:265-351.
        is_witness_standard(Tx, InputCoins) orelse throw('bad-witness-nonstandard'),

        %% W96 GATE 8: ValidateInputsStandardness — Core validation.cpp:896-901.
        %% (a) nonstandard input scriptPubKey → bad-txns-nonstandard-inputs.
        %% (b) WITNESS_UNKNOWN witness version → bad-txns-nonstandard-inputs.
        %% (c) per-redeem-script P2SH sigops cap (MAX_P2SH_SIGOPS = 15) → reject.
        %% This is distinct from the global MAX_STANDARD_TX_SIGOPS_COST gate; it
        %% caps the sigops density of a *single* P2SH redeem script.
        case validate_inputs_standardness(Tx, InputCoins) of
            ok -> ok;
            {error, ISReason} -> throw(ISReason)
        end,

        %% W96 GATE 9: sigops limit — reject transactions whose total sigop cost
        %% exceeds MAX_STANDARD_TX_SIGOPS_COST (16000 = 80000 / 5).
        %% Mirrors Bitcoin Core validation.cpp:908+941-943:
        %%   nSigOpsCost = GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS);
        %%   if (nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST) return Invalid(...);
        %% Uses STANDARD_SCRIPT_VERIFY_FLAGS (P2SH + witness) to count all
        %% three categories: legacy, P2SH, and witness sigops.
        MempoolSigopFlags = all_standard_flags(),
        TxSigopCost = beamchain_validation:get_tx_sigop_cost(Tx, InputCoins, MempoolSigopFlags),
        TxSigopCost =< ?MAX_STANDARD_TX_SIGOPS_COST
            orelse throw({'bad-txns-too-many-sigops', TxSigopCost}),

        %% W96 GATE 10: check for double-spends in mempool (+ RBF).
        %% Returns {ok, EvictedTxids, EvictedVBytes} - store for cluster cleanup later.
        %% TxSigopCost is passed so do_rbf can compute the sigop-adjusted vsize for
        %% Rule 4 (incremental relay fee), matching Core's ws.m_vsize = GetTxSize().
        {ok, RbfEvictedTxids, RbfEvictedVBytes} = check_mempool_conflicts(Tx, InputCoins, TxSigopCost),

        %% W96 GATE 11: compute fee.
        TotalIn = lists:foldl(fun(C, A) -> A + C#utxo.value end,
                              0, InputCoins),
        TotalOut = lists:foldl(fun(#tx_out{value = V}, A) -> A + V end,
                               0, Tx#transaction.outputs),
        TotalIn >= TotalOut orelse throw('bad-txns-in-belowout'),
        Fee = TotalIn - TotalOut,
        %% Per-coin and accumulated check_tx_inputs_money_range above already
        %% asserts MoneyRange for inputs; outputs were checked in CheckTransaction.
        Fee =< ?MAX_MONEY orelse throw('bad-txns-fee-outofrange'),

        %% W96 GATE 12: compute size metrics.
        %% VSize uses sigop-adjusted weight per Core policy/policy.cpp:GetVirtualTransactionSize:
        %%   vsize = ceil(max(weight, sigop_cost * DEFAULT_BYTES_PER_SIGOP) / 4)
        %% AdjWeight is the same quantity BEFORE the /4 rounding — Core
        %% policy.cpp:390 GetSigOpsAdjustedWeight.  It is what the cluster size
        %% gate accumulates (txmempool.cpp:1017 -> TxGraph); VSize keeps its
        %% existing roles (feerate, RPC, mempool byte accounting).
        Weight = beamchain_serialize:tx_weight(Tx),
        AdjWeight = beamchain_serialize:tx_sigop_adjusted_weight(Tx, TxSigopCost),
        VSize = beamchain_serialize:tx_sigop_vsize(Tx, TxSigopCost),
        Size = byte_size(beamchain_serialize:encode_transaction(Tx)),
        FeeRate = Fee / max(1, VSize),

        %% W96 GATE 13: PreCheckEphemeralTx — generalized (Core ephemeral_policy.cpp:23-31).
        %% Reject any tx with a dust output unless fee == 0 (no incentive to mine alone).
        %% Beamchain previously only special-cased P2A here; Core 28+ treats ANY
        %% dust output the same way (the receiver must be spent ephemerally).
        case pre_check_ephemeral_tx(Tx, Fee) of
            ok -> ok;
            {error, EphReason} -> throw(EphReason)
        end,
        %% W96 GATE 13b: per-output dust gate for non-zero-fee txs (legacy dust check
        %% scoped to non-ephemeral path).  Ephemeral anchor P2A outputs already
        %% exempted by check_dust when EphemeralInfo = {has_ephemeral, _}.
        EphemeralInfo = check_dust(Tx, Fee),

        %% W96 GATE 14: minimum relay fee — must use rolling mempool min-fee.
        %% Core validation.cpp:948: CheckFeeRate(ws.m_vsize, ws.m_modified_fees, state).
        %% CheckFeeRate compares against GetMinFee() (rolling decay) and the static
        %% incremental_relay_feerate floor — NOT a hardcoded 1 sat/vB.
        %% Without this, when the mempool is full and rolling_min_fee has been
        %% bumped above 1 sat/vB by trim_to_size, low-fee txs are still admitted
        %% — the DoS-prevention rolling-fee machinery is bypassed.
        %% Ephemeral anchor parents bypass the fee gate (they're 0-fee by design
        %% and rely on a child to bump them via CPFP).
        State1 = case EphemeralInfo of
            {has_ephemeral, _} ->
                %% Zero-fee ephemeral parent — defer for package evaluation.
                throw(ephemeral_anchor_needs_spending);
            none when Bypass ->
                %% Core m_bypass_limits: CheckFeeRate is skipped for the
                %% reorg re-accept.
                State;
            none ->
                %% Core CheckFeeRate composition:
                %%   mempool_reject_fee = GetMinFee().GetFee(vsize)   (rolling)
                %%   min_relay_fee      = min_relay_feerate.GetFee(vsize) (static)
                %%   reject if package_fee < max(mempool_reject_fee, min_relay_fee)
                %% In sat/vB:
                %%   effective_min = max(rolling_min_fee_sat_per_vb,
                %%                       DEFAULT_MIN_RELAY_TX_FEE / 1000)
                %% DEFAULT_MIN_RELAY_TX_FEE = 1000 sat/kvB = 1.0 sat/vB.
                {RollingMin, St1} = get_min_fee(State),
                StaticMinRelay = ?DEFAULT_MIN_RELAY_TX_FEE / 1000.0,
                EffectiveMin = max(RollingMin, StaticMinRelay),
                %% Core CheckFeeRate (validation.cpp) reports two distinct
                %% reject reasons: the rolling mempool-min-fee floor is
                %% checked first ("mempool min fee not met"), then the static
                %% -minrelaytxfee floor ("min relay fee not met").  Split the
                %% single throw to surface the same token Core does.  The
                %% DECISION is unchanged: reject iff FeeRate < max(rolling,
                %% static) == EffectiveMin.
                case FeeRate >= EffectiveMin of
                    true -> St1;
                    false when FeeRate < RollingMin ->
                        throw('mempool min fee not met');
                    false ->
                        throw('min relay fee not met')
                end
        end,
        %% Use the post-decay State1 going forward.

        %% W96 GATE 15: TRUC (v3 transaction) policy checks.
        %% Pass RbfEvictedTxids as direct_conflicts so the descendant-limit gate
        %% can skip the check when the existing child is already being RBF-replaced.
        %% Mirrors Core SingleTRUCChecks direct_conflicts set (truc_policy.cpp:240-243).
        MempoolParentTxids = get_parent_txids(Tx),
        DirectConflicts = sets:from_list(RbfEvictedTxids),
        {TrucEvictedTxids, TrucEvictedVBytes} = case check_truc_rules(Tx, VSize, MempoolParentTxids, DirectConflicts) of
            ok ->
                {[], 0};
            {sibling_eviction, SiblingTxid} ->
                %% v3 sibling eviction - new child replaces existing child
                case do_truc_sibling_eviction(SiblingTxid, Tx, Fee) of
                    {ok, Evicted, EvictedVB} -> {Evicted, EvictedVB};
                    {error, TrucErr} -> throw(TrucErr)
                end;
            {error, TrucErr} ->
                throw(TrucErr)
        end,

        %% W96 GATE 16: cluster limits (Core validation.cpp:1343 "too-large-cluster",
        %% policy.h:72-74, txmempool.cpp:181, txgraph.cpp:2059).
        %% Must check BEFORE inserting: count + sigop-adjusted WEIGHT of the cluster
        %% that would form after adding this tx.  Core uses CheckMemPoolPolicyLimits()
        %% which queries the pending changeset; we compute it eagerly from parent
        %% clusters.  This is the ONLY size bound on a cluster and therefore MUST be
        %% present before the ancestor/descendant bounds are dropped below.
        %% The staged RBF / TRUC evictions are still in the pool, so they
        %% are subtracted from the cluster (Core evaluates the limits on the
        %% ChangeSet's staged view).
        StagedEvictTxids = RbfEvictedTxids ++ TrucEvictedTxids,
        (Bypass andalso not maps:get(enforce_cluster_limits, Opts, false))
            orelse check_cluster_limits(Tx, AdjWeight, StagedEvictTxids),

        %% W96 GATE 17: ancestor/descendant STATISTICS (no longer a gate).
        %% Core v31 replaced -limitancestorcount / -limitdescendantcount with the
        %% cluster limits; both settings are now DEBUG_ONLY/deprecated and used only
        %% by the wallet for coin selection (init.cpp:650/656, node/interfaces.cpp:715).
        %% "too-long-mempool-chain" occurs ZERO times in bitcoin-core/src.
        %% The values are still computed because getmempoolentry reports them.
        %% TRUC (v3) 2-ancestor / 2-descendant enforcement is unaffected — it lives in
        %% check_truc_rules/4 at GATE 15 above.
        {AncCount, AncSize, AncFee} = compute_ancestors(Tx, Fee, VSize),

        %% W96 GATE 18: coinbase maturity for mempool spending.
        %% TipHash and TipHeight were already fetched at GATE 4 above.
        check_mempool_coinbase_maturity(InputCoins, TipHeight + 1),

        %% W96 GATE 19: BIP-68 sequence lock check.
        %% For mempool, check if tx would satisfy locks in the next block.
        check_mempool_sequence_locks(Tx, InputCoins, TipHash, TipHeight + 1),

        %% W96 GATE 20: PolicyScriptChecks — verify scripts with standard flags.
        %% Core validation.cpp:1146: CheckInputScripts(STANDARD_SCRIPT_VERIFY_FLAGS).
        %% Ordered LAST among per-tx gates (after all cheap checks) to mitigate
        %% CPU-exhaustion DoS — see Core comment validation.cpp:1380-1381.
        verify_scripts(Tx, InputCoins),

        %% W96 GATE 21: ConsensusScriptChecks — re-verify with consensus flags.
        %% Core validation.cpp:1181-1185: CheckInputsFromMempoolAndCache(currentBlockScriptVerifyFlags).
        %% If standard-flags PASSED but consensus-flags FAIL, this is a beamchain
        %% interpreter bug — Core logs "BUG! PLEASE REPORT THIS!" and refuses to
        %% admit.  A tx that fails consensus flags must never reach a mined block,
        %% else miners produce orphan-prone invalid blocks.
        ok = consensus_script_checks(Tx, InputCoins),

        %% 13. build entry
        Now = erlang:system_time(second),
        %% BIP 125 signaling: any input with nSequence =< MAX_BIP125_RBF_SEQUENCE
        %% signals opt-in RBF.  Also propagate from mempool ancestors: if any
        %% in-mempool parent signals, this tx is also considered replaceable.
        %% Core: IsRBFOptIn / util/rbf.h MAX_BIP125_RBF_SEQUENCE = 0xFFFFFFFD.
        SelfSignals = lists:any(fun(#tx_in{sequence = Seq}) ->
            Seq =< ?MAX_BIP125_RBF_SEQUENCE
        end, Tx#transaction.inputs),
        RbfSignaling = SelfSignals orelse
            lists:any(fun(ParentTxid) ->
                case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
                    [{_, PE}] -> PE#mempool_entry.rbf_signaling;
                    [] -> false
                end
            end, get_parent_txids(Tx)),

        Entry = #mempool_entry{
            txid = Txid,
            wtxid = Wtxid,
            tx = Tx,
            fee = Fee,
            size = Size,
            vsize = VSize,
            weight = Weight,
            fee_rate = FeeRate,
            time_added = Now,
            height_added = TipHeight,
            ancestor_count = AncCount,
            ancestor_size = AncSize,
            ancestor_fee = AncFee,
            descendant_count = 1,
            descendant_size = VSize,
            descendant_fee = Fee,
            spends_coinbase = SpendsCoinbase,
            rbf_signaling = RbfSignaling,
            adj_weight = AdjWeight
        },

        %% 13b. every gate passed: apply the staged RBF / TRUC evictions.
        %% Must run before insert_entry/1 (see apply_staged_evictions/1).
        apply_staged_evictions(StagedEvictTxids),

        %% 14. insert into all tables
        insert_entry(Entry),

        %% 15. update ancestor descendant stats
        update_ancestors_for_new_tx(Tx, VSize, Fee),

        %% 16. clean up clusters for evicted transactions (RBF + TRUC sibling).
        %% Thread State1 (post GetMinFee decay update) through cluster mutations.
        AllEvictedTxids = StagedEvictTxids,
        AllEvictedVBytes = RbfEvictedVBytes + TrucEvictedVBytes,
        State2 = lists:foldl(fun(EvictedTxid, St) ->
            cluster_remove_tx(EvictedTxid, St)
        end, State1, AllEvictedTxids),

        %% 17. update cluster membership for new tx
        State3 = cluster_add_tx(Txid, Tx, Fee, VSize, State2),

        %% 18. update state totals (subtract evicted vbytes, add new tx)
        State4 = State3#state{
            total_bytes = State3#state.total_bytes + VSize - AllEvictedVBytes,
            total_count = State3#state.total_count + 1 - length(AllEvictedTxids)
        },

        %% 19. check if any orphans now have parents (state-threaded so
        %% promoted orphans' state changes propagate into subsequent steps).
        %% Must bind to a NEW variable: reprocess_orphans returns a modified
        %% state record whenever an orphan is promoted (cluster_count /
        %% zmq_seq / rolling_min_fee all change), and Erlang's `=' is a
        %% pattern match — `State4 = reprocess_orphans(..., State4)' would
        %% raise badmatch on the first successful promotion and crash the
        %% mempool gen_server (sibling of the W124 calling_self cascade).
        State4b = reprocess_orphans(Txid, State4),

        %% 20. ZMQ notification for mempool acceptance
        State5 = case Notify of
            true ->
                ZmqSeq = State4b#state.zmq_seq,
                beamchain_zmq:notify_transaction(Tx, mempool_add, ZmqSeq),
                %% 21. Fee estimator: record this tx so that when it is
                %% confirmed in a block, process_block/2 can compute its
                %% confirmation latency. FeeRate is in sat/vB (float);
                %% TipHeight is the mempool admission height. Cast.
                beamchain_fee_estimator:track_tx(Txid, FeeRate, TipHeight),
                State4b#state{zmq_seq = ZmqSeq + 1};
            false ->
                State4b
        end,

        logger:debug("mempool: accepted ~s (fee_rate=~.1f sat/vB, ~B vB)",
                     [short_hex(Txid), FeeRate, VSize]),
        {ok, Txid, State5}
    catch
        throw:{validation, Reason} ->
            {error, Reason};
        throw:orphan when Bypass ->
            %% Reorg re-accept: a missing input is a failure (Core
            %% removeRecursive), never an orphan-pool entry.
            {error, 'bad-txns-inputs-missingorspent'};
        throw:orphan ->
            add_orphan(Tx, Wtxid, Txid, PeerId),
            {error, orphan};
        throw:Reason ->
            {error, Reason};
        exit:Why ->
            %% Gate 6: a gen_server:call timeout to chainstate/db (a busy
            %% connect, a slow disk) is a local fault -- refuse the tx as a
            %% system fault instead of crashing the mempool process (which
            %% owns, and would take down, every mempool ETS table).
            logger:warning("mempool: tx ~s refused, system fault: ~p",
                           [short_hex(Txid), Why]),
            {error, {system_fault, {exit, Why}}}
    end.

%%% ===================================================================
%%% Internal: dry-run (testmempoolaccept) — no ETS writes
%%% ===================================================================

%% @doc Run all 21 ATMP validation gates for Tx against the live
%% mempool/UTXO state but do NOT insert anything into ETS.
%% Returns {ok, Txid, Wtxid, Fee, VSize, FeeRate} on would-accept,
%% or {error, Reason} on would-reject.
%%
%% IMPORTANT: this function is intentionally a structural parallel of
%% do_add_transaction/2.  The only difference is that the commit phase
%% (insert_entry, update_ancestors, cluster mutations, ZMQ, fee-estimator)
%% is omitted — the function returns after Gate 21 without touching
%% any ETS table.  State is never threaded out (caller keeps original).
do_add_transaction_dry_run(Tx, State) ->
    case dry_run_atmp(Tx, State) of
        {ok, Txid, Wtxid, Fee, VSize, FeeRate, _AdjWeight} ->
            {ok, Txid, Wtxid, Fee, VSize, FeeRate};
        {error, _} = Err ->
            Err
    end.

%% do_add_transaction_dry_run/2 plus the sigop-adjusted weight, which a
%% package dry run needs to count an accepted member in a later member's
%% cluster.
dry_run_atmp(Tx, State) ->
    Txid = beamchain_serialize:tx_hash(Tx),
    Wtxid = beamchain_serialize:wtx_hash(Tx),

    try
        %% GATE 1: basic structure check
        case beamchain_validation:check_transaction(Tx) of
            ok -> ok;
            {error, E} -> throw({validation, E})
        end,

        %% GATE 1b: coinbase rejected
        is_coinbase_tx(Tx#transaction.inputs)
            andalso throw('bad-txns-coinbase'),

        %% GATE 2a: wtxid duplicate
        case lookup_entry_by_wtxid(Wtxid) of
            {ok, _Existing} -> throw('txn-already-in-mempool');
            not_found -> ok
        end,
        %% GATE 2b: txid duplicate (different witness)
        case ets:lookup(?MEMPOOL_TXS, Txid) of
            [{_, _OtherEntry}] -> throw('txn-same-nonwitness-data-in-mempool');
            [] -> ok
        end,

        %% GATE 3: standardness
        check_standard(Tx),

        %% GATE 4: IsFinalTx
        {ok, {TipHash, TipHeight}} = beamchain_chainstate:get_tip(),
        Mtp = tip_mtp(),
        beamchain_validation:is_final_tx(Tx, TipHeight + 1, Mtp)
            orelse throw(non_final),

        %% GATE 5: input lookup
        {InputCoins, _SpendsCoinbase} = lookup_inputs(Tx),

        %% GATE 6: money range
        check_tx_inputs_money_range(InputCoins, Txid),

        %% GATE 7: witness standardness
        is_witness_standard(Tx, InputCoins) orelse throw('bad-witness-nonstandard'),

        %% GATE 8: input scriptPubKey standardness
        case validate_inputs_standardness(Tx, InputCoins) of
            ok -> ok;
            {error, ISReason} -> throw(ISReason)
        end,

        %% GATE 9: sigops
        MempoolSigopFlags = all_standard_flags(),
        TxSigopCost = beamchain_validation:get_tx_sigop_cost(Tx, InputCoins, MempoolSigopFlags),
        TxSigopCost =< ?MAX_STANDARD_TX_SIGOPS_COST
            orelse throw({'bad-txns-too-many-sigops', TxSigopCost}),

        %% GATE 10: double-spends / RBF.  do_rbf/3 only STAGES the eviction
        %% (the real path applies it at commit), so a dry run removes nothing.
        {ok, RbfEvictedTxids, _RbfEvictedVBytes} =
            check_mempool_conflicts(Tx, InputCoins, TxSigopCost),

        %% GATE 11: fee
        TotalIn = lists:foldl(fun(C, A) -> A + C#utxo.value end, 0, InputCoins),
        TotalOut = lists:foldl(fun(#tx_out{value = V}, A) -> A + V end,
                               0, Tx#transaction.outputs),
        TotalIn >= TotalOut orelse throw('bad-txns-in-belowout'),
        Fee = TotalIn - TotalOut,
        Fee =< ?MAX_MONEY orelse throw('bad-txns-fee-outofrange'),

        %% GATE 12: size metrics (see do_add_transaction/3 GATE 12 for the
        %% AdjWeight-vs-VSize split).
        AdjWeight = beamchain_serialize:tx_sigop_adjusted_weight(Tx, TxSigopCost),
        VSize = beamchain_serialize:tx_sigop_vsize(Tx, TxSigopCost),
        FeeRate = Fee / max(1, VSize),

        %% GATE 13: ephemeral tx pre-check
        case pre_check_ephemeral_tx(Tx, Fee) of
            ok -> ok;
            {error, EphReason} -> throw(EphReason)
        end,
        EphemeralInfo = check_dust(Tx, Fee),

        %% GATE 14: minimum relay fee (read-only — get_min_fee result is
        %% discarded; State is not updated since we never return a new State)
        case EphemeralInfo of
            {has_ephemeral, _} ->
                throw(ephemeral_anchor_needs_spending);
            none ->
                {RollingMin, _St1} = get_min_fee(State),
                StaticMinRelay = ?DEFAULT_MIN_RELAY_TX_FEE / 1000.0,
                EffectiveMin = max(RollingMin, StaticMinRelay),
                %% See CheckFeeRate note in do_add_transaction/2: the rolling
                %% floor is "mempool min fee not met"; the static -minrelaytxfee
                %% floor is "min relay fee not met".  Decision unchanged.
                case FeeRate >= EffectiveMin of
                    true -> ok;
                    false when FeeRate < RollingMin ->
                        throw('mempool min fee not met');
                    false ->
                        throw('min relay fee not met')
                end
        end,

        %% GATE 15: TRUC policy (read-only check; sibling eviction not performed)
        MempoolParentTxids = get_parent_txids(Tx),
        DirectConflicts = sets:from_list(RbfEvictedTxids),
        case check_truc_rules(Tx, VSize, MempoolParentTxids, DirectConflicts) of
            ok -> ok;
            {sibling_eviction, _SiblingTxid} ->
                %% Would evict sibling — policy check passed; eviction skipped in dry-run
                ok;
            {error, TrucErr} ->
                throw(TrucErr)
        end,

        %% GATE 16: cluster limits — count + sigop-adjusted WEIGHT (404000 wu).
        %% Mirrors do_add_transaction/3 GATE 16 so testmempoolaccept returns the
        %% same decision as sendrawtransaction, with the staged RBF
        %% evictions subtracted from the cluster as the real path does.
        check_cluster_limits(Tx, AdjWeight, RbfEvictedTxids),

        %% GATE 17: ancestor/descendant limits REMOVED — Core v31 deprecated
        %% -limitancestorcount/-limitdescendantcount in favour of cluster limits
        %% (init.cpp:650/656); "too-long-mempool-chain" no longer exists in Core.
        %% The dry-run does not build an entry, so the stats are not computed here.

        %% GATE 18: coinbase maturity
        check_mempool_coinbase_maturity(InputCoins, TipHeight + 1),

        %% GATE 19: BIP-68 sequence locks
        check_mempool_sequence_locks(Tx, InputCoins, TipHash, TipHeight + 1),

        %% GATE 20: policy script checks
        verify_scripts(Tx, InputCoins),

        %% GATE 21: consensus script checks
        ok = consensus_script_checks(Tx, InputCoins),

        %% All gates passed — return validation result WITHOUT touching ETS
        {ok, Txid, Wtxid, Fee, VSize, FeeRate, AdjWeight}
    catch
        throw:{validation, Reason} ->
            {error, Reason};
        throw:orphan ->
            %% Missing inputs in dry-run → report as missing inputs
            {error, 'bad-txns-inputs-missingorspent'};
        throw:Reason ->
            {error, Reason}
    end.

%% @doc Dry-run package validation (ProcessNewPackage test_accept=true).
%% Validates each tx individually without writing to ETS.
%% Returns {ok, [{Txid, Wtxid, Fee, VSize} | {error, Txid, Wtxid, Reason}]}
%% or {error, Reason} on a structural package error.
do_accept_package_dry_run([], _State) ->
    {error, empty_package};
do_accept_package_dry_run(Package, State) ->
    try
        validate_package_structure(Package),
        TxidTxPairs = [{beamchain_serialize:tx_hash(Tx), Tx} || Tx <- Package],
        Results = dry_run_individual_accept(TxidTxPairs, State),
        {ok, Results}
    catch
        throw:Reason ->
            {error, Reason}
    end.

%% Dry-run each transaction individually.
%% A tx already in the mempool is reported as would-accept.
%% Each entry is tagged: {ok, Txid, Wtxid, Fee, VSize} or
%%                       {error, Txid, Wtxid, Reason}.
dry_run_individual_accept(TxidTxPairs, State) ->
    %% Earlier members' outputs are visible to later members through the
    %% process-dictionary overlay read by lookup_inputs_for_tx/1 (Core
    %% PackageMempoolAccept evaluates against a CCoinsViewMemPool that has
    %% the package's earlier transactions added). The same members are seen
    %% as unconfirmed parents by the parent-txid, TRUC and cluster gates
    %% through mempool_entry_lookup/1, so a child is policed against its
    %% in-package parents exactly as accept_package/1 polices it once they
    %% are inserted. Nothing touches ETS.
    put(?DRY_RUN_PKG_COINS, #{}),
    put(?DRY_RUN_PKG_ENTRIES, #{}),
    put(?DRY_RUN_PKG_CLUSTERS, #{}),
    try
        lists:map(fun({Txid, Tx}) ->
            dry_run_one_member(Txid, Tx, State)
        end, TxidTxPairs)
    after
        erase(?DRY_RUN_PKG_COINS),
        erase(?DRY_RUN_PKG_ENTRIES),
        erase(?DRY_RUN_PKG_CLUSTERS)
    end.

dry_run_one_member(Txid, Tx, State) ->
    case ets:member(?MEMPOOL_TXS, Txid) of
        true ->
            case get_entry(Txid) of
                {ok, E} ->
                    {ok, Txid, E#mempool_entry.wtxid,
                     E#mempool_entry.fee, E#mempool_entry.vsize};
                not_found ->
                    Wtxid = beamchain_serialize:wtx_hash(Tx),
                    {ok, Txid, Wtxid, 0, 0}
            end;
        false ->
            case dry_run_atmp(Tx, State) of
                {ok, Txid, Wtxid, Fee, VSize, FeeRate, AdjWeight} ->
                    dry_run_add_member(Txid, Wtxid, Tx, Fee, VSize, FeeRate,
                                       AdjWeight),
                    dry_run_expose_outputs(Txid, Tx),
                    {ok, Txid, Wtxid, Fee, VSize};
                {error, Reason} ->
                    Wtxid = beamchain_serialize:wtx_hash(Tx),
                    {error, Txid, Wtxid, Reason}
            end
    end.

dry_run_expose_outputs(Txid, #transaction{outputs = Outputs}) ->
    Coins = get(?DRY_RUN_PKG_COINS),
    {Coins2, _} = lists:foldl(fun(#tx_out{value = V, script_pubkey = Spk}, {Acc, I}) ->
        {Acc#{{Txid, I} => #utxo{value = V, script_pubkey = Spk,
                                 is_coinbase = false,
                                 height = ?MEMPOOL_HEIGHT}}, I + 1}
    end, {Coins, 0}, Outputs),
    put(?DRY_RUN_PKG_COINS, Coins2),
    ok.

%% Record an accepted member as a would-be mempool entry. Computed before
%% the member itself is visible, so its ancestors and cluster are those it
%% would get on insertion. Descendant stats of its parents are not bumped:
%% in a child-with-parents package every member is a parent of the last,
%% and a later member that also reads such a parent's descendant count
%% already has two unconfirmed parents, which the gates reject first.
dry_run_add_member(Txid, Wtxid, Tx, Fee, VSize, FeeRate, AdjWeight) ->
    {AncCount, AncSize, AncFee} = compute_ancestors(Tx, Fee, VSize),
    %% Only the fields the policy gates read are filled in.
    Entry = #mempool_entry{
        txid = Txid, wtxid = Wtxid, tx = Tx, fee = Fee,
        vsize = VSize, fee_rate = FeeRate,
        ancestor_count = AncCount, ancestor_size = AncSize,
        ancestor_fee = AncFee,
        descendant_count = 1, descendant_size = VSize, descendant_fee = Fee,
        adj_weight = AdjWeight},
    Cluster = lists:usort([Txid | cluster_members_for(Tx)]),
    put(?DRY_RUN_PKG_ENTRIES, maps:put(Txid, Entry, get(?DRY_RUN_PKG_ENTRIES))),
    %% Every package member in the merged cluster now shares it.
    Clusters = get(?DRY_RUN_PKG_CLUSTERS),
    Entries = get(?DRY_RUN_PKG_ENTRIES),
    put(?DRY_RUN_PKG_CLUSTERS,
        lists:foldl(fun(T, Acc) ->
            case maps:is_key(T, Entries) of
                true -> Acc#{T => Cluster};
                false -> Acc
            end
        end, Clusters, Cluster)),
    ok.

%% A package member accepted earlier in the current dry run.
dry_run_pkg_entry(Txid) ->
    case get(?DRY_RUN_PKG_ENTRIES) of
        undefined -> not_found;
        Entries ->
            case maps:find(Txid, Entries) of
                {ok, E} -> {ok, E};
                error -> not_found
            end
    end.

dry_run_pkg_cluster(Txid) ->
    maps:get(Txid, get(?DRY_RUN_PKG_CLUSTERS)).

%% Mempool entry by txid, as the policy gates must see it: ETS, then (only
%% inside a package dry run) the members accepted earlier in that package.
mempool_entry_lookup(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{_, E}] -> {ok, E};
        [] -> dry_run_pkg_entry(Txid)
    end.

dry_run_pkg_utxo(H, I) ->
    case get(?DRY_RUN_PKG_COINS) of
        undefined -> not_found;
        Coins ->
            case maps:find({H, I}, Coins) of
                {ok, C} -> {ok, C};
                error -> not_found
            end
    end.

%%% ===================================================================
%%% Internal: package acceptance
%%% ===================================================================

%% @doc Accept a package of transactions with CPFP support.
%% Implements Bitcoin Core's AcceptPackage logic.
do_accept_package([], _State) ->
    {error, empty_package};
do_accept_package(Package, State) ->
    try
        %% 1. Context-free package validation
        validate_package_structure(Package),

        %% 2. Compute txids for deduplication
        TxidTxPairs = [{beamchain_serialize:tx_hash(Tx), Tx} || Tx <- Package],

        %% 3. Try each transaction individually, track results.  Like Core's
        %%    ProcessNewPackage, a member that fails for a reason other than
        %%    fee/missing inputs does not stop the others being tried: every
        %%    valid member stays admitted and each failure keeps its own
        %%    reason (validation.cpp ProcessNewPackage, quit_early path).
        {AcceptedTxids, DeferredTxs0, Errors0, State2} =
            try_individual_accept(TxidTxPairs, State),
        %% A lone reconsiderable RBF failure has nothing to be reconsidered
        %% with: Core's AcceptSubPackage re-runs a 1-tx subpackage through
        %% AcceptSingleTransaction, which fails it the same way.
        {DeferredTxs, Errors} = finalize_lone_rbf_failure(DeferredTxs0, Errors0),
        ErrMap = maps:from_list([{T, R} || {T, R, _Kind} <- Errors]),
        HardFailed = [{T, R} || {T, R, hard} <- Errors],

        %% 4. Hard failure: report it; deferred members keep their individual
        %%    reason (a child of a rejected parent has missing inputs).
        case HardFailed of
            [{FTxid, FReason} | _] ->
                {partial, {tx_failed, FTxid, FReason},
                 #{accepted => AcceptedTxids, errors => ErrMap}, State2};
            [] ->
                case DeferredTxs of
                    [] ->
                        {ok, AcceptedTxids, #{}, State2};
                    _ ->
                        %% 5. Evaluate deferred transactions as a package (CPFP)
                        try evaluate_package_cpfp(DeferredTxs, AcceptedTxids, State2)
                        catch
                            throw:{package_policy, _, _} = PkgReason ->
                                %% Core PCKG_POLICY: the package as a whole
                                %% failed; each member keeps the result of
                                %% its own (individual) attempt.
                                {partial, PkgReason,
                                 #{accepted => AcceptedTxids, errors => ErrMap},
                                 State2};
                            throw:PkgReason ->
                                {partial, PkgReason,
                                 #{accepted => AcceptedTxids, errors => #{}},
                                 State2}
                        end
                end
        end
    catch
        throw:Reason ->
            {error, Reason}
    end.

%% Validate package structure (context-free checks).
validate_package_structure(Package) when length(Package) > ?MAX_PACKAGE_COUNT ->
    throw(package_too_many_transactions);
validate_package_structure(Package) ->
    %% Check total weight (only for multi-tx packages)
    case length(Package) > 1 of
        true ->
            TotalWeight = lists:foldl(fun(Tx, Acc) ->
                Acc + beamchain_serialize:tx_weight(Tx)
            end, 0, Package),
            TotalWeight =< ?MAX_PACKAGE_WEIGHT orelse throw(package_too_large);
        false ->
            ok
    end,

    %% Check for duplicate transactions
    Txids = [beamchain_serialize:tx_hash(Tx) || Tx <- Package],
    length(lists:usort(Txids)) =:= length(Txids)
        orelse throw(package_contains_duplicates),

    %% Check topological ordering (parents before children)
    is_topo_sorted(Package) orelse throw(package_not_sorted),

    %% Check no conflicting inputs within package
    is_consistent_package(Package) orelse throw(conflict_in_package),

    %% For multi-tx packages, verify child-with-parents structure
    case length(Package) > 1 of
        true ->
            is_child_with_parents(Package) orelse throw(package_not_child_with_parents);
        false ->
            ok
    end,

    ok.

%% Check if package is topologically sorted (parents before children).
%% A package is topo-sorted if no transaction spends an output that appears later.
is_topo_sorted(Package) ->
    Txids = [beamchain_serialize:tx_hash(Tx) || Tx <- Package],
    TxidSet = sets:from_list(Txids),
    is_topo_sorted_loop(Package, TxidSet).

is_topo_sorted_loop([], _LaterTxids) ->
    true;
is_topo_sorted_loop([Tx | Rest], LaterTxids) ->
    Txid = beamchain_serialize:tx_hash(Tx),
    %% Check if any input spends a tx that comes later
    SpendsFuture = lists:any(fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
        H =/= Txid andalso sets:is_element(H, LaterTxids)
    end, Tx#transaction.inputs),
    case SpendsFuture of
        true -> false;
        false ->
            %% Remove this txid from the "later" set
            LaterTxids2 = sets:del_element(Txid, LaterTxids),
            is_topo_sorted_loop(Rest, LaterTxids2)
    end.

%% Check that no two transactions in the package spend the same input.
is_consistent_package(Package) ->
    AllInputs = lists:flatmap(fun(#transaction{inputs = Inputs}) ->
        [{In#tx_in.prev_out#outpoint.hash, In#tx_in.prev_out#outpoint.index}
         || In <- Inputs]
    end, Package),
    length(lists:usort(AllInputs)) =:= length(AllInputs).

%% Check if package is child-with-parents (last tx is child, all others are parents).
%% All parent txids must be inputs to the child.
is_child_with_parents([_]) ->
    true;  %% Single tx is trivially valid
is_child_with_parents(Package) when length(Package) < 2 ->
    false;
is_child_with_parents(Package) ->
    %% Last tx is the child
    Child = lists:last(Package),
    Parents = lists:droplast(Package),
    %% Child must spend at least one output from each parent
    ChildInputTxids = sets:from_list([
        In#tx_in.prev_out#outpoint.hash
        || In <- Child#transaction.inputs
    ]),
    %% Every parent's txid must be in the child's input set
    lists:all(fun(P) ->
        Txid = beamchain_serialize:tx_hash(P),
        sets:is_element(Txid, ChildInputTxids)
    end, Parents).

%% Try to accept each transaction individually.
%% Returns {AcceptedTxids, DeferredTxs, UpdatedState}
%% DeferredTxs contains {Txid, Tx} pairs that failed due to fee issues.
try_individual_accept(TxidTxPairs, State) ->
    try_individual_accept(TxidTxPairs, State, [], [], []).

%% Returns {AcceptedTxids, DeferredTxs, Errors, State}.  Errors is a list of
%% {Txid, Reason, hard | soft}: soft ones (fee, missing inputs) are deferred
%% to package evaluation, hard ones are final.
try_individual_accept([], State, AcceptedAcc, DeferredAcc, ErrAcc) ->
    {lists:reverse(AcceptedAcc), lists:reverse(DeferredAcc),
     lists:reverse(ErrAcc), State};
try_individual_accept([{Txid, Tx} | Rest], State, AcceptedAcc, DeferredAcc, ErrAcc) ->
    %% Check if already in mempool
    case ets:member(?MEMPOOL_TXS, Txid) of
        true ->
            %% Already in mempool, treat as accepted
            try_individual_accept(Rest, State, [Txid | AcceptedAcc], DeferredAcc, ErrAcc);
        false ->
            case do_add_transaction(Tx, State) of
                {ok, Txid, State2} ->
                    try_individual_accept(Rest, State2, [Txid | AcceptedAcc],
                                          DeferredAcc, ErrAcc);
                {error, Reason} when Reason =:= 'mempool min fee not met';
                                     Reason =:= orphan;
                                     Reason =:= ephemeral_anchor_needs_spending;
                                     Reason =:= rbf_insufficient_fee;
                                     Reason =:= rbf_insufficient_additional_fee;
                                     Reason =:= rbf_cluster_diagram_not_dominated ->
                    %% Defer for package evaluation (CPFP): fee shortfall,
                    %% missing inputs (parent may be earlier in pkg) or an
                    %% ephemeral anchor parent that its child must spend.
                    %% Canonical Core string per validation.cpp:948 +
                    %% policy/feerate.cpp.  An RBF fee shortfall (PaysForRBF,
                    %% ImprovesFeerateDiagram) is TX_RECONSIDERABLE in Core
                    %% (validation.cpp ReplacementChecks: "Result may change
                    %% in a package context"), so the package can still
                    %% replace the conflicts as a package RBF.
                    try_individual_accept(Rest, State, AcceptedAcc,
                                          [{Txid, Tx} | DeferredAcc],
                                          [{Txid, Reason, soft} | ErrAcc]);
                {error, Reason} ->
                    %% Non-recoverable failure: record it and keep going.
                    try_individual_accept(Rest, State, AcceptedAcc, DeferredAcc,
                                          [{Txid, Reason, hard} | ErrAcc])
            end
    end.

%% Only RBF fee failures are deferred so that a package can reconsider them;
%% a deferred set of one such tx is final.
finalize_lone_rbf_failure([{Txid, _}] = Deferred, Errors) ->
    case lists:keyfind(Txid, 1, Errors) of
        {Txid, Reason, soft} ->
            case is_rbf_reconsiderable(Reason) of
                true  -> {[], lists:keyreplace(Txid, 1, Errors,
                                               {Txid, Reason, hard})};
                false -> {Deferred, Errors}
            end;
        _ ->
            {Deferred, Errors}
    end;
finalize_lone_rbf_failure(Deferred, Errors) ->
    {Deferred, Errors}.

is_rbf_reconsiderable(rbf_insufficient_fee)              -> true;
is_rbf_reconsiderable(rbf_insufficient_additional_fee)   -> true;
is_rbf_reconsiderable(rbf_cluster_diagram_not_dominated) -> true;
is_rbf_reconsiderable(_)                                 -> false.

%% Evaluate deferred transactions as a package with CPFP.
%% Calculates aggregate package fee rate and accepts if sufficient.
evaluate_package_cpfp(DeferredTxs, AlreadyAccepted, State) ->
    %% Build a map of package outputs for input lookup
    PackageTxMap = maps:from_list(DeferredTxs),

    %% Calculate total fees and vsize for the package
    {TotalFee, TotalVSize, TxEntries} =
        compute_package_metrics(DeferredTxs, PackageTxMap, State),

    %% Calculate package fee rate
    PackageFeeRate = TotalFee / max(1, TotalVSize),

    %% Check against minimum relay fee (1 sat/vB)
    PackageFeeRate >= 1.0 orelse throw(package_fee_too_low),

    %% Check ephemeral anchor spends - all dust must be spent by children
    EphemeralDeps = check_ephemeral_spends(TxEntries, PackageTxMap),

    %% Package RBF (Core validation.cpp PackageRBFChecks).  Every check runs
    %% against the unchanged mempool and the conflicts are removed only once
    %% the package has passed them all and its scripts verify, the way Core
    %% stages removals in its ChangeSet and applies them in SubmitPackage.
    %% The old code evicted first, so a package that then failed (too large a
    %% cluster, a bad signature) still cost the mempool its conflicts.
    AllConflicts = find_all_package_conflicts(DeferredTxs),
    {Replaced, State1} = case AllConflicts of
        [] ->
            {[], State};
        _ ->
            EvictTxids = package_rbf_checks(DeferredTxs, TxEntries, TotalFee,
                                            TotalVSize, AllConflicts),
            package_rbf_prevalidate(TxEntries),
            {EvictTxids, apply_package_rbf_evictions(EvictTxids, State)}
    end,

    %% Accept all deferred transactions
    State2 = accept_package_txs(TxEntries, EphemeralDeps, State1),

    AcceptedTxids = AlreadyAccepted ++ [Txid || {Txid, _} <- DeferredTxs],
    logger:debug("mempool: accepted package of ~B txs (pkg_fee_rate=~.1f sat/vB)",
                 [length(DeferredTxs), PackageFeeRate]),
    Info = #{cpfp => {[Txid || {Txid, _} <- DeferredTxs], TotalFee, TotalVSize},
             replaced => Replaced},
    {ok, AcceptedTxids, Info, State2}.

%% Compute package metrics: total fee, total vsize, and entry data.
compute_package_metrics(TxPairs, PackageTxMap, _State) ->
    {ok, {TipHash, TipHeight}} = beamchain_chainstate:get_tip(),
    Now = erlang:system_time(second),

    lists:foldl(fun({Txid, Tx}, {FeeAcc, VSizeAcc, EntriesAcc}) ->
        %% Look up inputs (UTXO set + mempool + package)
        {InputCoins, SpendsCoinbase} = lookup_inputs_with_package(Tx, PackageTxMap),

        %% Coinbase maturity + BIP-68 sequence locks for the package path
        %% too (single-tx GATES 18/19). A deferred tx never reached those
        %% gates in try_individual_accept, so without this a package child
        %% skipped both checks entirely.
        check_mempool_coinbase_maturity(InputCoins, TipHeight + 1),
        check_mempool_sequence_locks(Tx, InputCoins, TipHash, TipHeight + 1),

        %% Sigops limit: per-tx cost must not exceed MAX_STANDARD_TX_SIGOPS_COST.
        %% Mirrors Bitcoin Core validation.cpp:908+941-943 applied to each
        %% package transaction.
        PkgSigopFlags = all_standard_flags(),
        PkgSigopCost = beamchain_validation:get_tx_sigop_cost(Tx, InputCoins, PkgSigopFlags),
        PkgSigopCost =< ?MAX_STANDARD_TX_SIGOPS_COST
            orelse throw({too_many_sigops, PkgSigopCost}),

        %% Compute fee
        TotalIn = lists:foldl(fun(C, A) -> A + C#utxo.value end, 0, InputCoins),
        TotalOut = lists:foldl(fun(#tx_out{value = V}, A) -> A + V end,
                               0, Tx#transaction.outputs),
        TotalIn >= TotalOut orelse throw(insufficient_fee),
        Fee = TotalIn - TotalOut,

        %% Compute size metrics (sigop-adjusted vsize, matching single-tx path).
        %% AdjWeight = unrounded max(weight, sigops*20) — cluster-gate quantity.
        Weight = beamchain_serialize:tx_weight(Tx),
        AdjWeight = beamchain_serialize:tx_sigop_adjusted_weight(Tx, PkgSigopCost),
        VSize = beamchain_serialize:tx_sigop_vsize(Tx, PkgSigopCost),
        Size = byte_size(beamchain_serialize:encode_transaction(Tx)),
        FeeRate = Fee / max(1, VSize),

        Wtxid = beamchain_serialize:wtx_hash(Tx),
        %% BIP 125 signaling: any input with nSequence =< MAX_BIP125_RBF_SEQUENCE
        %% signals opt-in RBF.  Also propagate from mempool ancestors.
        PkgSelfSignals = lists:any(fun(#tx_in{sequence = Seq}) ->
            Seq =< ?MAX_BIP125_RBF_SEQUENCE
        end, Tx#transaction.inputs),
        RbfSignaling = PkgSelfSignals orelse
            lists:any(fun(ParentTxid) ->
                case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
                    [{_, PE}] -> PE#mempool_entry.rbf_signaling;
                    [] -> false
                end
            end, get_parent_txids(Tx)),

        Entry = #mempool_entry{
            txid = Txid,
            wtxid = Wtxid,
            tx = Tx,
            fee = Fee,
            size = Size,
            vsize = VSize,
            weight = Weight,
            fee_rate = FeeRate,
            time_added = Now,
            height_added = TipHeight,
            ancestor_count = 1,
            ancestor_size = VSize,
            ancestor_fee = Fee,
            descendant_count = 1,
            descendant_size = VSize,
            descendant_fee = Fee,
            spends_coinbase = SpendsCoinbase,
            rbf_signaling = RbfSignaling,
            adj_weight = AdjWeight
        },

        {FeeAcc + Fee, VSizeAcc + VSize, [{Txid, Tx, Entry, InputCoins} | EntriesAcc]}
    end, {0, 0, []}, TxPairs).

%% @doc Check that all ephemeral anchor dust is spent by children in the package.
%% Returns a list of {ParentTxid, AnchorIndex, ChildTxid} tuples for tracking.
check_ephemeral_spends(TxEntries, PackageTxMap) ->
    %% Build a map of txid -> Entry for fee lookup
    EntryMap = maps:from_list([{Txid, Entry} || {Txid, _Tx, Entry, _Coins} <- TxEntries]),

    %% For each tx in package, check if its parents have dust that needs spending
    lists:foldl(fun({Txid, Tx, _Entry, _Coins}, DepsAcc) ->
        %% Get all inputs (outpoints this tx spends)
        InputOutpoints = [{In#tx_in.prev_out#outpoint.hash,
                           In#tx_in.prev_out#outpoint.index}
                          || In <- Tx#transaction.inputs],

        %% For each parent in package, check for unspent dust
        ParentTxids = lists:usort([H || {H, _I} <- InputOutpoints,
                                        maps:is_key(H, PackageTxMap)]),

        lists:foldl(fun(ParentTxid, InnerAcc) ->
            ParentTx = maps:get(ParentTxid, PackageTxMap),
            ParentFee = case maps:get(ParentTxid, EntryMap, undefined) of
                undefined -> undefined;
                E -> E#mempool_entry.fee
            end,
            %% Find ephemeral anchors in parent
            case find_ephemeral_anchor(ParentTx, ParentFee) of
                {has_ephemeral, AnchorIdx} ->
                    %% Check if this child spends the anchor
                    case lists:member({ParentTxid, AnchorIdx}, InputOutpoints) of
                        true ->
                            [{ParentTxid, AnchorIdx, Txid} | InnerAcc];
                        false ->
                            throw({ephemeral_anchor_not_spent, ParentTxid, AnchorIdx, Txid})
                    end;
                none ->
                    InnerAcc
            end
        end, DepsAcc, ParentTxids)
    end, [], TxEntries).

%% Look up inputs for a package transaction.
%% Checks UTXO set, mempool, then package outputs.
lookup_inputs_with_package(#transaction{inputs = Inputs}, PackageTxMap) ->
    {Coins, AnyMissing, AnyCoinbase} = lists:foldl(
        fun(#tx_in{prev_out = #outpoint{hash = H, index = I}},
            {Acc, Missing, Cb}) ->
            case beamchain_chainstate:get_utxo(H, I) of
                {ok, Coin} ->
                    {[Coin | Acc], Missing, Cb orelse Coin#utxo.is_coinbase};
                not_found ->
                    case get_mempool_utxo(H, I) of
                        {ok, Coin} ->
                            {[Coin#utxo{height = ?MEMPOOL_HEIGHT} | Acc],
                             Missing, Cb};
                        not_found ->
                            %% Check package outputs
                            case get_package_utxo(H, I, PackageTxMap) of
                                {ok, Coin} ->
                                    {[Coin#utxo{height = ?MEMPOOL_HEIGHT} | Acc],
                                     Missing, Cb};
                                not_found ->
                                    {Acc, true, Cb}
                            end
                    end
            end
        end,
        {[], false, false},
        Inputs),
    case AnyMissing of
        true -> throw(missing_inputs);
        false -> {lists:reverse(Coins), AnyCoinbase}
    end.

%% Get output from a package transaction.
get_package_utxo(Txid, Vout, PackageTxMap) ->
    case maps:get(Txid, PackageTxMap, undefined) of
        undefined ->
            not_found;
        Tx ->
            Outputs = Tx#transaction.outputs,
            case Vout < length(Outputs) of
                true ->
                    Out = lists:nth(Vout + 1, Outputs),
                    {ok, #utxo{
                        value = Out#tx_out.value,
                        script_pubkey = Out#tx_out.script_pubkey,
                        is_coinbase = false,
                        height = 0
                    }};
                false ->
                    not_found
            end
    end.

%% Find all mempool conflicts for the package.
find_all_package_conflicts(TxPairs) ->
    lists:usort(lists:flatmap(fun({_Txid, Tx}) ->
        find_mempool_conflicts(Tx)
    end, TxPairs)).

%% Core validation.cpp PackageRBFChecks, run against the unchanged mempool.
%% Returns the txids to evict (conflicts, their descendants and orphaned
%% ephemeral parents); evicts nothing.  Package-level failures are thrown as
%% {package_policy, Reason, Details} (Core PCKG_POLICY: submitpackage
%% reports Reason, or "Reason, Details", as package_msg).
package_rbf_checks(DeferredTxs, TxEntries, TotalFee, TotalVSize, ConflictTxids) ->
    NotOnePOneC = pkg_policy(<<"package RBF failed: package must be "
                               "1-parent-1-child">>, <<>>),
    {ParentTxid, ChildTxid, ChildTx} = case DeferredTxs of
        [{PT, _}, {CTid, CT}] -> {PT, CTid, CT};
        _ -> throw(NotOnePOneC)
    end,
    lists:any(fun(#tx_in{prev_out = #outpoint{hash = H}}) -> H =:= ParentTxid end,
              ChildTx#transaction.inputs)
        orelse throw(NotOnePOneC),
    %% No in-mempool parents: the new cluster is the two package txs alone.
    lists:all(fun({_, T}) -> get_parent_txids(T) =:= [] end, DeferredTxs)
        orelse throw(pkg_policy(<<"package RBF failed: new transaction cannot "
                                  "have mempool ancestors">>, <<>>)),

    ConflictEntries = lists:filtermap(fun(Cid) ->
        case ets:lookup(?MEMPOOL_TXS, Cid) of
            [{_, E}] -> {true, E};
            [] -> false
        end
    end, ConflictTxids),

    %% Check RBF signaling (unless full RBF is enabled)
    case beamchain_config:mempool_full_rbf() of
        true -> ok;
        false ->
            lists:foreach(fun(E) ->
                E#mempool_entry.rbf_signaling orelse throw(rbf_not_signaled)
            end, ConflictEntries)
    end,

    %% Rule 5 (Core policy/rbf.cpp GetEntriesForConflicts): the limit is on
    %% distinct CLUSTERS the direct conflicts belong to, not on evictions.
    NClusters = count_conflict_clusters(ConflictTxids),
    NClusters =< ?MAX_RBF_EVICTIONS
        orelse throw(pkg_policy(
                       <<"package RBF failed: too many potential replacements">>,
                       fmt("rejecting replacement ~s; too many conflicting "
                           "clusters (~B > ~B)",
                           [txid_hex(ChildTxid), NClusters, ?MAX_RBF_EVICTIONS]))),

    DescendantsAndSelf = lists:usort(lists:flatmap(fun(Cid) ->
        [Cid | get_all_descendants(Cid)]
    end, ConflictTxids)),
    EphemeralParents = lists:usort(lists:flatmap(fun(EvictTxid) ->
        find_orphaned_ephemeral_parents(EvictTxid)
    end, DescendantsAndSelf)),
    AllEvictTxids = lists:usort(DescendantsAndSelf ++ EphemeralParents),

    EvictedFeeTotal = lists:foldl(fun(Eid, Acc) ->
        case ets:lookup(?MEMPOOL_TXS, Eid) of
            [{_, E}] -> Acc + E#mempool_entry.fee;
            [] -> Acc
        end
    end, 0, AllEvictTxids),

    %% Core PaysForRBF over the package totals, errors attributed to the child.
    AntiDoS = <<"package RBF failed: insufficient anti-DoS fees">>,
    TotalFee >= EvictedFeeTotal
        orelse throw(pkg_policy(AntiDoS,
                       fmt("rejecting replacement ~s, less fees than "
                           "conflicting txs; ~s < ~s",
                           [txid_hex(ChildTxid), format_money(TotalFee),
                            format_money(EvictedFeeTotal)]))),
    %% Core DEFAULT_INCREMENTAL_RELAY_FEE = 100 sat/kvB; GetFee(vsize) = ceil(vsize/10).
    MinAdditionalFee = (TotalVSize * ?DEFAULT_INCREMENTAL_RELAY_FEE + 999) div 1000,
    (TotalFee - EvictedFeeTotal) >= MinAdditionalFee
        orelse throw(pkg_policy(AntiDoS,
                       fmt("rejecting replacement ~s, not enough additional "
                           "fees to relay; ~s < ~s",
                           [txid_hex(ChildTxid),
                            format_money(TotalFee - EvictedFeeTotal),
                            format_money(MinAdditionalFee)]))),

    %% The package must be a chunk of its own: package feerate strictly above
    %% the parent's (CFeeRate compares exact fractions in Core v31).
    {ParentFee, ParentVSize} = hd([{E#mempool_entry.fee, E#mempool_entry.vsize}
                                   || {T, _, E, _} <- TxEntries, T =:= ParentTxid]),
    TotalFee * ParentVSize > ParentFee * TotalVSize
        orelse throw(pkg_policy(
                       <<"package RBF failed: package feerate is less than or "
                         "equal to parent feerate">>,
                       fmt("package feerate ~s <= parent feerate is ~s",
                           [feerate_string(TotalFee, TotalVSize),
                            feerate_string(ParentFee, ParentVSize)]))),

    %% Cluster limits on the post-replacement cluster, which is the package
    %% itself (no mempool ancestors; the package txs have no descendants).
    PkgAdjWeight = lists:sum([E#mempool_entry.adj_weight
                              || {_, _, E, _} <- TxEntries]),
    (length(TxEntries) =< ?MAX_CLUSTER_COUNT
     andalso PkgAdjWeight =< ?MAX_CLUSTER_WEIGHT)
        orelse throw(pkg_policy(<<"too-large-cluster">>, <<>>)),

    %% Core ImprovesFeerateDiagram: the package (one chunk, since its feerate
    %% beats the parent's) against what it evicts.
    try check_cluster_rbf_diagram(TotalFee, TotalVSize, AllEvictTxids)
    catch
        throw:rbf_cluster_diagram_not_dominated ->
            throw(pkg_policy(<<"package RBF failed: insufficient feerate: "
                               "does not improve feerate diagram">>, <<>>))
    end,
    AllEvictTxids.

%% The per-tx gates accept_package_txs/3 runs after the evictions, run here
%% first so a package that fails one of them evicts nothing: scripts, dust
%% (a parent deferred at the RBF gate never reached GATE 13/13b) and TRUC.
package_rbf_prevalidate(TxEntries) ->
    PackageTxMap = [{Txid, Tx} || {Txid, Tx, _Entry, _Coins} <- TxEntries],
    lists:foreach(fun({_Txid, Tx, Entry, InputCoins}) ->
        Fee = Entry#mempool_entry.fee,
        case pre_check_ephemeral_tx(Tx, Fee) of
            ok -> ok;
            {error, EphReason} -> throw(EphReason)
        end,
        _ = check_dust(Tx, Fee),
        case check_truc_package_rules(Tx, Entry#mempool_entry.vsize,
                                      PackageTxMap, get_parent_txids(Tx)) of
            ok -> ok;
            {error, TrucErr} -> throw(TrucErr)
        end,
        verify_scripts(Tx, InputCoins)
    end, lists:reverse(TxEntries)).

%% Remove the replaced txs with the same bookkeeping as the single-tx commit
%% phase (do_add_transaction/4 steps 13b, 16 and 18).
apply_package_rbf_evictions(EvictTxids, State) ->
    EvictedVBytes = lists:foldl(fun(Eid, Acc) ->
        case ets:lookup(?MEMPOOL_TXS, Eid) of
            [{_, E}] -> Acc + E#mempool_entry.vsize;
            [] -> Acc
        end
    end, 0, EvictTxids),
    Present = [T || T <- EvictTxids, ets:member(?MEMPOOL_TXS, T)],
    apply_staged_evictions(Present),
    State2 = lists:foldl(fun(T, St) -> cluster_remove_tx(T, St) end,
                         State, Present),
    logger:debug("mempool: package rbf evicted ~B txs", [length(Present)]),
    State2#state{
        total_bytes = max(0, State2#state.total_bytes - EvictedVBytes),
        total_count = max(0, State2#state.total_count - length(Present))
    }.

pkg_policy(Reason, Details) ->
    {package_policy, Reason, Details}.

fmt(Format, Args) ->
    iolist_to_binary(io_lib:format(Format, Args)).

txid_hex(Txid) ->
    beamchain_serialize:hex_encode(beamchain_serialize:reverse_bytes(Txid)).

%% Core FormatMoney: 8 decimals, trailing zeros trimmed down to 2.
format_money(Sats) when Sats < 0 ->
    <<"-", (format_money(-Sats))/binary>>;
format_money(Sats) ->
    Frac0 = lists:flatten(io_lib:format("~8..0B", [Sats rem 100000000])),
    Frac = trim_money_zeros(lists:reverse(Frac0)),
    fmt("~B.~s", [Sats div 100000000, Frac]).

trim_money_zeros([$0 | Rest]) when length(Rest) >= 2 -> trim_money_zeros(Rest);
trim_money_zeros(Rev) -> lists:reverse(Rev).

%% Core CFeeRate::ToString: GetFeePerK() as "<sat/vB>.<3 decimals> sat/vB".
feerate_string(Fee, VSize) ->
    PerK = Fee * 1000 div max(1, VSize),
    fmt("~B.~3..0B sat/vB", [PerK div 1000, PerK rem 1000]).

%% Accept all package transactions (after CPFP validation passed).
accept_package_txs(TxEntries, EphemeralDeps, State) ->
    %% Build package map for TRUC checks
    PackageTxMap = [{Txid, Tx} || {Txid, Tx, _Entry, _Coins} <- TxEntries],

    %% A child that failed its individual attempt with missing inputs was put
    %% in the orphan pool.  Take the package txs out of it first: otherwise
    %% inserting the parent below promotes the child through
    %% reprocess_orphans/2, and the loop then inserts the child a second
    %% time, counting it twice and seeing it in its own cluster (which
    %% refused a package at the cluster limit, core-regtest
    %% package_rbf/at-limit).
    drop_package_orphans(TxEntries),

    %% Register ephemeral anchor dependencies
    %% EphemeralDeps = [{ParentTxid, AnchorIndex, ChildTxid}, ...]
    lists:foreach(fun({ParentTxid, AnchorIdx, ChildTxid}) ->
        ets:insert(?MEMPOOL_EPHEMERAL, {{ParentTxid, AnchorIdx}, ChildTxid})
    end, EphemeralDeps),

    lists:foldl(fun({Txid, Tx, Entry, InputCoins}, St) ->
        %% Verify scripts
        verify_scripts(Tx, InputCoins),

        VSize = Entry#mempool_entry.vsize,
        Fee = Entry#mempool_entry.fee,
        AdjWeight = Entry#mempool_entry.adj_weight,

        %% Cluster limits (package path) — count + sigop-adjusted WEIGHT.
        %% Core validation.cpp:1521 emits "too-large-cluster" for the package
        %% surface too.  Kept BEFORE the (now removed) ancestor/descendant gates
        %% so the cluster is never left unbounded in size.
        check_cluster_limits(Tx, AdjWeight),

        %% Ancestor/descendant limits REMOVED (Core v31 deprecation, see
        %% do_add_transaction/3 GATE 17).  Stats still computed for the entry.
        {AncCount, AncSize, AncFee} = compute_ancestors(Tx, Fee, VSize),

        %% TRUC checks for package transactions
        MempoolParentTxids = get_parent_txids(Tx),
        case check_truc_package_rules(Tx, VSize, PackageTxMap, MempoolParentTxids) of
            ok -> ok;
            {error, TrucErr} -> throw(TrucErr)
        end,

        %% Update entry with computed ancestors
        Entry2 = Entry#mempool_entry{
            ancestor_count = AncCount,
            ancestor_size = AncSize,
            ancestor_fee = AncFee
        },

        %% Insert into tables
        insert_entry(Entry2),

        %% Update ancestors
        update_ancestors_for_new_tx(Tx, VSize, Fee),

        %% Update cluster membership
        St2 = cluster_add_tx(Txid, Tx, Fee, VSize, St),

        %% Reprocess orphans (state-threaded — promoted orphans' state
        %% changes propagate into the final struct update below).
        St3 = reprocess_orphans(Txid, St2),

        St3#state{
            total_bytes = St3#state.total_bytes + VSize,
            total_count = St3#state.total_count + 1
        }
    end, State, lists:reverse(TxEntries)).

drop_package_orphans(TxEntries) ->
    lists:foreach(fun({Txid, Tx, _Entry, _Coins}) ->
        Wtxid = beamchain_serialize:wtx_hash(Tx),
        case ets:lookup(?MEMPOOL_ORPHANS, Wtxid) of
            [{Wtxid, _OTx, _Expiry, Announcers, Weight}] ->
                erase_orphan_entry(Wtxid, Txid, Announcers, Weight);
            _ ->
                ok
        end
    end, TxEntries).

%%% ===================================================================
%%% Internal: input lookup
%%% ===================================================================

%% Look up all inputs. For each input, first check the UTXO set
%% (confirmed outputs), then fall back to mempool outputs.
lookup_inputs(Tx) ->
    lookup_inputs_for_tx(Tx).

lookup_inputs_for_tx(#transaction{inputs = Inputs} = Tx) ->
    {Coins, AnyMissing, AnyCoinbase} = lists:foldl(
        fun(#tx_in{prev_out = #outpoint{hash = H, index = I}},
            {Acc, Missing, Cb}) ->
            case beamchain_chainstate:get_utxo(H, I) of
                {ok, Coin} ->
                    {[Coin | Acc], Missing,
                     Cb orelse Coin#utxo.is_coinbase};
                not_found ->
                    %% check mempool
                    case get_mempool_utxo(H, I) of
                        {ok, Coin} ->
                            {[Coin#utxo{height = ?MEMPOOL_HEIGHT} | Acc],
                             Missing, Cb};
                        not_found ->
                            case dry_run_pkg_utxo(H, I) of
                                {ok, Coin} ->
                                    {[Coin | Acc], Missing, Cb};
                                not_found ->
                                    {Acc, true, Cb}
                            end
                    end
            end
        end,
        {[], false, false},
        Inputs),
    case AnyMissing of
        true ->
            %% W96 GATE 5b: 'txn-already-known' — before declaring an orphan,
            %% check whether ANY of this tx's outputs is already in the UTXO
            %% cache.  If so, the tx is already mined (or replays a mined one);
            %% treat as TX_CONFLICT, not as an orphan.  Without this, an
            %% attacker can replay a confirmed tx as an "orphan" and burn peer
            %% orphan-pool resources indefinitely.
            %% Core validation.cpp:858-867:
            %%   for each output: if coins_cache.HaveCoinInCache(COutPoint(hash, out))
            %%       return Invalid(TX_CONFLICT, "txn-already-known")
            case check_tx_already_known(Tx) of
                already_known ->
                    throw('txn-already-known');
                not_known ->
                    throw(orphan)
            end;
        false ->
            {lists:reverse(Coins), AnyCoinbase}
    end.

%%% ===================================================================
%%% Policy constant accessors (for test verification of Core parity)
%%% ===================================================================

%% @doc Max transactions in a cluster — Core DEFAULT_CLUSTER_LIMIT (policy.h:72)
cluster_count_limit() -> ?MAX_CLUSTER_COUNT.

%% @doc Max vbytes in a cluster — Core DEFAULT_CLUSTER_SIZE_LIMIT_KVB * 1000 (policy.h:74).
%% This is the REPORTED figure (Core rpc/mempool.cpp:1062 pushes
%% limits.cluster_size_vbytes).  The enforcement bound is cluster_weight_limit/0.
cluster_vbytes_limit() -> ?MAX_CLUSTER_VBYTES.

%% @doc Max sigop-adjusted WEIGHT in a cluster — Core txmempool.cpp:181
%% max_cluster_size = cluster_size_vbytes * WITNESS_SCALE_FACTOR = 404000.
cluster_weight_limit() -> ?MAX_CLUSTER_WEIGHT.

%% @doc Core DEFAULT_INCREMENTAL_RELAY_FEE = 100 sat/kvB (policy.h:48).
%% Used by RBF Rule 4 (PaysForRBF) and TrimToSize rolling-fee bump.
incremental_relay_fee_constant() -> ?DEFAULT_INCREMENTAL_RELAY_FEE.

%% @doc Core ROLLING_FEE_HALFLIFE = 43200 s (12 h) (txmempool.h:212).
%% Governs exponential decay of the rolling minimum fee rate.
rolling_fee_halflife_constant() -> 43200.

%% @doc Core DEFAULT_MEMPOOL_EXPIRY_HOURS = 336 (kernel/mempool_options.h:23).
mempool_expiry_hours_constant() -> ?MEMPOOL_EXPIRY_HOURS.

%% @doc Test-exported wrapper for compute_ancestors/3.
compute_ancestors_for_test(Tx, Fee, VSize) ->
    compute_ancestors(Tx, Fee, VSize).

%% @doc Test-exported wrapper for check_descendant_limits/2.
%%
%% NOTE (Core v31 cluster mempool): check_descendant_limits/2 is NO LONGER part
%% of transaction acceptance — Core deprecated -limitdescendantcount in favour of
%% the cluster limits (init.cpp:656) and "too-long-mempool-chain" no longer exists
%% in bitcoin-core/src.  The function and this wrapper are retained only so the
%% existing exported-surface tests keep compiling; nothing in
%% do_add_transaction/3, do_add_transaction_dry_run/2 or accept_package_txs/3
%% calls it.  Cluster size is bounded by check_cluster_limits/2.
check_descendant_limits_for_test(Tx, VSize) ->
    check_descendant_limits(Tx, VSize).

%% @doc Test-exported wrapper for check_cluster_limits/2.
%% Second argument is the new transaction's UNROUNDED sigop-adjusted WEIGHT
%% (max(tx_weight, sigops*20)), not its vsize.
check_cluster_limits_for_test(Tx, AdjWeight) ->
    check_cluster_limits(Tx, AdjWeight).

%%% ===================================================================
%%% Internal: standardness checks
%%% ===================================================================

check_standard(#transaction{version = V, inputs = Inputs, outputs = Outputs} = Tx) ->
    %% version must be 1, 2, or 3 (v3 = TRUC)
    %% mirrors Bitcoin Core TX_MIN_STANDARD_VERSION / TX_MAX_STANDARD_VERSION
    (V =:= 1 orelse V =:= 2 orelse V =:= 3) orelse throw(version),
    %% weight limit — mirrors Bitcoin Core MAX_STANDARD_TX_WEIGHT
    Weight = beamchain_serialize:tx_weight(Tx),
    Weight =< ?MAX_STANDARD_TX_WEIGHT orelse throw(tx_size),
    %% CVE-2017-12842: non-witness (base) serialization must be >= 65 bytes.
    %% A 64-byte transaction is indistinguishable from an internal merkle node,
    %% allowing an attacker to fake SPV proofs. Bitcoin Core policy.h:
    %% MIN_STANDARD_TX_NONWITNESS_SIZE = 65.
    NonWitnessSize = byte_size(beamchain_serialize:encode_transaction(Tx, no_witness)),
    %% Distinct Core token: the <65-byte nonwitness case is "tx-size-small"
    %% (validation.cpp PreChecks), NOT "tx-size" (the >MAX_STANDARD_TX_WEIGHT
    %% policy reason).  Same reject decision, different reason string.
    NonWitnessSize >= ?MIN_STANDARD_TX_NONWITNESS_SIZE orelse throw(tx_size_small),
    %% input scriptSig checks — mirrors Bitcoin Core IsStandardTx input loop:
    %%   (1) scriptSig size <= MAX_STANDARD_SCRIPTSIG_SIZE (1650 bytes)
    %%   (2) scriptSig must be push-only
    lists:foreach(fun(#tx_in{script_sig = SS}) ->
        byte_size(SS) =< ?MAX_STANDARD_SCRIPTSIG_SIZE orelse throw(scriptsig_size),
        beamchain_script:is_push_only(SS) orelse throw(scriptsig_not_pushonly)
    end, Inputs),
    %% output standardness + datacarrier budget — mirrors Bitcoin Core IsStandardTx output loop:
    %%   (1) each output scriptPubKey must be standard (nonstandard → reject)
    %%   (2) OP_RETURN (nulldata) outputs consume from MAX_OP_RETURN_RELAY budget
    %%   The W56-fixed OP_RETURN classifier: remainder after 0x6a must be push-only;
    %%   if not, it is nonstandard (matching Core's Solver / IsPushOnly gate).
    DatacarrierLeft = lists:foldl(fun(#tx_out{script_pubkey = SPK}, Budget) ->
        case classify_output_standard(SPK) of
            op_return ->
                Size = byte_size(SPK),
                Size =< Budget orelse throw(datacarrier),
                Budget - Size;
            nonstandard ->
                throw(scriptpubkey);
            _Known ->
                Budget
        end
    end, ?MAX_OP_RETURN_RELAY, Outputs),
    _ = DatacarrierLeft,
    ok.

%% @doc Classify a scriptPubKey for mempool standardness, applying the
%% W56 push-only gate for OP_RETURN outputs (mirrors Bitcoin Core Solver).
%%   <<16#6a, Rest/binary>> is NULL_DATA only if Rest is entirely push opcodes.
%%   A truncated or non-push remainder makes it NONSTANDARD.
classify_output_standard(<<16#6a, Rest/binary>>) ->
    case beamchain_script:is_push_only(Rest) of
        true  -> op_return;
        false -> nonstandard
    end;
classify_output_standard(<<16#76, 16#a9, 16#14, _:20/binary, 16#88, 16#ac>>) -> p2pkh;
classify_output_standard(<<16#a9, 16#14, _:20/binary, 16#87>>)               -> p2sh;
classify_output_standard(<<16#00, 16#14, _:20/binary>>)                       -> p2wpkh;
classify_output_standard(<<16#00, 16#20, _:32/binary>>)                       -> p2wsh;
classify_output_standard(<<16#51, 16#20, _:32/binary>>)                       -> p2tr;
classify_output_standard(<<16#51, 16#02, 16#4e, 16#73>>)                      -> p2a;
%% Future witness versions (v2..v16, programs 2..40 bytes) are standard per Core
classify_output_standard(<<WitVer:8, Len:8, _:Len/binary>>)
  when (WitVer >= 16#51 andalso WitVer =< 16#60), (Len >= 2 andalso Len =< 40) ->
    {witness, WitVer - 16#50};
%% Bare pubkey (P2PK): 0x21 <33B> 0xac or 0x41 <65B> 0xac — standard per Core
%% (Solver → TX_PUBKEY; IsStandard accepts, policy.cpp:80-97). Solver checks the
%% witness-program shape first, so these arms sit after the witness arm above.
classify_output_standard(<<16#21, _:33/binary, 16#ac>>) -> pubkey;
classify_output_standard(<<16#41, _:65/binary, 16#ac>>) -> pubkey;
%% Bare multisig OP_M <pk1>..<pkN> OP_N OP_CHECKMULTISIG — standard up to x-of-3
%% (Core IsStandard MULTISIG n<=3, m<=n; default -permitbaremultisig=true accepts
%% bare multisig, policy.cpp:82-95 + 151-153). Reuses the input-side tail decoder.
classify_output_standard(<<M, Rest/binary>>) when M >= 16#51, M =< 16#60 ->
    case classify_multisig_tail(Rest, M - 16#50) of
        true  -> multisig;
        false -> nonstandard
    end;
classify_output_standard(_) -> nonstandard.

%%% ===================================================================
%%% Internal: IsWitnessStandard (Bitcoin Core policy/policy.cpp:265-351)
%%% ===================================================================

%% @doc Check that all witness fields in Tx satisfy policy limits.
%% InputCoins is a list of #utxo{} in the same order as Tx#transaction.inputs.
%% Mirrors Bitcoin Core IsWitnessStandard (policy.cpp:265-351).
%%
%% Gates:
%%   1. Coinbase inputs are exempt (policy.cpp:267-268).
%%   2. Inputs with empty witness are skipped (policy.cpp:273-275).
%%   3. P2A (pay-to-anchor) prevout with any witness → reject (policy.cpp:282-285).
%%   4. P2SH prevout: extract redeemScript via eval_script on scriptSig;
%%      failure or empty stack → reject (policy.cpp:287-299).
%%   5. Non-witness-program prevScript paired with non-empty witness → reject
%%      (policy.cpp:303-306).
%%   6. P2WSH (v0, 32-byte program): script ≤ 3600 B; stack items (excl. script)
%%      ≤ 100; each non-script item ≤ 80 B (policy.cpp:308-319).
%%   7. P2TR (v1, 32-byte, not P2SH-wrapped): annex (0x50 first byte) → reject;
%%      script-path (≥2 stack elements): control block leaf 0xc0 → each stack item
%%      ≤ 80 B; empty stack → reject (policy.cpp:321-349).
-spec is_witness_standard(#transaction{}, [#utxo{}]) -> boolean().
is_witness_standard(#transaction{inputs = Inputs}, InputCoins) ->
    %% Gate 1: coinbases are exempt — but coinbase txs never reach the mempool,
    %% so the list will always be non-empty prevout coins here.  We match Core's
    %% IsCoinBase() guard anyway for safety: a coinbase tx has a single input
    %% whose prev_out hash is all-zeros and index is 16#ffffffff.
    case is_coinbase_tx(Inputs) of
        true ->
            true;
        false ->
            check_witness_standard_inputs(lists:zip(Inputs, InputCoins), false)
    end.

%% @private Scan (Input, Coin) pairs; P2SH flag propagated into recursive call.
check_witness_standard_inputs([], _) ->
    true;
check_witness_standard_inputs([{Input, Coin} | Rest], _) ->
    Witness = Input#tx_in.witness,
    %% Gate 2: skip inputs with empty / absent witness (policy.cpp:273-275)
    case witness_is_empty(Witness) of
        true ->
            check_witness_standard_inputs(Rest, false);
        false ->
            %% Resolve the effective prevScript and p2sh flag
            PrevScript = Coin#utxo.script_pubkey,
            %% Gate 3: P2A with any witness → nonstandard (policy.cpp:282-285)
            case beamchain_script:is_pay_to_anchor(PrevScript) of
                true ->
                    false;
                false ->
                    %% Gate 4: P2SH wrapping — extract redeemScript
                    {EffectivePrevScript, IsP2SH} =
                        case is_p2sh_script(PrevScript) of
                            true ->
                                ScriptSig = Input#tx_in.script_sig,
                                case beamchain_script:eval_script(
                                        ScriptSig, [], ?SCRIPT_VERIFY_NONE,
                                        no_checker, base) of
                                    {ok, [RS | _]} ->
                                        {RS, true};
                                    {ok, []} ->
                                        %% empty stack after scriptSig eval → reject
                                        {<<>>, reject};
                                    {error, _} ->
                                        {<<>>, reject}
                                end;
                            false ->
                                {PrevScript, false}
                        end,
                    case IsP2SH of
                        reject ->
                            false;
                        _ ->
                            check_witness_script(EffectivePrevScript, IsP2SH,
                                                 Witness, Rest)
                    end
            end
    end.

%% @private Check one input's witness against its resolved prevScript.
check_witness_script(PrevScript, IsP2SH, Witness, Rest) ->
    case extract_witness_version_program(PrevScript) of
        none ->
            %% Gate 5: non-witness prevScript with non-empty witness → reject
            %% (policy.cpp:303-306)
            false;
        {ok, WitnessVersion, WitnessProgram} ->
            %% Gate 6: P2WSH limits (v0, 32-byte program) — policy.cpp:308-319
            case {WitnessVersion, byte_size(WitnessProgram)} of
                {0, 32} ->
                    %% Last element is the witness script
                    case Witness of
                        [] ->
                            %% no items at all — script is missing, invalid
                            false;
                        _ ->
                            WitnessScript = lists:last(Witness),
                            StackItems = lists:droplast(Witness),
                            byte_size(WitnessScript) =< ?MAX_STANDARD_P2WSH_SCRIPT_SIZE
                                andalso length(StackItems) =< ?MAX_STANDARD_P2WSH_STACK_ITEMS
                                andalso lists:all(
                                    fun(Item) ->
                                        byte_size(Item) =< ?MAX_STANDARD_P2WSH_STACK_ITEM_SIZE
                                    end, StackItems)
                                andalso check_witness_standard_inputs(Rest, false)
                    end;
                %% Gate 7: P2TR limits (v1, 32-byte, not P2SH-wrapped)
                %% policy.cpp:321-349
                {1, 32} when IsP2SH =:= false ->
                    check_taproot_witness(Witness, Rest);
                _ ->
                    %% Other witness versions / program sizes — no extra policy limits
                    check_witness_standard_inputs(Rest, false)
            end
    end.

%% @private Taproot-specific witness policy (policy.cpp:324-349).
check_taproot_witness(Stack, Rest) ->
    %% Determine if there is an annex (last element starts with ANNEX_TAG,
    %% and there are at least 2 elements so the annex is not the only item).
    {AnnexPresent, EffStack} =
        case Stack of
            [_ | _] when length(Stack) >= 2 ->
                Last = lists:last(Stack),
                case Last of
                    <<AnnexFirstByte, _/binary>> when AnnexFirstByte =:= ?ANNEX_TAG ->
                        %% annex present → nonstandard (policy.cpp:327-330)
                        {annex, Stack};
                    _ ->
                        {false, Stack}
                end;
            _ ->
                {false, Stack}
        end,
    case AnnexPresent of
        annex ->
            false;
        false ->
            case length(EffStack) of
                0 ->
                    %% Gate 7e: 0 stack elements — invalid by consensus, reject here too
                    %% (policy.cpp:345-348)
                    false;
                1 ->
                    %% Key-path spend: no extra policy limits (policy.cpp:342-344)
                    check_witness_standard_inputs(Rest, false);
                _ ->
                    %% Script-path spend: pop control block (last), then script
                    %% The remaining items are the actual script arguments.
                    %% policy.cpp:331-341
                    ControlBlock = lists:last(EffStack),
                    case ControlBlock of
                        <<>> ->
                            %% Empty control block — invalid
                            false;
                        <<LeafVersion, _/binary>> ->
                            LeafType = LeafVersion band ?TAPROOT_LEAF_MASK,
                            case LeafType =:= ?TAPROOT_LEAF_TAPSCRIPT of
                                true ->
                                    %% Tapscript: every non-cb, non-script item ≤ 80 B
                                    %% Stack is [args..., script, control_block]; we check
                                    %% all args (everything except the last two).
                                    ScriptAndBelow = lists:droplast(EffStack), %% drop CB
                                    Args = lists:droplast(ScriptAndBelow),     %% drop script
                                    lists:all(
                                        fun(Item) ->
                                            byte_size(Item) =<
                                                ?MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE
                                        end, Args)
                                    andalso check_witness_standard_inputs(Rest, false);
                                false ->
                                    %% Non-tapscript leaf version — no extra size limits
                                    check_witness_standard_inputs(Rest, false)
                            end
                    end
            end
    end.

%% @private True when a tx's inputs form a coinbase transaction
%% (single input, all-zero txid, vout=0xffffffff).
is_coinbase_tx([#tx_in{prev_out = #outpoint{hash = <<0:256>>,
                                             index = 16#ffffffff}}]) ->
    true;
is_coinbase_tx(_) ->
    false.

%% @private True when a witness is absent or the empty list.
witness_is_empty(undefined) -> true;
witness_is_empty([])        -> true;
witness_is_empty(_)         -> false.

%% @private True when scriptPubKey is P2SH (OP_HASH160 <20> OP_EQUAL).
is_p2sh_script(<<16#a9, 16#14, _:20/binary, 16#87>>) -> true;
is_p2sh_script(_)                                     -> false.

%% @private Decode witness version + program from scriptPubKey.
%% Returns {ok, Version, Program} or 'none'.
%% Version 0 = OP_0; Version N = OP_1..OP_16 (N = opcode - 16#50).
extract_witness_version_program(<<16#00, Len, Program/binary>>)
  when Len >= 2, Len =< 40, byte_size(Program) =:= Len ->
    {ok, 0, Program};
extract_witness_version_program(<<WitVerOp, Len, Program/binary>>)
  when WitVerOp >= 16#51, WitVerOp =< 16#60,
       Len >= 2, Len =< 40, byte_size(Program) =:= Len ->
    {ok, WitVerOp - 16#50, Program};
extract_witness_version_program(_) ->
    none.

%%% ===================================================================
%%% Internal: mempool conflict detection + RBF
%%% ===================================================================

check_mempool_conflicts(Tx, _InputCoins, SigopCost) ->
    case find_mempool_conflicts(Tx) of
        [] ->
            {ok, [], 0};
        ConflictTxids ->
            %% attempt RBF (BIP 125)
            %% Returns {ok, EvictedTxids, EvictedVBytes} or throws error
            do_rbf(Tx, ConflictTxids, SigopCost)
    end.

find_mempool_conflicts(#transaction{inputs = Inputs}) ->
    lists:usort(lists:filtermap(
        fun(#tx_in{prev_out = #outpoint{hash = H, index = I}}) ->
            Key = {H, I},
            case ets:lookup(?MEMPOOL_OUTPOINTS, Key) of
                [{Key, SpendingTxid}] -> {true, SpendingTxid};
                [] -> false
            end
        end,
        Inputs)).

%% @doc Replace-by-fee (BIP 125 + Full RBF).
%% Full RBF (Bitcoin Core 28.0+): allows replacement of any unconfirmed tx
%% regardless of BIP125 opt-in signaling, when mempoolfullrbf=1.
do_rbf(NewTx, ConflictTxids, SigopCost) ->
    %% gather all conflicting entries
    ConflictEntries = lists:filtermap(fun(Cid) ->
        case ets:lookup(?MEMPOOL_TXS, Cid) of
            [{_, E}] -> {true, E};
            [] -> false
        end
    end, ConflictTxids),

    %% 1. Check RBF signaling (unless full RBF is enabled)
    FullRbfEnabled = beamchain_config:mempool_full_rbf(),
    case FullRbfEnabled of
        true ->
            ok;  %% Full RBF: no signaling required
        false ->
            %% BIP 125: all conflicting txs must signal RBF
            lists:foreach(fun(E) ->
                E#mempool_entry.rbf_signaling orelse throw(rbf_not_signaled)
            end, ConflictEntries)
    end,

    %% 2. new tx must not add new unconfirmed parents (Rule 2)
    %% The replacement transaction may only include an unconfirmed input
    %% if that input was included in one of the original transactions.
    %% Core: validation.cpp HasNoNewUnconfirmedParents check.
    NewParents = get_parent_txids(NewTx),
    OldParents = lists:usort(lists:flatmap(fun(E) ->
        get_parent_txids(E#mempool_entry.tx)
    end, ConflictEntries)),
    NewUnconfirmed = NewParents -- OldParents -- ConflictTxids,
    NewUnconfirmed =:= [] orelse throw(rbf_new_unconfirmed_inputs),

    %% 2b. EntriesAndTxidsDisjoint (Core: policy/rbf.cpp EntriesAndTxidsDisjoint).
    %% None of the replacement tx's in-mempool ancestors may be a direct conflict.
    %% If an ancestor is also a conflict, the replacement would spend the output
    %% of a tx it is trying to evict — an impossible state.
    DirectConflictSet = sets:from_list(ConflictTxids),
    lists:foreach(fun(AncTxid) ->
        (not sets:is_element(AncTxid, DirectConflictSet))
            orelse throw(rbf_spends_conflicting_tx)
    end, NewParents),

    %% 3. collect all descendants of conflicting txs (Rule 5)
    %% Max 100 transactions can be evicted (conflicting txs + descendants)
    DescendantsAndSelf = lists:usort(lists:flatmap(fun(Cid) ->
        [Cid | get_all_descendants(Cid)]
    end, ConflictTxids)),

    %% Also include ephemeral anchor parents whose dust is no longer spent
    EphemeralParents = lists:usort(lists:flatmap(fun(EvictTxid) ->
        find_orphaned_ephemeral_parents(EvictTxid)
    end, DescendantsAndSelf)),

    AllEvictTxids = lists:usort(DescendantsAndSelf ++ EphemeralParents),
    %% Rule 5 (Core policy/rbf.cpp GetEntriesForConflicts): the limit is on
    %% distinct CLUSTERS the direct conflicts belong to, not on evictions.
    count_conflict_clusters(ConflictTxids) =< ?MAX_RBF_EVICTIONS
        orelse throw(rbf_too_many_evictions),

    AllEvictEntries = lists:filtermap(fun(Eid) ->
        case ets:lookup(?MEMPOOL_TXS, Eid) of
            [{_, E}] -> {true, E};
            [] -> false
        end
    end, AllEvictTxids),

    %% 4. new tx fee must be >= sum of all evicted fees (Rule 3)
    EvictedFeeTotal = lists:foldl(fun(E, Acc) ->
        Acc + E#mempool_entry.fee
    end, 0, AllEvictEntries),

    %% compute new tx fee from its inputs
    NewTotalIn = compute_tx_input_value(NewTx),
    NewTotalOut = lists:foldl(fun(#tx_out{value = V}, A) -> A + V end,
                               0, NewTx#transaction.outputs),
    NewFee = NewTotalIn - NewTotalOut,
    NewFee >= EvictedFeeTotal orelse throw(rbf_insufficient_fee),

    %% 5. additional fee must cover incremental relay fee for new tx (Rule 4)
    %% additional_fees >= relay_fee * new_tx_vsize
    %% Core: policy/rbf.cpp PaysForRBF — relay_fee.GetFee(replacement_vsize).
    %% Use sigop-adjusted vsize (matching Core's ws.m_vsize = GetTxSize() which
    %% calls GetVirtualTransactionSize(nTxWeight, sigOpCost, nBytesPerSigOp)).
    %% Core DEFAULT_INCREMENTAL_RELAY_FEE = 100 sat/kvB (NOT 1000 = MIN_RELAY_TX_FEE).
    %% relay_fee.GetFee(vsize) = ceil(vsize * 100 / 1000) = ceil(vsize / 10).
    NewVSize = beamchain_serialize:tx_sigop_vsize(NewTx, SigopCost),
    MinAdditionalFee = (NewVSize * ?DEFAULT_INCREMENTAL_RELAY_FEE + 999) div 1000,
    (NewFee - EvictedFeeTotal) >= MinAdditionalFee
        orelse throw(rbf_insufficient_additional_fee),

    %% Note: Core does NOT require the replacement's fee-rate to exceed each
    %% individual conflict's fee-rate; Rules 3+4 above are the only fee gates.
    %% A per-conflict fee-rate check was present in earlier beamchain code and
    %% has been removed as a non-Core policy gate (it would reject valid
    %% replacements where the new tx is larger but pays more absolute fee).

    %% 6. cluster-based RBF check: new tx's diagram must dominate old cluster's diagram
    %% This ensures the replacement improves the mempool's fee-rate quality
    check_cluster_rbf_diagram(NewFee, NewVSize, AllEvictTxids),

    %% STAGE the eviction; do not apply it.  The replacement still has to
    %% pass every later ATMP gate (fee floor, TRUC, cluster limits, BIP68,
    %% scripts).  Removing the conflicts here let a replacement that failed
    %% one of those gates -- e.g. an invalid signature, which costs the
    %% sender nothing -- evict them anyway, and made testmempoolaccept
    %% (dry_run_atmp/2) evict them too.  Core stages the removals in its
    %% ChangeSet and applies them only in Finalize (validation.cpp
    %% StageRemoval / ChangeSet::Apply); do_add_transaction/4 applies them
    %% via apply_staged_evictions/1 once every gate has passed.
    EvictedVBytes = lists:foldl(fun(E, Acc) ->
        Acc + E#mempool_entry.vsize
    end, 0, AllEvictEntries),

    logger:debug("mempool: rbf staged ~B evictions (fullrbf=~p)",
                 [length(AllEvictTxids), FullRbfEnabled]),
    {ok, AllEvictTxids, EvictedVBytes}.

%% @doc Apply evictions staged by do_rbf/3 or do_truc_sibling_eviction/3.
%% Called only from the commit phase of do_add_transaction/4, after every
%% gate has passed and BEFORE the replacement is inserted: remove_entry/1
%% deletes the evicted tx's ?MEMPOOL_OUTPOINTS rows, which after the insert
%% would be the replacement's own rows for the shared outpoints.
apply_staged_evictions(Txids) ->
    lists:foreach(fun(Txid) ->
        case remove_entry(Txid) of
            #mempool_entry{} ->
                %% Replaced: the tx left the mempool unmined -- drop its
                %% fee-estimator tracking row (Core removeTx, REPLACED).
                beamchain_fee_estimator:remove_tx(Txid);
            not_found ->
                ok
        end
    end, Txids).

%% Sum the input values for a transaction (UTXO set + mempool).
compute_tx_input_value(#transaction{inputs = Inputs}) ->
    lists:foldl(
        fun(#tx_in{prev_out = #outpoint{hash = H, index = I}}, Acc) ->
            case beamchain_chainstate:get_utxo(H, I) of
                {ok, Coin} -> Acc + Coin#utxo.value;
                not_found ->
                    case get_mempool_utxo(H, I) of
                        {ok, Coin} -> Acc + Coin#utxo.value;
                        not_found -> Acc
                    end
            end
        end, 0, Inputs).

%% @doc Check that the new tx's fee-rate diagram dominates the old cluster's diagram.
%% A diagram dominates if at every cumulative vsize point, it has >= cumulative fee.
%% This ensures the replacement improves mempool quality.
check_cluster_rbf_diagram(NewFee, NewVSize, OldTxids) ->
    %% Build the old fee-rate diagram (cumulative vsize -> cumulative fee)
    OldDiagram = build_feerate_diagram(OldTxids),
    %% Build the new diagram (just the single replacement tx for now)
    NewDiagram = [{NewVSize, NewFee}],
    %% Check dominance: at each point in the old diagram, the new diagram
    %% must have >= cumulative fee at that cumulative vsize
    case diagram_dominates(NewDiagram, OldDiagram) of
        true ->
            ok;
        false ->
            throw(rbf_cluster_diagram_not_dominated)
    end.

%% @doc Build a fee-rate diagram from a list of txids.
%% Returns a list of {cumulative_vsize, cumulative_fee} points, one per chunk,
%% chunks in descending feerate.
%%
%% The txs are chunked the way a linearization chunks them (Core
%% CalculateChunksForRBF): a tx never comes before its in-set parents, so a
%% high-feerate child is chunked together with its cheap parent.  Sorting
%% the txs by their own feerate (the old code) put a child ahead of its
%% parent and overstated the old diagram, which refused a replacement of a
%% wide cheap parent and its child that Core accepts (core-regtest
%% package_rbf/at-limit).  Each connected component is linearized on its
%% own by repeatedly taking the best-feerate ancestor set, adjacent chunks
%% are merged until feerates strictly decrease, and the chunks of all
%% components are then merged by feerate.
build_feerate_diagram(Txids) ->
    Info = maps:from_list(lists:filtermap(fun(Txid) ->
        case ets:lookup(?MEMPOOL_TXS, Txid) of
            [{_, E}] -> {true, {Txid, {E#mempool_entry.fee,
                                       E#mempool_entry.vsize,
                                       E#mempool_entry.tx}}};
            [] -> false
        end
    end, lists:usort(Txids))),
    Parents = maps:map(fun(_Txid, {_, _, Tx}) ->
        [P || P <- get_parent_txids(Tx), maps:is_key(P, Info)]
    end, Info),
    Anc = maps:map(fun(Txid, _) -> diagram_ancestors(Txid, Parents) end, Parents),
    Chunks = lists:append([linearize_component(C, Info, Anc)
                           || C <- diagram_components(Parents)]),
    Sorted = lists:sort(fun({F1, V1}, {F2, V2}) -> F1 * V2 >= F2 * V1 end, Chunks),
    {Diagram, _, _} = lists:foldl(
        fun({Fee, VSize}, {Acc, CumFee, CumVSize}) ->
            NewCumFee = CumFee + Fee,
            NewCumVSize = CumVSize + VSize,
            {[{NewCumVSize, NewCumFee} | Acc], NewCumFee, NewCumVSize}
        end,
        {[], 0, 0},
        Sorted),
    lists:reverse(Diagram).

%% Txid plus its ancestors inside the diagram set, as a set.
diagram_ancestors(Txid, Parents) ->
    diagram_ancestors_loop([Txid], Parents, sets:new()).

diagram_ancestors_loop([], _Parents, Acc) ->
    Acc;
diagram_ancestors_loop([T | Rest], Parents, Acc) ->
    case sets:is_element(T, Acc) of
        true -> diagram_ancestors_loop(Rest, Parents, Acc);
        false -> diagram_ancestors_loop(maps:get(T, Parents, []) ++ Rest,
                                        Parents, sets:add_element(T, Acc))
    end.

%% Connected components of the parent graph (undirected).
diagram_components(Parents) ->
    Adj = maps:fold(fun(T, Ps, A0) ->
        lists:foldl(fun(P, A) ->
            A1 = maps:update_with(T, fun(L) -> [P | L] end, [P], A),
            maps:update_with(P, fun(L) -> [T | L] end, [T], A1)
        end, A0, Ps)
    end, maps:from_list([{T, []} || T <- maps:keys(Parents)]), Parents),
    diagram_components(lists:sort(maps:keys(Parents)), Adj, sets:new(), []).

diagram_components([], _Adj, _Seen, Acc) ->
    Acc;
diagram_components([T | Rest], Adj, Seen, Acc) ->
    case sets:is_element(T, Seen) of
        true -> diagram_components(Rest, Adj, Seen, Acc);
        false ->
            Comp = diagram_ancestors_loop([T], Adj, sets:new()),
            diagram_components(Rest, Adj, sets:union(Seen, Comp),
                               [sets:to_list(Comp) | Acc])
    end.

%% Chunks {Fee, VSize} of one component, in strictly decreasing feerate.
linearize_component(Txids, Info, Anc) ->
    linearize_loop(sets:from_list(Txids), Info, Anc, []).

linearize_loop(Remaining, Info, Anc, Acc) ->
    case sets:size(Remaining) of
        0 -> merge_chunks(lists:reverse(Acc), []);
        _ ->
            Candidates = [begin
                              Set = sets:intersection(maps:get(T, Anc), Remaining),
                              {F, V} = sets:fold(fun(X, {FA, VA}) ->
                                  {XF, XV, _} = maps:get(X, Info),
                                  {FA + XF, VA + XV}
                              end, {0, 0}, Set),
                              {F, V, Set}
                          end || T <- lists:sort(sets:to_list(Remaining))],
            {BF, BV, BSet} = lists:foldl(fun({F, V, _} = C, {BF0, BV0, _} = B) ->
                case F * BV0 > BF0 * V of
                    true -> C;
                    false -> B
                end
            end, hd(Candidates), tl(Candidates)),
            linearize_loop(sets:subtract(Remaining, BSet), Info, Anc,
                           [{BF, BV} | Acc])
    end.

%% Merge each chunk into its predecessor while it has a higher or equal
%% feerate, so the result is a valid chunking (feerates strictly decrease).
merge_chunks([], Stack) ->
    lists:reverse(Stack);
merge_chunks([{F, V} | Rest], [{PF, PV} | Stack]) when F * PV >= PF * V ->
    merge_chunks([{F + PF, V + PV} | Rest], Stack);
merge_chunks([C | Rest], Stack) ->
    merge_chunks(Rest, [C | Stack]).

%% @doc Check if diagram A dominates diagram B (A >= B at all points).
%% Both diagrams are lists of {cumulative_vsize, cumulative_fee}.
diagram_dominates(NewDiagram, OldDiagram) ->
    %% For each point in OldDiagram, find the cumulative fee at that vsize in NewDiagram
    %% The new diagram dominates if NewFee >= OldFee at each point
    lists:all(
        fun({OldVSize, OldFee}) ->
            NewFee = interpolate_diagram(NewDiagram, OldVSize),
            NewFee >= OldFee
        end,
        OldDiagram).

%% @doc Interpolate the cumulative fee at a given vsize in a diagram.
%% Uses linear interpolation between diagram points.
interpolate_diagram([], _VSize) ->
    0;
interpolate_diagram([{V, F}], VSize) when VSize >= V ->
    F;
interpolate_diagram([{V, F} | _], VSize) when VSize =< V ->
    %% Linear interpolation from origin to first point
    (F * VSize) div max(1, V);
interpolate_diagram([{V1, F1}, {V2, F2} | Rest], VSize) when VSize > V1 ->
    case VSize =< V2 of
        true ->
            %% Linear interpolation between V1 and V2
            F1 + ((F2 - F1) * (VSize - V1)) div max(1, (V2 - V1));
        false ->
            interpolate_diagram([{V2, F2} | Rest], VSize)
    end;
interpolate_diagram([{_V, F} | _], _VSize) ->
    %% VSize is before this point - interpolate from origin
    F.

%% Number of distinct mempool clusters (connected components of the
%% spend graph) containing the given txids. Mirrors Core's
%% CTxMemPool::GetUniqueClusterCount used by RBF rule 5.
count_conflict_clusters(Txids) ->
    {_, N} = lists:foldl(fun(T, {Seen, Cnt}) ->
        case sets:is_element(T, Seen) of
            true -> {Seen, Cnt};
            false -> {cluster_component([T], sets:add_element(T, Seen)), Cnt + 1}
        end
    end, {sets:new(), 0}, Txids),
    N.

%% Add every tx connected to the frontier (via parents or children) to Seen.
cluster_component([], Seen) -> Seen;
cluster_component([T | Rest], Seen) ->
    Neigh = case get_tx(T) of
        {ok, Tx} -> get_parent_txids(Tx) ++ find_children(T);
        not_found -> []
    end,
    New = lists:usort([N || N <- Neigh, not sets:is_element(N, Seen)]),
    cluster_component(New ++ Rest,
                      lists:foldl(fun sets:add_element/2, Seen, New)).

%% Get all descendant txids for a given mempool tx.
get_all_descendants(Txid) ->
    get_all_descendants([Txid], [], []).

get_all_descendants([], _Visited, Acc) ->
    Acc;
get_all_descendants([Txid | Rest], Visited, Acc) ->
    case lists:member(Txid, Visited) of
        true ->
            get_all_descendants(Rest, Visited, Acc);
        false ->
            Children = find_children(Txid),
            get_all_descendants(Children ++ Rest,
                                [Txid | Visited],
                                Children ++ Acc)
    end.

%% Find mempool txs that spend outputs of a given txid.
find_children(ParentTxid) ->
    case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
        [{_, Entry}] ->
            NumOutputs = length((Entry#mempool_entry.tx)#transaction.outputs),
            lists:filtermap(fun(Vout) ->
                case ets:lookup(?MEMPOOL_OUTPOINTS, {ParentTxid, Vout}) of
                    [{_, ChildTxid}] -> {true, ChildTxid};
                    [] -> false
                end
            end, lists:seq(0, NumOutputs - 1));
        [] ->
            []
    end.

%%% ===================================================================
%%% Internal: dust check
%%% ===================================================================

%% @doc Check dust policy for a transaction.
%% Ephemeral anchors: zero-value P2A outputs are allowed if fee == 0.
%% The ephemeral anchor MUST be spent by a child in the same package.
%% Fee can be 'undefined' to skip ephemeral anchor checks.
check_dust(#transaction{outputs = Outputs} = Tx, Fee) ->
    %% First, check for P2A policy violations
    check_p2a_policy(Outputs),
    %% Check for ephemeral anchor (zero-value P2A with zero fee)
    EphemeralInfo = find_ephemeral_anchor(Tx, Fee),
    %% Then check regular dust rules
    lists:foreach(fun(#tx_out{value = Value, script_pubkey = SPK}) ->
        %% OP_RETURN outputs are allowed to be zero value
        case SPK of
            <<16#6a, _/binary>> -> ok;
            _ ->
                %% Skip dust check for ephemeral anchor P2A output
                case is_ephemeral_anchor_output(SPK, Value, EphemeralInfo) of
                    true -> ok;
                    false ->
                        Threshold = dust_threshold(SPK),
                        Value >= Threshold orelse throw(dust)
                end
        end
    end, Outputs),
    EphemeralInfo.

%% @doc Check if this output is the single allowed ephemeral dust output.
%% Core 28+ generalized ephemeral dust (policy.cpp IsStandardTx +
%% ephemeral_policy.cpp PreCheckEphemeralTx) permits up to
%% MAX_DUST_OUTPUTS_PER_TX (=1) dust output of ANY script type, iff the tx pays
%% zero fee — not only the zero-value P2A. find_ephemeral_anchor has already
%% guaranteed there is exactly one dust output in ephemeral mode, so exempting
%% any below-threshold output here is equivalent to exempting that one.
is_ephemeral_anchor_output(SPK, Value, {has_ephemeral, _}) ->
    Value < dust_threshold(SPK);
is_ephemeral_anchor_output(_, _, none) ->
    false.

%% @doc Find the single ephemeral dust output in a transaction.
%% Returns {has_ephemeral, Index} if the tx pays zero fee and has exactly one
%% dust output (of any spendable script type — Core's generalized ephemeral
%% dust, MAX_DUST_OUTPUTS_PER_TX=1), or 'none' otherwise. OP_RETURN outputs are
%% unspendable (dust threshold 0) so are never dust.
find_ephemeral_anchor(#transaction{outputs = Outputs}, Fee) when Fee =:= 0 ->
    DustOuts = lists:filtermap(
        fun({Idx, #tx_out{value = V, script_pubkey = SPK}}) ->
            IsOpReturn = case SPK of <<16#6a, _/binary>> -> true; _ -> false end,
            case (not IsOpReturn) andalso (V < dust_threshold(SPK)) of
                true  -> {true, Idx};
                false -> false
            end
        end,
        lists:zip(lists:seq(0, length(Outputs) - 1), Outputs)),
    case DustOuts of
        [DustIdx] -> {has_ephemeral, DustIdx};
        [] -> none;
        _ -> throw(dust)  %% > MAX_DUST_OUTPUTS_PER_TX (1)
    end;
find_ephemeral_anchor(#transaction{}, Fee) when Fee =/= undefined ->
    %% Non-zero fee: any dust output is rejected by the per-output dust loop
    %% (Core PreCheckEphemeralTx: "tx with dust output must be 0-fee").
    none;
find_ephemeral_anchor(_, undefined) ->
    %% Fee not yet computed, skip ephemeral check
    none.

%% @doc Check Pay-to-Anchor (P2A) policy rules.
%% - Max 1 P2A output per transaction
check_p2a_policy(Outputs) ->
    P2aCount = length([O || #tx_out{script_pubkey = SPK} = O <- Outputs,
                            beamchain_script:is_pay_to_anchor(SPK)]),
    P2aCount =< 1 orelse throw(multiple_p2a_outputs),
    ok.

%% @doc Dust threshold (satoshis) for an output's scriptPubKey, faithful to
%% Core GetDustThreshold (policy/policy.cpp:27-63).
%%
%%   nSize = GetSerializeSize(txout) + spend_input_cost
%%         = (8 + CompactSize(scriptlen) + scriptlen) + spend_input_cost
%% where the spend input cost is a fixed estimate of the CTxIn needed to
%% spend the output:
%%   * witness program (Core IsWitnessProgram): 32 + 4 + 1 + (107 div 4) + 4 = 67
%%   * non-witness:                             32 + 4 + 1 + 107         + 4 = 148
%%
%% The witness-vs-non-witness branch is Core's IsWitnessProgram test — UNIFORM
%% across every witness version/size (P2WPKH, P2WSH, P2TR, and unknown witness
%% programs all take the 75%%-discounted 67), NOT a per-script-type table.  The
%% threshold is dustRelayFee.GetFee(nSize) = CeilDiv(nSize * fee, 1000) (Core
%% CFeeRate::GetFee -> FeePerVSize::EvaluateFeeUp -> CeilDiv, util/feefrac.h).
%%
%% Canonical thresholds at the default 3000 sat/kvB dust_relay_fee:
%%   P2PKH 546, P2SH 540, P2WPKH 294, P2WSH 330, P2TR 330.
dust_threshold(SPK) ->
    OutputSize = 8 + compact_size_len(byte_size(SPK)) + byte_size(SPK),
    SpendSize = spend_input_cost(SPK),
    NSize = OutputSize + SpendSize,
    %% CeilDiv: ceil(NSize * fee / 1000), matching Core EvaluateFeeUp.
    (NSize * ?DUST_RELAY_TX_FEE + 999) div 1000.

%% CompactSize length prefix on the scriptPubKey, part of GetSerializeSize(txout).
compact_size_len(N) when N < 16#fd      -> 1;
compact_size_len(N) when N =< 16#ffff   -> 3;
compact_size_len(N) when N =< 16#ffffffff -> 5;
compact_size_len(_)                     -> 9.

%% Estimated CTxIn cost to spend the output: 67 for any witness program
%% (Core's 75%%-segwit-discounted estimate), 148 otherwise.
spend_input_cost(SPK) ->
    case beamchain_script:extract_witness_program(SPK) of
        {ok, _Ver, _Prog} -> 32 + 4 + 1 + (107 div 4) + 4;  %% = 67
        none              -> 32 + 4 + 1 + 107 + 4           %% = 148
    end.

%%% ===================================================================
%%% Internal: script verification
%%% ===================================================================

verify_scripts(Tx, InputCoins) ->
    Flags = all_standard_flags(),
    Inputs = Tx#transaction.inputs,
    AllPrevOuts = [{C#utxo.value, C#utxo.script_pubkey} || C <- InputCoins],
    lists:foldl(fun({Input, Coin}, Idx) ->
        ScriptSig = Input#tx_in.script_sig,
        ScriptPubKey = Coin#utxo.script_pubkey,
        Witness = Input#tx_in.witness,
        Amount = Coin#utxo.value,
        SigChecker = {Tx, Idx, Amount, AllPrevOuts},
        case verify_script_policy_error(ScriptSig, ScriptPubKey, Witness,
                                        Flags, SigChecker) of
            ok -> ok;
            {error, ScriptError} ->
                %% Core validation.cpp CheckInputScripts under the policy
                %% (STANDARD) flags: TX_NOT_STANDARD with reason
                %% "mempool-script-verify-flag-failed (<ScriptErrorString>)"
                %% and debug "input N of <txid> (wtxid W), spending P:n"
                %% (CScriptCheck::operator()). Rendered by beamchain_rpc.
                throw({script_verify_failed, Idx,
                       beamchain_script:script_error_string(ScriptError),
                       script_failure_debug(Tx, Idx, Input)})
        end,
        Idx + 1
    end, 0, lists:zip(Inputs, InputCoins)),
    ok.

%% Core CScriptCheck::operator() debug string for a failing input:
%%   strprintf("input %i of %s (wtxid %s), spending %s:%i", nIn,
%%             GetHash(), GetWitnessHash(), prevout.hash, prevout.n)
script_failure_debug(Tx, Idx, #tx_in{prev_out = #outpoint{hash = PH,
                                                          index = PI}}) ->
    iolist_to_binary(io_lib:format(
        "input ~B of ~s (wtxid ~s), spending ~s:~B",
        [Idx, display_hex(beamchain_serialize:tx_hash(Tx)),
         display_hex(beamchain_serialize:wtx_hash(Tx)),
         display_hex(PH), PI])).

display_hex(Hash) ->
    beamchain_serialize:hex_encode(beamchain_serialize:reverse_bytes(Hash)).

%% Tip MTP for ATMP. beamchain_chainstate:get_mtp/0 answers from ETS (keyed
%% by the tip hash); only a stale/missing entry falls back to a 5 s
%% gen_server:call. If chainstate is busy past that, the tx is REFUSED as a
%% system fault -- not admitted on an unknown MTP, not remembered as
%% rejected -- and the mempool process keeps running (it used to crash on
%% the timeout and lose every mempool table: live 2026-10-05, 10:24 and
%% 10:45 EDT on 19878f4).
tip_mtp() ->
    try beamchain_chainstate:get_mtp()
    catch
        exit:Why -> throw({system_fault, {mtp_unavailable, Why}})
    end.

%% Gate 6: verify_script/5 raises error({script_internal, _}) for a system
%% fault (NIF fault, badarg, ...). In the mempool that is neither a reject
%% verdict nor an accept: refuse the tx as a system fault (nothing is
%% remembered as rejected, the relaying peer is not punished) and keep the
%% mempool process alive.
verify_script_policy(ScriptSig, ScriptPubKey, Witness, Flags, SigChecker) ->
    try
        beamchain_script:verify_script(ScriptSig, ScriptPubKey, Witness,
                                       Flags, SigChecker)
    catch
        error:{script_internal, D} ->
            logger:error("mempool: script verification INTERNAL fault ~p -- "
                         "tx refused as a system fault, not a verdict", [D]),
            throw({system_fault, {script_internal, D}})
    end.

%% verify_script_policy/5 with the interpreter's script error kept
%% (beamchain_script:verify_script_error/5); same system-fault handling.
verify_script_policy_error(ScriptSig, ScriptPubKey, Witness, Flags,
                           SigChecker) ->
    try
        beamchain_script:verify_script_error(ScriptSig, ScriptPubKey, Witness,
                                             Flags, SigChecker)
    catch
        error:{script_internal, D} ->
            logger:error("mempool: script verification INTERNAL fault ~p -- "
                         "tx refused as a system fault, not a verdict", [D]),
            throw({system_fault, {script_internal, D}})
    end.

%% Core v31.1 policy/policy.h STANDARD_SCRIPT_VERIFY_FLAGS: the mandatory
%% (block) flags plus every policy-only flag, including the three taproot
%% upgrade-discouragement flags (unknown leaf version, OP_SUCCESSx, unknown
%% tapscript pubkey type). PolicyScriptChecks (validation.cpp) checks every
%% input under exactly this set.
all_standard_flags() ->
    ?SCRIPT_VERIFY_P2SH bor
    ?SCRIPT_VERIFY_STRICTENC bor
    ?SCRIPT_VERIFY_DERSIG bor
    ?SCRIPT_VERIFY_LOW_S bor
    ?SCRIPT_VERIFY_NULLDUMMY bor
    ?SCRIPT_VERIFY_MINIMALDATA bor
    ?SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS bor
    ?SCRIPT_VERIFY_CLEANSTACK bor
    ?SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY bor
    ?SCRIPT_VERIFY_CHECKSEQUENCEVERIFY bor
    ?SCRIPT_VERIFY_WITNESS bor
    ?SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM bor
    ?SCRIPT_VERIFY_MINIMALIF bor
    ?SCRIPT_VERIFY_NULLFAIL bor
    ?SCRIPT_VERIFY_WITNESS_PUBKEYTYPE bor
    ?SCRIPT_VERIFY_CONST_SCRIPTCODE bor
    ?SCRIPT_VERIFY_TAPROOT bor
    ?SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION bor
    ?SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS bor
    ?SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE.

%%% ===================================================================
%%% Internal: coinbase maturity check
%%% ===================================================================

check_mempool_coinbase_maturity(InputCoins, NextHeight) ->
    lists:foreach(fun(Coin) ->
        case Coin#utxo.is_coinbase of
            true ->
                Confs = NextHeight - Coin#utxo.height,
                Confs >= ?COINBASE_MATURITY
                    orelse throw(premature_spend_of_coinbase);
            false -> ok
        end
    end, InputCoins).

%%% ===================================================================
%%% Internal: BIP 68 sequence lock check for mempool
%%% ===================================================================

%% @doc Check BIP 68 sequence locks for mempool acceptance.
%% For mempool, we check if the tx would satisfy sequence locks in the next block.
%% BIP-68/CSV must be active (csv_height reached) before enforcement.
%% Mirrors Bitcoin Core MemPoolAccept::PreChecks → SequenceLocks only when
%% LOCKTIME_VERIFY_SEQUENCE is set (validation.cpp:2529-2531).
check_mempool_sequence_locks(#transaction{version = Version}, _InputCoins,
                             _TipHash, _NextHeight) when Version < 2 ->
    %% BIP 68 only applies to tx version >= 2
    ok;
check_mempool_sequence_locks(Tx, InputCoins, TipHash, NextHeight) ->
    %% Gate on BIP-68 activation height.
    Network = beamchain_config:network(),
    ChainParams = beamchain_chain_params:params(Network),
    CsvHeight = maps:get(csv_height, ChainParams, 419328),
    %% For mempool, the next block is at NextHeight; BIP-68 active when
    %% NextHeight >= CsvHeight (the next block will be the first to enforce).
    case NextHeight >= CsvHeight of
        false ->
            ok;
        true ->
            %% Get the tip block index to compute MTP
            TipIndex = case beamchain_db:get_block_index_by_hash(TipHash) of
                {ok, TI} -> TI;
                not_found -> throw(missing_tip_index)
            end,
            %% Core validation.cpp lock-point calculation at the tip /
            %% CalculatePrevHeights
            %% (validation.cpp:201-218): a coin from an unconfirmed parent
            %% (MEMPOOL_HEIGHT) is treated as created at tip+1 -- the height
            %% of the block that would include this tx -- so a height lock
            %% of N>=1 on it is NOT met, and its time lock starts at the
            %% tip's MTP (GetAncestor(tip+1-1)). The old height 0 made every
            %% such lock count from genesis: a child with a relative lock on
            %% an unconfirmed parent was accepted early (and could enter a
            %% block template).
            LockCoins = [case C#utxo.height of
                             ?MEMPOOL_HEIGHT -> C#utxo{height = NextHeight};
                             _ -> C
                         end || C <- InputCoins],
            {MinHeight, MinTime} = beamchain_validation:calculate_sequence_lock_pair(
                Tx, LockCoins, TipIndex),
            %% Get the MTP of the current tip (which is pprev for the next block)
            MTP = beamchain_validation:median_time_past(TipIndex),
            %% Check if locks are satisfied for the next block
            case MinHeight >= NextHeight of
                true -> throw(sequence_lock_not_met);
                false -> ok
            end,
            case MinTime >= MTP of
                true -> throw(sequence_lock_not_met);
                false -> ok
            end
    end.

%%% ===================================================================
%%% Internal: ancestor / descendant tracking
%%% ===================================================================

%% Compute ancestor stats for a new transaction.
compute_ancestors(#transaction{inputs = Inputs}, Fee, VSize) ->
    ParentTxids = get_parent_txids_from_inputs(Inputs),
    lists:foldl(
        fun(ParentTxid, {AC, AS, AF}) ->
            case mempool_entry_lookup(ParentTxid) of
                {ok, Parent} ->
                    {AC + Parent#mempool_entry.ancestor_count,
                     AS + Parent#mempool_entry.ancestor_size,
                     AF + Parent#mempool_entry.ancestor_fee};
                not_found ->
                    {AC, AS, AF}
            end
        end,
        {1, VSize, Fee},
        ParentTxids).

%% Update each ancestor's descendant stats when a new tx is added.
update_ancestors_for_new_tx(#transaction{inputs = Inputs}, VSize, Fee) ->
    ParentTxids = get_parent_txids_from_inputs(Inputs),
    update_ancestor_descendants(ParentTxids, VSize, Fee, add, []).

%% Update each ancestor's descendant stats when a tx is removed.
update_ancestors_for_removed_tx(#transaction{inputs = Inputs}, VSize, Fee) ->
    ParentTxids = get_parent_txids_from_inputs(Inputs),
    update_ancestor_descendants(ParentTxids, VSize, Fee, remove, []).

update_ancestor_descendants([], _VSize, _Fee, _Op, _Visited) ->
    ok;
update_ancestor_descendants([Txid | Rest], VSize, Fee, Op, Visited) ->
    case lists:member(Txid, Visited) of
        true ->
            update_ancestor_descendants(Rest, VSize, Fee, Op, Visited);
        false ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{Txid, Entry}] ->
                    Updated = case Op of
                        add ->
                            Entry#mempool_entry{
                                descendant_count = Entry#mempool_entry.descendant_count + 1,
                                descendant_size = Entry#mempool_entry.descendant_size + VSize,
                                descendant_fee = Entry#mempool_entry.descendant_fee + Fee
                            };
                        remove ->
                            Entry#mempool_entry{
                                descendant_count = max(1, Entry#mempool_entry.descendant_count - 1),
                                descendant_size = max(Entry#mempool_entry.vsize,
                                                      Entry#mempool_entry.descendant_size - VSize),
                                descendant_fee = max(Entry#mempool_entry.fee,
                                                     Entry#mempool_entry.descendant_fee - Fee)
                            }
                    end,
                    ets:insert(?MEMPOOL_TXS, {Txid, Updated}),
                    Parents = get_parent_txids(Entry#mempool_entry.tx),
                    update_ancestor_descendants(Parents ++ Rest, VSize, Fee, Op,
                                                [Txid | Visited]);
                [] ->
                    update_ancestor_descendants(Rest, VSize, Fee, Op, Visited)
            end
    end.

%% Check that adding a new tx won't bust any ancestor's descendant limits.
%% VSize is the vsize of the new transaction being added.
check_descendant_limits(#transaction{inputs = Inputs}, VSize) ->
    ParentTxids = get_parent_txids_from_inputs(Inputs),
    check_desc_limits_walk(ParentTxids, VSize, []).

check_desc_limits_walk([], _VSize, _Visited) ->
    ok;
check_desc_limits_walk([Txid | Rest], VSize, Visited) ->
    case lists:member(Txid, Visited) of
        true ->
            check_desc_limits_walk(Rest, VSize, Visited);
        false ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{_, Entry}] ->
                    %% Check if adding this tx would exceed descendant count limit
                    (Entry#mempool_entry.descendant_count + 1) =<
                        ?MAX_DESCENDANT_COUNT
                        orelse throw(too_long_mempool_chain),
                    %% Check if adding this tx would exceed descendant size limit
                    %% Must include the new tx's vsize in the check
                    (Entry#mempool_entry.descendant_size + VSize) =<
                        ?MAX_DESCENDANT_SIZE
                        orelse throw(too_long_mempool_chain),
                    Parents = get_parent_txids(Entry#mempool_entry.tx),
                    check_desc_limits_walk(Parents ++ Rest, VSize, [Txid | Visited]);
                [] ->
                    check_desc_limits_walk(Rest, VSize, Visited)
            end
    end.

%% @doc Pre-acceptance cluster limit gate (Core validation.cpp:1024/:1116/:1343/:1521
%% "too-large-cluster", policy/policy.h:72-74, txmempool.cpp:181, txgraph.cpp:2059).
%%
%% Computes the cluster that would result from adding Tx (by unioning the
%% clusters of its in-mempool parents).  Throws too_large_cluster if the
%% resulting cluster would exceed either:
%%   - MAX_CLUSTER_COUNT  (64 txs)              — Core DEFAULT_CLUSTER_LIMIT
%%   - MAX_CLUSTER_WEIGHT (404,000 weight units) — Core cluster_size_vbytes *
%%     WITNESS_SCALE_FACTOR (txmempool.cpp:181)
%%
%% UNITS: the size axis is accumulated in WEIGHT, summing each member's UNROUNDED
%% sigop-adjusted weight max(w_i, sigops_i * 20) (policy.cpp:390).  There is NO
%% per-transaction division by 4 anywhere in this path.  Summing per-tx ceilinged
%% vbytes against 101,000 would be systematically stricter than Core.
%%
%% FORM: Core rejects on `total_count > max_count || total_size > max_size`
%% (txgraph.cpp:2059, strict >).  We accept on `Combined =< Max`, which is the
%% exact logical complement — 64 accepts / 65 rejects, 404000 accepts /
%% 404001 rejects.
%%
%% We read existing cluster data from the ETS table; the new tx is not yet
%% inserted, so its AdjWeight must be added explicitly.
check_cluster_limits(Tx, AdjWeight) ->
    check_cluster_limits(Tx, AdjWeight, []).

%% Excluded: txids staged for eviction by this admission (RBF conflicts and
%% their descendants, a TRUC sibling).  They are still in ?MEMPOOL_TXS until
%% the commit, but will be gone once Tx is in, so they do not count.
check_cluster_limits(Tx, AdjWeight, Excluded) ->
    Members = cluster_members_for(Tx) -- Excluded,
    %% the new tx itself counts as 1 tx, AdjWeight weight units
    CombinedCount = 1 + length(Members),
    CombinedWeight = AdjWeight + lists:sum([entry_adj_weight(T) || T <- Members]),
    CombinedCount =< ?MAX_CLUSTER_COUNT
        orelse throw(too_large_cluster),
    CombinedWeight =< ?MAX_CLUSTER_WEIGHT
        orelse throw(too_large_cluster),
    ok.

%% @doc The txids Tx's cluster would hold besides Tx: the union of its
%% unconfirmed parents' clusters.  A parent accepted earlier in a package dry
%% run brings the cluster it would have joined (dry_run_add_member/7).
cluster_members_for(Tx) ->
    ParentTxids = get_parent_txids_from_inputs(Tx#transaction.inputs),
    {PkgParents, MempoolParents} = lists:partition(
        fun(P) -> not ets:member(?MEMPOOL_TXS, P) end, ParentTxids),
    %% Collect the unique cluster ids that would be merged.
    %% For each in-mempool parent, resolve its cluster root (the ETS key).
    %% The union-find is gen_server-private, so we scan ETS cluster records.
    ParentClusterIds = lists:usort(lists:filtermap(
        fun(PTxid) ->
            Root = find_cluster_for_txid(PTxid),
            case ets:lookup(?MEMPOOL_CLUSTERS, Root) of
                [{_, _}] -> {true, Root};
                []       -> false
            end
        end, MempoolParents)),
    %% Count and sigop-adjusted WEIGHT are summed over these members.
    %%
    %% Membership is taken from ?MEMPOOL_TXS, NOT from the cached cluster
    %% totals.  Core evaluates the limits against the pending CHANGESET, so
    %% transactions staged for removal are already gone when the check runs.
    %% The single-tx RBF / TRUC paths STAGE their evictions (do_rbf/3,
    %% do_truc_sibling_eviction/3); check_cluster_limits/3 subtracts that
    %% staged set from what this returns.  The package RBF path
    %% (apply_package_rbf_evictions/2) removes its conflicts before the
    %% package txs are inserted; the cached txids list is still filtered
    %% against ?MEMPOOL_TXS here in case a cluster record lags.
    %% Either way a replacement that FREES cluster room is not refused
    %% (corpus: cluster-rbf-frees-room).
    %% Bounded work: a live cluster is capped at MAX_CLUSTER_COUNT members.
    Live = lists:append(lists:map(
        fun(ClusterId) ->
            case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
                [{_, CD}] ->
                    [T || T <- CD#cluster_data.txids,
                          ets:member(?MEMPOOL_TXS, T)];
                [] ->
                    []
            end
        end, ParentClusterIds)),
    Pkg = lists:append([dry_run_pkg_cluster(P) || P <- PkgParents]),
    case get(?DRY_RUN_PKG_CLUSTERS) of
        undefined ->
            Live;
        Recorded ->
            %% An earlier package member that is not Tx's parent still shares
            %% Tx's cluster when both hang off the same in-mempool ancestor:
            %% accept_package/1 has inserted it by the time Tx is checked.
            merge_pkg_clusters(lists:usort(Live ++ Pkg), maps:values(Recorded))
    end.

%% Union into Members every recorded package cluster that shares a txid with
%% it, until no further cluster joins.
merge_pkg_clusters(Members, Recorded) ->
    Set = sets:from_list(Members),
    {Joined, Rest} = lists:partition(
        fun(C) -> lists:any(fun(T) -> sets:is_element(T, Set) end, C) end,
        Recorded),
    case Joined of
        [] -> Members;
        _ -> merge_pkg_clusters(lists:usort(Members ++ lists:append(Joined)),
                                Rest)
    end.

%% @doc Sigop-adjusted weight of an in-mempool transaction, by txid.
%% Falls back to vsize * 4 for entries written before adj_weight existed.
entry_adj_weight(Txid) ->
    case mempool_entry_lookup(Txid) of
        {ok, #mempool_entry{adj_weight = W}} when is_integer(W) -> W;
        {ok, #mempool_entry{vsize = V}} when is_integer(V) ->
            V * ?WITNESS_SCALE_FACTOR;
        _ -> 0
    end.

%% @doc Find the cluster root id for a txid using the O(1) secondary index.
%% Falls back to the txid itself if not found (conservative: no cluster).
find_cluster_for_txid(Txid) ->
    %% Fast path: if the txid is itself a cluster root.
    case ets:lookup(?MEMPOOL_CLUSTERS, Txid) of
        [{_, _}] ->
            Txid;
        [] ->
            case ets:info(?MEMPOOL_CLUSTERS, size) of
                0 ->
                    Txid;
                undefined ->
                    Txid;
                _ ->
                    ensure_cluster_indexes(),
                    lookup_tx_cluster_indexed(Txid, true)
            end
    end.

lookup_tx_cluster_indexed(Txid, AllowResync) ->
    case ets:lookup(?MEMPOOL_TX_CLUSTER, Txid) of
        [{Txid, ClusterId}] ->
            case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
                [{_, #cluster_data{txids = Members}}] ->
                    case lists:member(Txid, Members) of
                        true ->
                            ClusterId;
                        false when AllowResync ->
                            rebuild_cluster_indexes(),
                            lookup_tx_cluster_indexed(Txid, false);
                        false ->
                            Txid
                    end;
                [] when AllowResync ->
                    rebuild_cluster_indexes(),
                    lookup_tx_cluster_indexed(Txid, false);
                [] ->
                    Txid
            end;
        [] when AllowResync ->
            case ets:member(?MEMPOOL_TXS, Txid) of
                true ->
                    rebuild_cluster_indexes(),
                    lookup_tx_cluster_indexed(Txid, false);
                false ->
                    Txid
            end;
        [] ->
            Txid
    end.

%% Get unique list of mempool parent txids from input list.
get_parent_txids_from_inputs(Inputs) ->
    lists:usort(lists:filtermap(
        fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
            case ets:member(?MEMPOOL_TXS, H)
                 orelse dry_run_pkg_entry(H) =/= not_found of
                true -> {true, H};
                false -> false
            end
        end, Inputs)).

get_parent_txids(#transaction{inputs = Inputs}) ->
    get_parent_txids_from_inputs(Inputs).

%% @doc Get all in-mempool ancestors of a transaction (recursive).
%% Returns a list of ancestor txids (not including the queried tx itself).
get_ancestors(Txid) ->
    case get_tx(Txid) of
        {ok, Tx} ->
            Parents = get_parent_txids(Tx),
            get_ancestors_loop(Parents, sets:from_list(Parents), []);
        not_found ->
            []
    end.

%% @doc Get all in-mempool descendants of a transaction (recursive).
%% Returns a deduplicated list of descendant txids (not including the
%% queried tx itself). Returns [] if the tx is not in the mempool.
%% Mirrors Bitcoin Core's CTxMemPool::CalculateDescendants minus the
%% query tx (see rpc/mempool.cpp `getmempooldescendants`).
get_descendants(Txid) ->
    case has_tx(Txid) of
        true ->
            lists:usort(get_all_descendants(Txid));
        false ->
            []
    end.

get_ancestors_loop([], _Visited, Acc) ->
    lists:usort(Acc);
get_ancestors_loop([Txid | Rest], Visited, Acc) ->
    case get_tx(Txid) of
        {ok, Tx} ->
            Parents = get_parent_txids(Tx),
            NewParents = [P || P <- Parents, not sets:is_element(P, Visited)],
            NewVisited = lists:foldl(fun(P, S) -> sets:add_element(P, S) end,
                                      Visited, NewParents),
            get_ancestors_loop(Rest ++ NewParents, NewVisited, [Txid | Acc]);
        not_found ->
            get_ancestors_loop(Rest, Visited, Acc)
    end.

%%% ===================================================================
%%% Internal: orphan pool
%%% ===================================================================

%% add_orphan/4 — primary key is Wtxid (BIP-339); secondary txid→wtxid index
%% kept so reprocess_orphans/1 can resolve children by their input prev_out hash
%% (which is the parent's txid, not wtxid).
%%
%% W125 (yesterday): each orphan carries a PeerId so eviction can blame the
%% peer that delivered it (Core's per-peer DoS-score policy — see
%% bitcoin-core/src/node/txorphanage.cpp LimitOrphans / EraseForPeer).
%% PeerId of ?ORPHAN_LOCAL_PEER means the orphan came from RPC / mempool.dat
%% reload (no P2P attribution available).
%%
%% W126 (today, this commit): two follow-ups land —
%%   1. The single PeerId field is replaced by an ordsets:ordset(peer_id())
%%      (Core's std::set<NodeId> announcers). A repeat add_orphan/4 with the
%%      same Wtxid + a different peer now UNIONS the new peer into the set
%%      instead of being a no-op. On peer disconnect (erase_orphans_for_peer)
%%      we remove that single peer from each orphan's set; only when the set
%%      becomes empty is the orphan itself evicted.
%%   2. The eviction heuristic considers byte-weight (BIP-141 tx_weight) in
%%      addition to count. A new per-peer weight ETS table tracks the sum
%%      of orphan weights credited to each peer (each announcer gets credit
%%      for the orphan, mirroring Core's UsageByPeer accounting). A peer
%%      that exceeds ORPHAN_RESERVED_WEIGHT_PER_PEER (Core's
%%      ReservedPeerUsage = 404000) is targeted for eviction BEFORE any
%%      peer that exceeds only the count axis — even if the over-weight
%%      peer holds fewer orphans by count, they're holding more bytes.
add_orphan(Tx, Wtxid, Txid, PeerId) ->
    case ets:lookup(?MEMPOOL_ORPHANS, Wtxid) of
        [{Wtxid, ExistingTx, Expiry, Announcers, Weight}] ->
            %% Same wtxid already in the pool — add the new peer as an
            %% announcer (Core's TxOrphanage::AddAnnouncer semantic). If
            %% the peer was already an announcer (or is ourself re-adding
            %% the same orphan), this is idempotent.
            case ordsets:is_element(PeerId, Announcers) of
                true ->
                    ok;
                false ->
                    NewAnnouncers = ordsets:add_element(PeerId, Announcers),
                    ets:insert(?MEMPOOL_ORPHANS,
                               {Wtxid, ExistingTx, Expiry, NewAnnouncers, Weight}),
                    ets:insert(?MEMPOOL_ORPHANS_BY_PEER, {{PeerId, Wtxid}, true}),
                    credit_peer(PeerId, Weight),
                    logger:debug("mempool: added announcer peer=~p to orphan wtxid=~s (~B announcers, ~B weight from peer)",
                                 [PeerId, short_hex(Wtxid),
                                  ordsets:size(NewAnnouncers),
                                  orphan_weight_for_peer(PeerId)])
            end;
        [] ->
            %% At cap — find the highest-DoS-score peer and evict orphans
            %% until we're below cap.  We loop because under W126
            %% multi-announcer semantics, a single pick may only drop an
            %% announcer (orphan stays for other peers) without freeing a
            %% slot. evict_one_dos_orphan/0 always reduces SOME peer's
            %% count by 1, so progress is bounded by MAX_ORPHAN_TXS
            %% iterations worst-case. Matches Core's LimitOrphans `do {
            %% ... } while (NeedsTrim())` loop in node/txorphanage.cpp:478.
            ensure_pool_under_cap(),
            Expiry = erlang:system_time(second) + ?ORPHAN_TX_EXPIRE_TIME,
            Weight = safe_tx_weight(Tx),
            Announcers = ordsets:from_list([PeerId]),
            insert_orphan_entry(Wtxid, Tx, Expiry, Txid, Announcers, Weight),
            logger:debug("mempool: added orphan wtxid=~s peer=~p weight=~B (~B total orphans, ~B count/~B weight from peer)",
                         [short_hex(Wtxid), PeerId, Weight,
                          ets:info(?MEMPOOL_ORPHANS, size),
                          orphan_count_for_peer(PeerId),
                          orphan_weight_for_peer(PeerId)])
    end.

%% Compute BIP-141 weight for an orphan tx. Defensive: a malformed orphan
%% (caller-supplied #transaction{} record) should not crash the gen_server,
%% so on any serializer error we fall back to a 0 weight. A 0 weight is
%% the safe direction: it means the orphan contributes nothing to the
%% per-peer weight axis and eviction will pick on count alone.
safe_tx_weight(Tx) ->
    try beamchain_serialize:tx_weight(Tx)
    catch _:_ -> 0
    end.

%% --- W125 + W126 orphan-table helpers --------------------------------------
%% All inserts/deletes for an orphan MUST go through these so the four ETS
%% tables (primary, txid-index, peer-count, peer-weight, by-peer-index) stay
%% in sync. Announcers is an ordsets:ordset(peer_id()).

insert_orphan_entry(Wtxid, Tx, Expiry, Txid, Announcers, Weight) ->
    ets:insert(?MEMPOOL_ORPHANS, {Wtxid, Tx, Expiry, Announcers, Weight}),
    ets:insert(?MEMPOOL_ORPHAN_BY_TXID, {Txid, Wtxid}),
    lists:foreach(
      fun(PeerId) ->
              ets:insert(?MEMPOOL_ORPHANS_BY_PEER, {{PeerId, Wtxid}, true}),
              credit_peer(PeerId, Weight)
      end,
      ordsets:to_list(Announcers)),
    ok.

%% Erase the whole orphan and decrement the per-peer count + weight for
%% every announcer. Used when the orphan is being removed regardless of
%% peer (expiry, block-eviction, DoS-eviction, EraseTx).
erase_orphan_entry(Wtxid, Txid, Announcers, Weight) ->
    ets:delete(?MEMPOOL_ORPHANS, Wtxid),
    ets:delete(?MEMPOOL_ORPHAN_BY_TXID, Txid),
    lists:foreach(
      fun(PeerId) ->
              ets:delete(?MEMPOOL_ORPHANS_BY_PEER, {PeerId, Wtxid}),
              debit_peer(PeerId, Weight)
      end,
      ordsets:to_list(Announcers)),
    ok.

%% Remove a SINGLE announcer from an orphan (peer disconnect path). If the
%% orphan still has at least one other announcer, the orphan stays in the
%% pool — only this peer's by-peer index entry and per-peer count/weight
%% credit are removed. If the announcer set becomes empty, the orphan is
%% fully erased (last announcer left ⇒ no peer is interested any more).
%% Returns 'evicted' if the orphan was removed entirely, 'kept' otherwise.
%% Core's TxOrphanage::EraseForPeer is the analog: "If an orphan has been
%% announced by another peer, don't erase, just remove this peer from the
%% list of announcers."
erase_announcer(Wtxid, PeerId) ->
    case ets:lookup(?MEMPOOL_ORPHANS, Wtxid) of
        [{Wtxid, Tx, Expiry, Announcers, Weight}] ->
            case ordsets:is_element(PeerId, Announcers) of
                false ->
                    %% Defensive: by-peer index said this peer announced
                    %% it, but the announcer set says otherwise. Nothing
                    %% to do here — leave the orphan intact.
                    kept;
                true ->
                    Remaining = ordsets:del_element(PeerId, Announcers),
                    ets:delete(?MEMPOOL_ORPHANS_BY_PEER, {PeerId, Wtxid}),
                    debit_peer(PeerId, Weight),
                    case ordsets:size(Remaining) of
                        0 ->
                            Txid = beamchain_serialize:tx_hash(Tx),
                            ets:delete(?MEMPOOL_ORPHANS, Wtxid),
                            ets:delete(?MEMPOOL_ORPHAN_BY_TXID, Txid),
                            evicted;
                        _ ->
                            ets:insert(?MEMPOOL_ORPHANS,
                                       {Wtxid, Tx, Expiry, Remaining, Weight}),
                            kept
                    end
            end;
        [] ->
            %% Race: orphan already gone (expiry, block eviction). Nothing
            %% to clean up.
            kept
    end.

credit_peer(PeerId, Weight) ->
    ets:update_counter(?MEMPOOL_ORPHAN_PEER_COUNT, PeerId, 1, {PeerId, 0}),
    case Weight of
        0 -> ok;
        _ ->
            ets:update_counter(?MEMPOOL_ORPHAN_PEER_WEIGHT, PeerId,
                               Weight, {PeerId, 0}),
            ok
    end.

debit_peer(PeerId, Weight) ->
    case ets:update_counter(?MEMPOOL_ORPHAN_PEER_COUNT,
                            PeerId, {2, -1, 0, 0}, {PeerId, 0}) of
        0 -> ets:delete(?MEMPOOL_ORPHAN_PEER_COUNT, PeerId);
        _ -> ok
    end,
    case Weight of
        0 -> ok;
        _ ->
            case ets:update_counter(?MEMPOOL_ORPHAN_PEER_WEIGHT,
                                    PeerId, {2, -Weight, 0, 0},
                                    {PeerId, 0}) of
                0 -> ets:delete(?MEMPOOL_ORPHAN_PEER_WEIGHT, PeerId);
                _ -> ok
            end
    end,
    ok.

orphan_count_for_peer(PeerId) ->
    case ets:lookup(?MEMPOOL_ORPHAN_PEER_COUNT, PeerId) of
        [{PeerId, N}] -> N;
        []            -> 0
    end.

orphan_weight_for_peer(PeerId) ->
    case ets:lookup(?MEMPOOL_ORPHAN_PEER_WEIGHT, PeerId) of
        [{PeerId, W}] -> W;
        []            -> 0
    end.

%% Test accessor: return the announcer set for an orphan as an ordset.
%% Returns [] if the orphan isn't in the pool (collapsed with the "no
%% announcers" case — callers in tests should check membership first if
%% the distinction matters).
orphan_announcers(Wtxid) ->
    case ets:lookup(?MEMPOOL_ORPHANS, Wtxid) of
        [{Wtxid, _Tx, _Expiry, Announcers, _Weight}] -> Announcers;
        []                                           -> []
    end.

%% Pick the worst peer for eviction. Priority order:
%%
%%   1. Any peer whose total orphan weight exceeds
%%      ORPHAN_RESERVED_WEIGHT_PER_PEER (Core's ReservedPeerUsage) —
%%      these peers have busted the byte-weight share and are evicted
%%      first regardless of count. Among multiple over-weight peers, the
%%      highest weight wins.
%%   2. Otherwise the peer with the highest orphan count (W125 policy).
%%
%% This mirrors Core's LimitOrphans intent: bound the worst offender first
%% on whichever resource axis they're abusing. The weight axis matters
%% even at our 100-orphan cap because a peer can pin large orphans (up to
%% MAX_STANDARD_TX_WEIGHT = 400000 weight units each) and force a
%% disproportionate share of memory even while well under the count cap.
%% Loop pick-worst-peer + drop-one-of-their-orphans until the pool is
%% below the count cap. A single eviction may only drop an announcer
%% (orphan retained for other peers), so one call isn't always enough to
%% free a slot. Bounded by MAX_ORPHAN_TXS * 10 to guarantee termination
%% — each call reduces some peer's count by 1, and the total per-peer-
%% count sum is bounded by MAX_ORPHAN_TXS * announcer_count (in the
%% pathological case where every orphan has every peer as an announcer).
%% In practice the loop exits in 1-2 iterations.
ensure_pool_under_cap() ->
    ensure_pool_under_cap(?MAX_ORPHAN_TXS * 10).

ensure_pool_under_cap(0) ->
    %% Defensive: if we somehow loop MAX_ORPHAN_TXS * 10 times without
    %% getting under cap, log + give up so we don't hang the gen_server.
    %% In practice unreachable; would indicate a bookkeeping bug between
    %% the count tables and the primary orphans table.
    logger:warning("mempool: ensure_pool_under_cap exhausted, pool size=~B",
                   [ets:info(?MEMPOOL_ORPHANS, size)]),
    ok;
ensure_pool_under_cap(N) ->
    case ets:info(?MEMPOOL_ORPHANS, size) >= ?MAX_ORPHAN_TXS of
        false ->
            ok;
        true ->
            case pick_worst_peer() of
                none ->
                    %% No DoS-candidate peer (all per-peer counts are 0)
                    %% yet pool is at cap — inconsistent state, bail out.
                    logger:warning("mempool: ensure_pool_under_cap at cap with no candidate peer, size=~B",
                                   [ets:info(?MEMPOOL_ORPHANS, size)]),
                    ok;
                WorstPeer ->
                    evict_random_orphan_from_peer(WorstPeer),
                    ensure_pool_under_cap(N - 1)
            end
    end.

pick_worst_peer() ->
    case pick_worst_weight_peer() of
        {Peer, _W} -> Peer;
        none       -> pick_worst_count_peer()
    end.

%% Pick the peer whose total orphan weight is the highest AND exceeds the
%% reserved-weight cap. Returns 'none' if no peer is over the cap.
pick_worst_weight_peer() ->
    ets:foldl(
      fun({PeerId, W}, Best) ->
              case W > ?ORPHAN_RESERVED_WEIGHT_PER_PEER of
                  false -> Best;
                  true ->
                      case Best of
                          none                       -> {PeerId, W};
                          {_, BestW} when W > BestW  -> {PeerId, W};
                          _                          -> Best
                      end
              end
      end,
      none,
      ?MEMPOOL_ORPHAN_PEER_WEIGHT).

%% W125 count-based selection (unchanged): pick the peer with the highest
%% orphan count.
pick_worst_count_peer() ->
    case ets:foldl(
           fun({PeerId, Count}, {_, BestCount} = Best) ->
                   if Count > BestCount -> {PeerId, Count};
                      true              -> Best
                   end
           end,
           {none, 0},
           ?MEMPOOL_ORPHAN_PEER_COUNT) of
        {none, 0}      -> none;
        {WorstPeer, _} -> WorstPeer
    end.

evict_random_orphan_from_peer(PeerId) ->
    %% Enumerate this peer's wtxids via the ordered_set by-peer index and
    %% pick one uniformly at random.  Adversary cannot pin a particular
    %% orphan at the "first" slot any more (the old ets:first/1 bug).
    %%
    %% W126: the orphan we pick may have OTHER announcers — in that case
    %% we only remove this peer's announcement (erase_announcer), the
    %% orphan stays for the other peers. From this peer's accounting POV
    %% the eviction succeeded (their count + weight both dropped by one
    %% orphan), which is what the DoS policy demanded.
    Wtxids = peer_orphan_wtxids(PeerId),
    case Wtxids of
        [] ->
            %% Shouldn't happen — peer-count > 0 implies ≥1 entry — but
            %% don't crash the gen_server on a transient race.
            ok;
        _ ->
            Pick = lists:nth(rand:uniform(length(Wtxids)), Wtxids),
            case erase_announcer(Pick, PeerId) of
                evicted ->
                    logger:debug("mempool: DoS-evicted orphan wtxid=~s peer=~p (last announcer)",
                                 [short_hex(Pick), PeerId]);
                kept ->
                    logger:debug("mempool: DoS-removed announcer peer=~p from orphan wtxid=~s (other announcers remain)",
                                 [PeerId, short_hex(Pick)])
            end
    end.

peer_orphan_wtxids(PeerId) ->
    %% Walk the ordered_set by-peer prefix range. ets:next/2 over an
    %% ordered_set is O(log N) per step.
    walk_peer_orphans(PeerId, ets:next(?MEMPOOL_ORPHANS_BY_PEER, {PeerId, <<>>}), []).

walk_peer_orphans(_PeerId, '$end_of_table', Acc) -> lists:reverse(Acc);
walk_peer_orphans(PeerId, {PeerId, Wtxid} = Key, Acc) ->
    walk_peer_orphans(PeerId, ets:next(?MEMPOOL_ORPHANS_BY_PEER, Key), [Wtxid | Acc]);
walk_peer_orphans(_PeerId, _OtherKey, Acc) ->
    %% Crossed into another peer's range — done.
    lists:reverse(Acc).

%% Attempt to re-process orphans whose missing parent might now exist.
%% NewTxid is the txid (non-witness hash) of the newly accepted parent.
%% We scan all orphans by iterating the primary (wtxid-keyed) table and
%% checking whether any input's prev_out hash matches NewTxid.
%% The secondary ?MEMPOOL_ORPHAN_BY_TXID index is not used here because the
%% children reference their parent by txid in prev_out, not by wtxid.
reprocess_orphans(NewTxid, State) ->
    %% Take a snapshot of the orphans table up front; do_add_transaction
    %% can mutate ets state as it promotes / inserts entries.
    Orphans = ets:tab2list(?MEMPOOL_ORPHANS),
    %% State-threading foldl: each orphan that promotes returns the new
    %% State to accumulate into the next iteration; failures keep the
    %% current State. Uses the INTERNAL do_add_transaction/3 helper
    %% directly — calling the external add_transaction/1 API here is
    %% gen_server:call(?SERVER, ...) → calling_self exception → mempool
    %% gen_server dies → beamchain_node_sup's rest_for_one restarts the
    %% rpc and 10 other downstream children → cookie rotates →
    %% in-flight RPC clients (including Phase B harness) get HTTP 401 →
    %% misreported as "CORRUPT (getblockcount failed)". Yesterday's
    %% 526bca7 cookie-preserve fix prevents the cookie symptom; this
    %% fix prevents the underlying restart cascade entirely. See
    %% CORE-PARITY-AUDIT/_bug-reports/beamchain-getblockcount-fails-
    %% 2026-05-24.md for the full root-cause analysis.
    %%
    %% W125: orphan records carry PeerId — preserve attribution when
    %% promoting so that if the promoted-orphan path were to re-orphan, the
    %% attribution doesn't get laundered through `local`.
    %% W126: PeerId is now an ordsets:ordset() of peers. On promotion we
    %% drop the whole orphan (all announcers) and attribute the re-attempt
    %% to one of them — first one in the set, deterministic by ordsets
    %% ordering. Any other announcers don't get charged for the re-attempt
    %% because we've already returned their per-peer count + weight credit
    %% via erase_orphan_entry/4.
    lists:foldl(
        fun({OrphanWtxid, OrphanTx, _Expiry, Announcers, Weight}, AccState) ->
            HasParent = lists:any(
                fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
                    H =:= NewTxid
                end,
                OrphanTx#transaction.inputs),
            case HasParent of
                true ->
                    %% Remove from all 4 tables before re-submission
                    OrphanTxid = beamchain_serialize:tx_hash(OrphanTx),
                    erase_orphan_entry(OrphanWtxid, OrphanTxid, Announcers, Weight),
                    PromotionPeer = first_announcer(Announcers),
                    case do_add_transaction(OrphanTx, PromotionPeer, AccState) of
                        {ok, _PromotedTxid, NewState} ->
                            logger:debug("mempool: promoted orphan wtxid=~s",
                                         [short_hex(OrphanWtxid)]),
                            NewState;
                        {error, _} ->
                            AccState
                    end;
                false ->
                    AccState
            end
        end,
        State,
        Orphans).

%% Return any single peer from an announcer set. Used when we need a
%% representative attribution (orphan promotion re-attempt) but the
%% specific choice doesn't matter — Core's TxOrphanage chooses
%% non-reconsiderable then oldest; we don't expose that ordering so we
%% just take the first element in ordsets order.
first_announcer([]) -> ?ORPHAN_LOCAL_PEER;
first_announcer([P | _]) -> P.

%%% ===================================================================
%%% Internal: entry management
%%% ===================================================================

insert_entry(#mempool_entry{txid = Txid, fee_rate = FeeRate, tx = Tx} = Entry) ->
    %% Index first: a lock-free reader that finds the txid entry can always
    %% find it by wtxid too (the reverse order would let a wtxid probe miss
    %% a tx that is already in ?MEMPOOL_TXS).
    wtxid_index_put(Entry),
    ets:insert(?MEMPOOL_TXS, {Txid, Entry}),
    ets:insert(?MEMPOOL_BY_FEE, {{FeeRate, Txid}}),
    lists:foreach(fun(#tx_in{prev_out = #outpoint{hash = H, index = I}}) ->
        ets:insert(?MEMPOOL_OUTPOINTS, {{H, I}, Txid})
    end, Tx#transaction.inputs),
    %% Core addNewTransaction: cachedInnerUsage += entry.DynamicMemoryUsage()
    %% (txmempool.cpp:236), plus the mapTx / mapNextTx / txgraph overheads
    %% DynamicMemoryUsage() adds per entry. See entry_dynamic_usage/1.
    bump_dynamic_usage(entry_dynamic_usage(Tx)),
    %% Core addNewTransaction: txns_randomized.emplace_back (txmempool.cpp:253).
    txns_randomized_push().

remove_entry(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] ->
            Tx = Entry#mempool_entry.tx,
            VSize = Entry#mempool_entry.vsize,
            Fee = Entry#mempool_entry.fee,
            FeeRate = Entry#mempool_entry.fee_rate,
            %% Update ancestor descendant stats before removing
            update_ancestors_for_removed_tx(Tx, VSize, Fee),
            ets:delete(?MEMPOOL_BY_FEE, {FeeRate, Txid}),
            lists:foreach(fun(#tx_in{prev_out = #outpoint{hash = H, index = I}}) ->
                ets:delete(?MEMPOOL_OUTPOINTS, {H, I}),
                %% Also remove ephemeral anchor dependency if this tx was spending one
                ets:delete(?MEMPOOL_EPHEMERAL, {H, I})
            end, Tx#transaction.inputs),
            ets:delete(?MEMPOOL_TXS, Txid),
            %% Core removeUnchecked: cachedInnerUsage -= it->DynamicMemoryUsage()
            %% (txmempool.cpp:303).
            bump_dynamic_usage(-entry_dynamic_usage(Tx)),
            %% Core removeUnchecked: the txns_randomized swap-remove
            %% (txmempool.cpp:289-299).
            txns_randomized_pop(),
            %% Core removeUnchecked: m_unbroadcast_txids.erase(hash).
            catch ets:delete(?MEMPOOL_UNBROADCAST, Txid),
            wtxid_index_delete(Entry),
            Entry;
        [] ->
            not_found
    end.

wtxid_index_put(#mempool_entry{txid = Txid, wtxid = Wtxid})
  when is_binary(Wtxid) ->
    catch ets:insert(?MEMPOOL_WTXID, {Wtxid, Txid}),
    ok;
wtxid_index_put(_) ->
    ok.

wtxid_index_delete(#mempool_entry{txid = Txid, wtxid = Wtxid})
  when is_binary(Wtxid) ->
    %% Only drop the index row if it still points at this txid.
    catch ets:delete_object(?MEMPOOL_WTXID, {Wtxid, Txid}),
    ok;
wtxid_index_delete(_) ->
    ok.

%% @doc Remove an entry and send ZMQ notification.
%% Returns {Entry, NewState} on success or {not_found, State} if not in mempool.
remove_entry_with_zmq(Txid, Reason, #state{zmq_seq = ZmqSeq} = State) ->
    case remove_entry(Txid) of
        #mempool_entry{tx = Tx} = Entry ->
            %% Send ZMQ notification for mempool removal
            beamchain_zmq:notify_transaction(Tx, Reason, ZmqSeq),
            %% Fee-estimator cleanup: this is a NON-BLOCK removal (expiry,
            %% size-trim, or block-conflict eviction — every caller of this
            %% helper passes a non-block reason; the block-confirm path uses
            %% bare remove_entry/1 and is cleaned up by the estimator's own
            %% process_block/2).  Drop the tracked row so it does not leak.
            %% Mirrors Core CBlockPolicyEstimator::removeTx via
            %% TransactionRemovedFromMempool (inBlock=false).
            beamchain_fee_estimator:remove_tx(Txid),
            {Entry, State#state{zmq_seq = ZmqSeq + 1}};
        not_found ->
            {not_found, State}
    end.

%% @doc Find parents that have ephemeral anchors no longer spent by this child.
%% Returns list of parent txids that should be removed because their dust is unspent.
find_orphaned_ephemeral_parents(Txid) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] ->
            Tx = Entry#mempool_entry.tx,
            %% Find all inputs that were spending ephemeral anchors
            lists:filtermap(fun(#tx_in{prev_out = #outpoint{hash = ParentTxid, index = Idx}}) ->
                %% Check if this was an ephemeral anchor dependency
                case ets:lookup(?MEMPOOL_EPHEMERAL, {ParentTxid, Idx}) of
                    [{_, Txid}] ->
                        %% Yes, this tx was spending the ephemeral anchor
                        {true, ParentTxid};
                    _ ->
                        false
                end
            end, Tx#transaction.inputs);
        [] ->
            []
    end.

%%% ===================================================================
%%% Internal: block removal (stub)
%%% ===================================================================

do_remove_for_block(Txids, State) ->
    %% Set blockSinceLastRollingFeeBump = true and update lastRollingFeeUpdate.
    %% Mirrors Bitcoin Core CTxMemPool::removeForBlock (txmempool.cpp:426-427):
    %%   lastRollingFeeUpdate = GetTime();
    %%   blockSinceLastRollingFeeBump = true;
    %% This enables rolling fee decay on the next GetMinFee call.
    Now = rolling_fee_now(),
    State0 = State#state{block_since_bump = true, last_fee_update = Now},

    %% 1. remove confirmed transactions and update clusters.
    %%    Core removeForBlock (txmempool.cpp:420) clears each confirmed tx's
    %%    prioritise delta via ClearPrioritisation so it does not linger and
    %%    re-apply to a later same-txid resubmission.
    {RemovedBytes, RemovedCount, RemovedInPool} = lists:foldl(
        fun(Txid, {Bytes, Count, RemAcc}) ->
            clear_prioritisation(Txid),
            case remove_entry(Txid) of
                #mempool_entry{vsize = VSize} ->
                    {Bytes + VSize, Count + 1, [Txid | RemAcc]};
                not_found ->
                    {Bytes, Count, RemAcc}
            end
        end,
        {0, 0, []},
        Txids),
    State2 = cluster_remove_txs(lists:reverse(RemovedInPool), State0),

    %% 1b. clean orphan pool — W103 BUG-10 fix.
    %%     Mirrors Bitcoin Core BlockConnected → m_txdownloadman.BlockConnected
    %%     → TxOrphanage::EraseForBlock.
    %%     (a) Promote orphans whose parent was just confirmed (reprocess).
    %%     (b) Remove orphans whose inputs double-spend confirmed txs.
    erase_orphans_for_block(Txids),

    %% 2. remove any mempool txs that conflict with the block
    %%    (their inputs were spent by block transactions)
    {ConflictBytes, ConflictCount, State3} = remove_block_conflicts(Txids, State2),

    TotalBytes = RemovedBytes + ConflictBytes,
    TotalCount = RemovedCount + ConflictCount,
    case TotalCount > 0 of
        true ->
            logger:debug("mempool: removed ~B txs for block (~B confirmed, "
                         "~B conflicts)", [TotalCount, RemovedCount, ConflictCount]);
        false -> ok
    end,
    State3#state{
        total_bytes = max(0, State3#state.total_bytes - TotalBytes),
        total_count = max(0, State3#state.total_count - TotalCount)
    }.

%% Preferred connect-block hook: pass full transactions so we can
%% extract input outpoints and properly evict mempool double-spends.
%% Mirrors Bitcoin Core CTxMemPool::removeForBlock(vtx, height)
%% (txmempool.cpp:405): per-tx removeUnchecked + removeConflicts.
do_remove_for_block_with_txs(Txs, State) ->
    State4 = remove_for_block_core(Txs, State),
    %% Mirror Bitcoin Core ConnectTip → LimitMempoolSize (validation.cpp), which
    %% runs Expire(now - expiry) THEN TrimToSize(max_size) on every block connect
    %% (txmempool.cpp).  Wire the EXISTING live-path-dead helpers in that exact
    %% order: expire time-aged txs first (frees space and removes their
    %% descendants), then trim the remaining worst-feerate tails to the cap.
    %% Relay policy only — does not affect block/consensus validation.  Each
    %% helper returns the updated State; thread it through.  block_since_bump was
    %% already set true at the top of remove_for_block_core, so a subsequent
    %% get_min_fee will begin decaying the rolling minimum fee from this block.
    {_ExpiredN, State5} = do_expire_old(State4),
    do_trim_to_size(State5#state.max_size, State5).

%% Core CTxMemPool::removeForBlock(vtx) proper: confirmed txs out, their
%% conflicts out with descendants. No expiry / trim (the caller decides).
remove_for_block_core(Txs, State) ->
    Now = rolling_fee_now(),
    State0 = State#state{block_since_bump = true, last_fee_update = Now},

    %% Compute all txids and the set of outpoints they spend.  Skip
    %% the coinbase (it has a "null" input that never matches a
    %% real outpoint, but it would also be filtered by the MEMPOOL_OUTPOINTS
    %% lookup returning [] anyway).
    {Txids, SpentOutpoints} = lists:foldl(
        fun(Tx, {TidAcc, OutAcc}) ->
            Tid = beamchain_serialize:tx_hash(Tx),
            Outs = [{In#tx_in.prev_out#outpoint.hash,
                     In#tx_in.prev_out#outpoint.index}
                    || In <- Tx#transaction.inputs],
            {[Tid | TidAcc], Outs ++ OutAcc}
        end,
        {[], []},
        Txs),

    %% 1. remove confirmed transactions and update clusters (clearing each
    %%    confirmed tx's prioritise delta — Core removeForBlock
    %%    ClearPrioritisation, txmempool.cpp:420).
    {RemovedBytes, RemovedCount, RemovedInPool} = lists:foldl(
        fun(Txid, {Bytes, Count, RemAcc}) ->
            clear_prioritisation(Txid),
            case remove_entry(Txid) of
                #mempool_entry{vsize = VSize} ->
                    {Bytes + VSize, Count + 1, [Txid | RemAcc]};
                not_found ->
                    {Bytes, Count, RemAcc}
            end
        end,
        {0, 0, []},
        Txids),
    State2 = cluster_remove_txs(lists:reverse(RemovedInPool), State0),

    %% 1b. clean orphan pool (same as the legacy path).
    erase_orphans_for_block(Txids),

    %% 2. evict double-spend conflicts using the SpentOutpoints set —
    %%    this is the path that the txid-only do_remove_for_block can NOT take.
    ConfirmedSet = sets:from_list(Txids),
    {ConflictBytes, ConflictCount, State3} =
        remove_block_conflicts_by_outpoint(SpentOutpoints, ConfirmedSet, State2),

    TotalBytes = RemovedBytes + ConflictBytes,
    TotalCount = RemovedCount + ConflictCount,
    case TotalCount > 0 of
        true ->
            logger:debug("mempool: removed ~B txs for block (~B confirmed, "
                         "~B conflicts) [with_txs path]",
                         [TotalCount, RemovedCount, ConflictCount]);
        false -> ok
    end,
    State3#state{
        total_bytes = max(0, State3#state.total_bytes - TotalBytes),
        total_count = max(0, State3#state.total_count - TotalCount)
    }.

%%% ===================================================================
%%% Internal: reorg / invalidateblock (Core MaybeUpdateMempoolForReorg)
%%% ===================================================================

%% See update_for_reorg/2.
do_update_for_reorg(ConnectedBlocks, Disconnected, State0) ->
    %% 1. ConnectTip -> removeForBlock for every connected block, in order.
    %%    A disconnected tx confirmed again by the new branch leaves the
    %%    disconnect pool (Core removeForBlock -> disconnectpool.removeForBlock).
    {State1, Confirmed} = lists:foldl(
        fun(BlockTxs, {St, Set}) ->
            St2 = remove_for_block_core(BlockTxs, St),
            {St2, lists:foldl(fun(T, S) ->
                                  sets:add_element(beamchain_serialize:tx_hash(T), S)
                              end, Set, BlockTxs)}
        end, {State0, sets:new([{version, 2}])}, ConnectedBlocks),
    %% Re-accept candidates: not confirmed again, not already in the pool
    %% (a header-driven rollback hands the same txs back once more when it
    %% completes), deduplicated, earliest confirmed first.
    {ReAdd, _} = lists:foldl(
        fun(Tx, {Acc, Seen}) ->
            Txid = beamchain_serialize:tx_hash(Tx),
            case sets:is_element(Txid, Confirmed)
                 orelse sets:is_element(Txid, Seen)
                 orelse ets:member(?MEMPOOL_TXS, Txid) of
                true -> {Acc, Seen};
                false -> {[Tx | Acc], sets:add_element(Txid, Seen)}
            end
        end, {[], sets:new([{version, 2}])}, Disconnected),
    ReAddTxs = lists:reverse(ReAdd),
    %% txns_randomized before steps 2-3: they pull descendants out and put
    %% them back, which Core never does (see after step 3).
    TrBefore = txns_randomized_get(),
    %% 2. UpdateTransactionsFromBlock: in-pool descendants of a tx being
    %%    re-added were admitted against the old chain, where the parent was
    %%    confirmed. Take them out (keeping their admission time) and put them
    %%    back after their parents, so ancestor state and clusters are
    %%    rebuilt; one whose parent is not re-accepted cannot come back
    %%    (Core removeRecursive of the failed parent).
    {Pulled, State2} = pull_descendants_of(ReAddTxs, State1),
    %% 3. Re-accept, bypass_limits, earliest first, then the pulled children.
    {Added, Failed, State3} = lists:foldl(
        fun({Tx, Notify, Orig}, {A, F, St}) ->
            case do_add_transaction(Tx, ?ORPHAN_LOCAL_PEER, St,
                                    #{bypass_limits => true,
                                      %% Core ATMP bypass_limits skips fee and
                                      %% size limits, never the cluster limit:
                                      %% re-adding a parent under 64 children
                                      %% must shed the cheapest, not make a
                                      %% 65-tx cluster.
                                      enforce_cluster_limits => true,
                                      notify => Notify}) of
                {ok, Txid, St2} ->
                    restore_admission(Txid, Orig),
                    {A + 1, F, St2};
                {error, _} ->
                    St2 = case Notify of
                        true -> St;
                        false -> notify_removed(Tx, St)
                    end,
                    {A, F + 1, St2}
            end
        end, {0, 0, State2},
        [{T, true, undefined} || T <- ReAddTxs] ++
        [{T, false, Orig} || {T, Orig} <- Pulled]),
    %% Core's txns_randomized saw only an emplace_back per re-accepted
    %% disconnected tx (ATMP), then a removal per descendant Trim() dropped
    %% (UpdateTransactionsFromBlock, txmempool.cpp:115) -- the descendants
    %% stayed in its pool throughout. Replay that order on the vector, so
    %% its capacity is Core's: 64 children, +1 parent, -1 trimmed child is
    %% capacity 128 there, where taking the children out and back gave 64.
    reorg_txns_randomized(TrBefore, Pulled),
    %% 4. removeForReorg over the whole pool at the new tip.
    {Dropped, State4} = remove_for_reorg(State3),
    case ConnectedBlocks =/= [] orelse Disconnected =/= [] of
        true ->
            logger:info("mempool: reorg update -- ~B connected block(s), "
                        "re-added ~B / failed ~B of ~B disconnected+relinked "
                        "txs, removeForReorg dropped ~B",
                        [length(ConnectedBlocks), Added, Failed,
                         length(ReAddTxs) + length(Pulled), Dropped]);
        false ->
            ok
    end,
    %% 5. LimitMempoolSize.
    {_ExpiredN, State5} = do_expire_old(State4),
    do_trim_to_size(State5#state.max_size, State5).

%% Pushes first (each re-accepted tx, plus any orphan step 3 promoted),
%% then a removal per pulled descendant that did not come back. The size
%% always ends where the push/pop counter of steps 2-3 left it.
reorg_txns_randomized({SizeBefore, _} = TrBefore, Pulled) ->
    {SizeNow, _} = txns_randomized_get(),
    Trimmed = length([T || {T, _Orig} <- Pulled,
                           not ets:member(?MEMPOOL_TXS, beamchain_serialize:tx_hash(T))]),
    Pops = max(Trimmed, SizeBefore - SizeNow),
    Pushes = SizeNow - SizeBefore + Pops,
    txns_randomized_put(txns_randomized_replay(TrBefore, Pushes, Pops)).

%% Remove every in-pool descendant of Txs (the txs about to be re-added) and
%% return them parents-first as [{Tx, {TimeAdded, HeightAdded}}].
pull_descendants_of([], State) ->
    {[], State};
pull_descendants_of(Txs, State) ->
    Children = lists:usort(lists:flatmap(
        fun(#transaction{outputs = Outs} = Tx) ->
            Txid = beamchain_serialize:tx_hash(Tx),
            lists:filtermap(fun(Vout) ->
                case ets:lookup(?MEMPOOL_OUTPOINTS, {Txid, Vout}) of
                    [{_, C}] -> {true, C};
                    [] -> false
                end
            end, lists:seq(0, length(Outs) - 1))
        end, Txs)),
    All = lists:usort(Children ++
                      lists:flatmap(fun get_all_descendants/1, Children)),
    Entries = [E || T <- All, [{_, E}] <- [ets:lookup(?MEMPOOL_TXS, T)]],
    %% Highest feerate first (stable), so when the re-add hits the cluster
    %% limit it is the cheapest descendants that do not come back.
    ByRate = lists:sort(fun(A, B) ->
                            A#mempool_entry.fee_rate >= B#mempool_entry.fee_rate
                        end, Entries),
    Ordered = topo_order_entries(ByRate),
    Unb = sets:from_list([T || #mempool_entry{txid = T} <- Ordered,
                               is_unbroadcast(T)], [{version, 2}]),
    WasUnbroadcast = fun(T) -> sets:is_element(T, Unb) end,
    State2 = lists:foldl(fun(#mempool_entry{txid = T, vsize = VS}, St) ->
        case remove_entry(T) of
            #mempool_entry{} ->
                St2 = cluster_remove_tx(T, St),
                St2#state{total_bytes = max(0, St2#state.total_bytes - VS),
                          total_count = max(0, St2#state.total_count - 1)};
            not_found ->
                St
        end
    end, State, Ordered),
    %% The unbroadcast flag survives like the admission time: Core never took
    %% the descendant out of the pool, so m_unbroadcast_txids keeps it.
    {[{E#mempool_entry.tx, {E#mempool_entry.time_added,
                           E#mempool_entry.height_added,
                           WasUnbroadcast(E#mempool_entry.txid)}} || E <- Ordered],
     State2}.

%% Parents before children within a set of mempool entries.
topo_order_entries(Entries) ->
    InSet = sets:from_list([E#mempool_entry.txid || E <- Entries],
                           [{version, 2}]),
    topo_order_entries(Entries, InSet, sets:new([{version, 2}]), []).

topo_order_entries([], _InSet, _Done, Acc) ->
    lists:reverse(Acc);
topo_order_entries(Pending, InSet, Done, Acc) ->
    {Ready, Rest} = lists:partition(fun(#mempool_entry{tx = Tx}) ->
        lists:all(fun(P) ->
                      not sets:is_element(P, InSet) orelse sets:is_element(P, Done)
                  end, get_parent_txids(Tx))
    end, Pending),
    case Ready of
        [] ->
            %% Not possible for a valid pool (no cycles); keep the rest as is.
            lists:reverse(Acc) ++ Rest;
        _ ->
            Done2 = lists:foldl(fun(E, D) ->
                                    sets:add_element(E#mempool_entry.txid, D)
                                end, Done, Ready),
            topo_order_entries(Rest, InSet, Done2, lists:reverse(Ready) ++ Acc)
    end.

%% A relinked descendant was never out of Core's pool (UpdateTransactionsFromBlock
%% only rebuilds its ancestor state), so it keeps its admission time and height.
restore_admission(_Txid, undefined) ->
    ok;
restore_admission(Txid, {Time, Height, Unbroadcast}) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, E}] ->
            ets:insert(?MEMPOOL_TXS, {Txid, E#mempool_entry{time_added = Time,
                                                            height_added = Height}}),
            Unbroadcast andalso add_unbroadcast(Txid),
            ok;
        [] ->
            ok
    end.

notify_removed(Tx, #state{zmq_seq = Seq} = State) ->
    beamchain_zmq:notify_transaction(Tx, mempool_remove, Seq),
    beamchain_fee_estimator:remove_tx(beamchain_serialize:tx_hash(Tx)),
    State#state{zmq_seq = Seq + 1}.

%% Core CTxMemPool::removeForReorg(chain, filter_final_and_mature): drop every
%% entry (with all descendants) that cannot go in the block at tip+1 --
%% non-final (CheckFinalTxAtTip, BIP113), sequence-locked
%% (CheckSequenceLocksAtTip, BIP68), spending an immature coinbase -- or whose
%% input no longer exists anywhere. Returns {RemovedCount, State}.
remove_for_reorg(State) ->
    case beamchain_chainstate:get_tip() of
        {ok, {TipHash, TipHeight}} ->
            Mtp = try tip_mtp() catch throw:_ -> undefined end,
            Bad = ets:foldl(fun({Txid, #mempool_entry{tx = Tx}}, Acc) ->
                case entry_valid_at_tip(Tx, TipHash, TipHeight, Mtp) of
                    true -> Acc;
                    false -> [Txid | Acc]
                end
            end, [], ?MEMPOOL_TXS),
            remove_recursive(Bad, State);
        _ ->
            {0, State}
    end.

entry_valid_at_tip(_Tx, _TipHash, _TipHeight, undefined) ->
    %% MTP unavailable (chainstate busy) -- cannot judge; keep.
    true;
entry_valid_at_tip(Tx, TipHash, TipHeight, Mtp) ->
    try
        beamchain_validation:is_final_tx(Tx, TipHeight + 1, Mtp)
            orelse throw(non_final),
        {Coins, _SpendsCb} = lookup_inputs(Tx),
        check_mempool_coinbase_maturity(Coins, TipHeight + 1),
        check_mempool_sequence_locks(Tx, Coins, TipHash, TipHeight + 1),
        true
    catch
        throw:_ -> false
    end.

%% Core removeRecursive for each txid in Txids: the entry and every in-pool
%% descendant. Returns {RemovedCount, State}.
remove_recursive(Txids, State) ->
    {Bytes, Count, State2} = lists:foldl(fun(Txid, {B0, C0, St0}) ->
        case ets:member(?MEMPOOL_TXS, Txid) of
            true ->
                lists:foldl(fun(RTxid, {B, C, St}) ->
                    case remove_entry_with_zmq(RTxid, mempool_remove, St) of
                        {#mempool_entry{vsize = VS}, St2} ->
                            {B + VS, C + 1, cluster_remove_tx(RTxid, St2)};
                        {not_found, St2} ->
                            {B, C, St2}
                    end
                end, {B0, C0, St0}, [Txid | get_all_descendants(Txid)]);
            false ->
                {B0, C0, St0}
        end
    end, {0, 0, State}, Txids),
    {Count, State2#state{
              total_bytes = max(0, State2#state.total_bytes - Bytes),
              total_count = max(0, State2#state.total_count - Count)}}.

%% Legacy txid-only conflict eviction (used by the deprecated
%% remove_for_block/1 path).  This is intentionally a no-op:
%% the old implementation falsely treated a mempool tx that SPENT
%% a confirmed parent as a "conflict" and evicted it (those are
%% legitimate CPFP children, not conflicts).  The real conflicts
%% (mempool txs double-spending an outpoint just consumed by a block
%% tx) require the block tx's inputs, which the txid-only API does
%% not provide.  Use remove_for_block_with_txs/1 to evict real
%% double-spends; otherwise rely on do_expire_old/0 to garbage-collect
%% any orphaned mempool txs whose inputs are no longer in the UTXO
%% set.  Returns the unchanged state and zero counters so the caller's
%% accounting is unaffected.
remove_block_conflicts(_ConfirmedTxids, State) ->
    {0, 0, State}.

%% Outpoint-based conflict eviction — preferred path.  Given the set of
%% outpoints spent by the just-confirmed block transactions, look each
%% one up in the MEMPOOL_OUTPOINTS index to find any mempool tx that
%% was about to spend the same outpoint.  Evict those (and their
%% descendants) since the outpoint is now consumed by the block and
%% the mempool tx would fail revalidation.
%%
%% Mirrors Bitcoin Core CTxMemPool::removeConflicts (txmempool.cpp:388):
%%   for each (txin in confirmed_tx.vin):
%%       it = mapNextTx.find(txin.prevout);
%%       if (it != mapNextTx.end()) removeRecursive(it->second, CONFLICT);
remove_block_conflicts_by_outpoint(SpentOutpoints, ConfirmedSet, State) ->
    %% Find all mempool spenders of any of the SpentOutpoints.
    Spenders = lists:foldl(
        fun({H, I}, Acc) ->
            case ets:lookup(?MEMPOOL_OUTPOINTS, {H, I}) of
                [{_, SpendingTxid}] ->
                    %% Don't re-evict the just-confirmed tx itself.
                    case sets:is_element(SpendingTxid, ConfirmedSet) of
                        true -> Acc;
                        false -> sets:add_element(SpendingTxid, Acc)
                    end;
                [] ->
                    Acc
            end
        end,
        sets:new([{version, 2}]),
        SpentOutpoints),
    %% Each spender plus its descendants must be removed (Core: removeRecursive).
    lists:foldl(fun(Txid, {Bytes, Count, St}) ->
        case ets:member(?MEMPOOL_TXS, Txid) of
            true ->
                Desc = get_all_descendants(Txid),
                AllRemove = [Txid | Desc],
                lists:foldl(fun(RTxid, {B, C, St2}) ->
                    case remove_entry_with_zmq(RTxid, mempool_remove, St2) of
                        {#mempool_entry{vsize = VS}, St3} ->
                            St4 = cluster_remove_tx(RTxid, St3),
                            {B + VS, C + 1, St4};
                        {not_found, St3} -> {B, C, St3}
                    end
                end, {Bytes, Count, St}, AllRemove);
            false ->
                %% Already removed by an earlier iteration (descendant overlap).
                {Bytes, Count, St}
        end
    end, {0, 0, State}, sets:to_list(Spenders)).

%%% ===================================================================
%%% Internal: prioritisetransaction (mapDeltas mutation)
%%% ===================================================================

%% @doc Core of PrioritiseTransaction. Saturating-stacks `FeeDelta` onto the
%% existing delta for `Txid` in ?MEMPOOL_DELTAS; erases the entry when the
%% cumulative delta returns to exactly zero (Core txmempool.cpp:644-646). If
%% the tx is in the mempool, recompute its cluster so the new modified fee
%% immediately re-ranks it for mining (get_sorted_by_fee) and eviction
%% (cluster fee_rate + tail linearization). Returns `{NewDelta, State}`.
%%
%% Exported for unit tests so the mutation can be driven at the ETS level
%% without a running gen_server.
-spec do_prioritise_transaction({binary(), integer()}, #state{}) ->
    {integer(), #state{}}.
do_prioritise_transaction({Txid, FeeDelta}, State) ->
    {NewDelta, UF2} =
        prioritise_with_union_find(Txid, FeeDelta, State#state.union_find),
    {NewDelta, State#state{union_find = UF2}}.

%% Pure (state-record-free) core of the mutation — exported for unit tests so
%% the prioritisation + cluster refresh can be driven with just a union_find
%% map and the ETS tables, without constructing the private #state{} record.
%% Stacks the delta (saturating i64), erases on net-zero, and — for an
%% in-mempool tx — recomputes its cluster so the new modified fee drives
%% eviction (cluster fee_rate / tail) and mining immediately. Returns
%% {NewDelta, UnionFind2}.
-spec do_prioritise_transaction(binary(), integer(), map()) ->
    {integer(), map()}.
do_prioritise_transaction(Txid, FeeDelta, UnionFind) ->
    prioritise_with_union_find(Txid, FeeDelta, UnionFind).

prioritise_with_union_find(Txid, FeeDelta, UnionFind) ->
    Existing = get_fee_delta(Txid),
    NewDelta = saturating_add_i64(Existing, FeeDelta),
    case NewDelta of
        0 -> ets:delete(?MEMPOOL_DELTAS, Txid);
        _ -> ets:insert(?MEMPOOL_DELTAS, {Txid, NewDelta})
    end,
    %% Refresh the cluster of an in-mempool tx so the cluster's aggregate
    %% fee_rate + linearization (which drive eviction) reflect the modified
    %% fee right away. Out-of-mempool deltas stay queued in ?MEMPOOL_DELTAS
    %% and are picked up on a later admission (Core ApplyDelta in addUnchecked).
    UF2 =
        case ets:member(?MEMPOOL_TXS, Txid) of
            true ->
                case maps:is_key(Txid, UnionFind) of
                    true ->
                        {Root, UFx} = uf_find(Txid, UnionFind),
                        recompute_cluster(Root, UFx),
                        UFx;
                    false ->
                        UnionFind
                end;
            false ->
                UnionFind
        end,
    {NewDelta, UF2}.

%% Drop a tracked delta for `Txid` without touching any entry. Mirrors Core
%% CTxMemPool::ClearPrioritisation (txmempool.cpp:667-671). Called when a block
%% confirms a prioritised tx so the delta does not re-apply to a future
%% same-txid resubmission.
clear_prioritisation(Txid) ->
    ets:delete(?MEMPOOL_DELTAS, Txid).

%% Signed 64-bit saturating addition (Core util::SaturatingAdd over CAmount).
%% CAmount is int64_t; clamp to its representable range on overflow.
-define(I64_MAX, 9223372036854775807).
-define(I64_MIN, -9223372036854775808).
saturating_add_i64(A, B) ->
    S = A + B,
    if
        S > ?I64_MAX -> ?I64_MAX;
        S < ?I64_MIN -> ?I64_MIN;
        true -> S
    end.

%%% ===================================================================
%%% Internal: trimming / eviction (cluster-based)
%%% ===================================================================

%% Remove transactions from the worst cluster linearization tails until
%% total size fits within MaxBytes.
%%
%% Mirrors Bitcoin Core CTxMemPool::TrimToSize (txmempool.cpp:861-911):
%%   - Evict the worst-feerate chunk (cluster tail).
%%   - Bump rolling minimum fee: evicted_feerate + incremental_relay_feerate
%%     (Core lines 877-879: removed += m_opts.incremental_relay_feerate;
%%      trackPackageRemoved(removed)).
%%   - Log removed count + max fee rate removed (Core lines 908-910).
do_trim_to_size(MaxBytes, State) ->
    do_trim_to_size(MaxBytes, State, 0, 0.0).

do_trim_to_size(MaxBytes, State, NRemoved, MaxFeeRateRemoved) ->
    %% Core txmempool.cpp:868: while (!mapTx.empty() && DynamicMemoryUsage() > sizelimit).
    %% The limit is on the pool's memory usage, not on the sum of vsizes:
    %% -maxmempool=5 holds about 12 of the 66 kvB, 800-input txs that a
    %% vsize test would let grow to 75.
    case State#state.total_count =:= 0 orelse dynamic_memory_usage() =< MaxBytes of
        true ->
            %% Log if we removed anything (Core txmempool.cpp:908-910).
            case NRemoved > 0 of
                true ->
                    logger:debug("mempool: trim removed ~B txs, rolling min fee "
                                 "bumped to ~.3f sat/kvB",
                                 [NRemoved, MaxFeeRateRemoved]);
                false -> ok
            end,
            State;
        false ->
            %% Find the worst cluster (lowest aggregate fee rate)
            case find_worst_cluster() of
                not_found ->
                    State;
                {ClusterId, ClusterData} ->
                    %% Evict from the tail of this cluster's linearization
                    Linearization = ClusterData#cluster_data.linearization,
                    case Linearization of
                        [] ->
                            %% Empty cluster - remove it and try again
                            cluster_drop(ClusterId),
                            State2 = State#state{
                                cluster_count = max(0, State#state.cluster_count - 1)
                            },
                            do_trim_to_size(MaxBytes, State2, NRemoved, MaxFeeRateRemoved);
                        _ ->
                            %% Remove the last transaction in the linearization
                            %% (lowest priority within this cluster)
                            TailTxid = lists:last(Linearization),
                            %% Also remove any descendants
                            Desc = get_all_descendants(TailTxid),
                            DescAndSelf = [TailTxid | Desc],
                            %% Also remove ephemeral parents whose dust is unspent
                            EphParents = lists:usort(lists:flatmap(fun(ETxid) ->
                                find_orphaned_ephemeral_parents(ETxid)
                            end, DescAndSelf)),
                            AllRemove = lists:usort(DescAndSelf ++ EphParents),
                            %% Compute the evicted chunk's fee rate for rolling bump.
                            %% Core: feerate = removed_fee / removed_vsize, then
                            %%   removed += incremental_relay_feerate (line 877).
                            %% CFeeRate{fee, size}.GetFeePerK() is the fee per
                            %% 1000 vB rounded DOWN to a whole satoshi (FeeFrac
                            %% EvaluateFeeDown), so 25000 sat / 66244 vB is
                            %% 377 sat/kvB, not 377.4.
                            ChunkFeeRate = chunk_fee_per_k(AllRemove),
                            %% removed += incremental_relay (sat/kvB) — Core line 877
                            RemovedRate = float(ChunkFeeRate + ?DEFAULT_INCREMENTAL_RELAY_FEE),
                            %% trackPackageRemoved — Core line 878
                            State1 = track_package_removed(RemovedRate, State),
                            NewMaxRate = max(MaxFeeRateRemoved, RemovedRate),
                            {RemovedBytes, RemovedCount, RemovedNow, State2a} = lists:foldl(
                                fun(RTxid, {Bytes, Count, RemAcc, St}) ->
                                    case remove_entry_with_zmq(RTxid, mempool_remove, St) of
                                        {#mempool_entry{vsize = VSize}, St2} ->
                                            {Bytes + VSize, Count + 1, [RTxid | RemAcc], St2};
                                        {not_found, St2} ->
                                            {Bytes, Count, RemAcc, St2}
                                    end
                                end, {0, 0, [], State1}, AllRemove),
                            State2 = cluster_remove_txs(lists:reverse(RemovedNow), State2a),
                            State3 = State2#state{
                                total_bytes = max(0, State2#state.total_bytes - RemovedBytes),
                                total_count = max(0, State2#state.total_count - RemovedCount)
                            },
                            do_trim_to_size(MaxBytes, State3,
                                            NRemoved + RemovedCount, NewMaxRate)
                    end
            end
    end.

%% @doc Compute the aggregate fee rate (sat/kvB) of a set of txids.
%% Used by do_trim_to_size to compute the evicted-chunk fee rate before bumping
%% the rolling minimum fee (mirrors Core's feeperweight computation in TrimToSize).
compute_chunk_feerate([]) ->
    0.0;
compute_chunk_feerate(Txids) ->
    {TotalFee, TotalVSize} = lists:foldl(
        fun(Txid, {F, V}) ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{_, E}] -> {F + E#mempool_entry.fee, V + E#mempool_entry.vsize};
                []       -> {F, V}
            end
        end,
        {0, 0},
        Txids),
    case TotalVSize of
        0 -> 0.0;
        _ -> TotalFee * 1000.0 / TotalVSize  %% fee * 1000 / vsize → sat/kvB
    end.

%% Whole-satoshi fee per 1000 vB of a set of txids, rounded toward minus
%% infinity like Core's CFeeRate(fee, size).GetFeePerK() (FeeFrac::EvaluateFeeDown).
chunk_fee_per_k(Txids) ->
    {TotalFee, TotalVSize} = lists:foldl(
        fun(Txid, {F, V}) ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{_, E}] -> {F + E#mempool_entry.fee, V + E#mempool_entry.vsize};
                []       -> {F, V}
            end
        end,
        {0, 0},
        Txids),
    case TotalVSize of
        0 -> 0;
        _ -> floor_div(TotalFee * 1000, TotalVSize)
    end.

floor_div(N, D) when D > 0 ->
    Q = N div D,
    case N rem D < 0 of
        true -> Q - 1;
        false -> Q
    end.

%% @doc Find the cluster with the lowest aggregate fee rate via ordered ETS index.
find_worst_cluster() ->
    case ets:info(?MEMPOOL_CLUSTERS, size) of
        0 ->
            not_found;
        undefined ->
            not_found;
        _ ->
            ensure_cluster_indexes(),
            find_worst_cluster_indexed(true)
    end.

find_worst_cluster_indexed(AllowResync) ->
    case ets:first(?MEMPOOL_CLUSTERS_BY_FEE) of
        '$end_of_table' ->
            case AllowResync andalso ets:info(?MEMPOOL_CLUSTERS, size) > 0 of
                true ->
                    rebuild_cluster_indexes(),
                    find_worst_cluster_indexed(false);
                false ->
                    not_found
            end;
        {FeeRate, ClusterId} ->
            case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
                [{ClusterId, #cluster_data{fee_rate = ActualRate} = CD}]
                  when ActualRate =:= FeeRate ->
                    {ClusterId, CD};
                _ when AllowResync ->
                    rebuild_cluster_indexes(),
                    find_worst_cluster_indexed(false);
                _ ->
                    ets:delete(?MEMPOOL_CLUSTERS_BY_FEE, {FeeRate, ClusterId}),
                    find_worst_cluster_indexed(false)
            end
    end.

%% Expire transactions older than 14 days (336 hours).
%% Mirrors Bitcoin Core CTxMemPool::Expire (txmempool.cpp:811-827).
%%
%% Key correctness points vs the old implementation:
%%   1. Core calls CalculateDescendants for each expired tx before removing
%%      (lines 821-824) — descendants of expired txs must be removed too;
%%      otherwise a child tx remains orphaned with spent inputs (BUG was here).
%%   2. ZMQ notifications for all removed txs (EXPIRY reason).
%%   3. Deduplicate the removal set so a tx that is a descendant of two
%%      expired roots isn't double-removed.
do_expire_old(State) ->
    CutoffTime = erlang:system_time(second) - (?MEMPOOL_EXPIRY_HOURS * 3600),
    MS = [{{'$1', #mempool_entry{time_added = '$2', _ = '_'}},
           [{'<', '$2', CutoffTime}],
           ['$1']}],
    DirectlyExpired = ets:select(?MEMPOOL_TXS, MS),
    case DirectlyExpired of
        [] ->
            {0, State};
        _ ->
            %% Expand to include all descendants of expired txs (Core
            %% CalculateDescendants, lines 821-824). Deduplicate so no tx
            %% appears twice in AllExpired.
            AllExpired = lists:usort(lists:flatmap(
                fun(Txid) ->
                    [Txid | get_all_descendants(Txid)]
                end,
                DirectlyExpired)),

            %% Remove with ZMQ notification.
            {ExpiredCount, ExpiredBytes, ExpiredRemoved, State2a} = lists:foldl(
                fun(Txid, {Count, Bytes, RemAcc, St}) ->
                    case remove_entry_with_zmq(Txid, mempool_remove, St) of
                        {#mempool_entry{vsize = VSize}, St2} ->
                            {Count + 1, Bytes + VSize, [Txid | RemAcc], St2};
                        {not_found, St2} ->
                            {Count, Bytes, RemAcc, St2}
                    end
                end,
                {0, 0, [], State},
                AllExpired),
            State2 = cluster_remove_txs(lists:reverse(ExpiredRemoved), State2a),

            case ExpiredCount > 0 of
                true ->
                    logger:debug("mempool: expired ~B old txs (~B vB)",
                                 [ExpiredCount, ExpiredBytes]);
                false -> ok
            end,
            State3 = State2#state{
                total_bytes = max(0, State2#state.total_bytes - ExpiredBytes),
                total_count = max(0, State2#state.total_count - ExpiredCount)
            },
            {length(DirectlyExpired), State3}
    end.

do_expire_orphans() ->
    Now = erlang:system_time(second),
    Orphans = ets:tab2list(?MEMPOOL_ORPHANS),
    Expired = lists:foldl(fun({Wtxid, Tx, Expiry, Announcers, Weight}, Count) ->
        case Now >= Expiry of
            true ->
                Txid = beamchain_serialize:tx_hash(Tx),
                erase_orphan_entry(Wtxid, Txid, Announcers, Weight),
                Count + 1;
            false ->
                Count
        end
    end, 0, Orphans),
    case Expired > 0 of
        true ->
            logger:debug("mempool: expired ~B orphans", [Expired]);
        false -> ok
    end.

%% @doc Erase orphans that are now stale after a block is connected.
%% W103 BUG-10 fix.  Mirrors Bitcoin Core TxOrphanage::EraseForBlock.
%%
%% Two categories of orphans become invalid when block with txids BlockTxids
%% is connected:
%%
%%   (a) Orphans that double-spend a confirmed outpoint — their inputs
%%       reference the same {prev_hash, prev_index} as a block transaction.
%%       We scan the orphan pool and remove any orphan whose inputs overlap
%%       with the input set of the confirmed transactions.
%%
%%   (b) Orphans whose missing parents were just confirmed — these are
%%       candidates for promotion.  reprocess_orphans/1 handles promotion,
%%       and the orphan is deleted from the pool inside reprocess_orphans
%%       on success (or left to expire on failure).
%%
%% Note: we only have txids here (not full transactions), so for category (a)
%% we check whether an orphan's prev_out hash is a confirmed txid AND whether
%% the same outpoint appears among the orphan's inputs.  This is a subset of
%% Core's full outpoint-index approach but covers the dominant case.
-spec erase_orphans_for_block([binary()]) -> ok.
erase_orphans_for_block([]) -> ok;
erase_orphans_for_block(BlockTxids) ->
    ConfirmedSet = sets:from_list(BlockTxids),
    Orphans = ets:tab2list(?MEMPOOL_ORPHANS),
    Erased = lists:foldl(fun({Wtxid, Tx, _Expiry, Announcers, Weight}, Count) ->
        %% Category (a): orphan spends an outpoint already confirmed/spent by the block.
        %% An orphan referencing prev_out hash H where H is a DIFFERENT confirmed tx
        %% (not the parent of this orphan) indicates a double-spend conflict.
        %% Simplification: if ANY input's prev_out hash is in the confirmed set, the
        %% orphan either has its parent confirmed (category b — handled by reprocess)
        %% or is conflicting.  We remove in either case and let reprocess re-add if valid.
        HasConfirmedParent = lists:any(
            fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
                sets:is_element(H, ConfirmedSet)
            end,
            Tx#transaction.inputs),
        case HasConfirmedParent of
            true ->
                OrphanTxid = beamchain_serialize:tx_hash(Tx),
                erase_orphan_entry(Wtxid, OrphanTxid, Announcers, Weight),
                Count + 1;
            false ->
                Count
        end
    end, 0, Orphans),
    case Erased > 0 of
        true ->
            logger:debug("mempool: erased ~B orphans for block (~B confirmed txids)",
                         [Erased, sets:size(ConfirmedSet)]);
        false -> ok
    end,
    %% Category (b): promote orphans whose parents are now confirmed.
    %% reprocess_orphans is a no-op if no matching orphan is found.
    %% Cast asynchronously into the gen_server so promotion runs from
    %% within a context that has State — calling reprocess_orphans/2
    %% directly here would require threading State through
    %% erase_orphans_for_block, which is called from contexts (chain-
    %% connect notification, etc.) that don't have it. The cast is
    %% handled by handle_cast/2 below, which calls
    %% reprocess_orphans/2 with its own State.
    gen_server:cast(?SERVER, {reprocess_orphans_for_block, BlockTxids}),
    ok.

%% @doc Erase a peer's announcements when they disconnect.
%% W103 BUG-13 + W125 + W126: orphan records carry an ordsets:ordset() of
%% announcer peers, so this prunes only THIS peer's announcement from each
%% orphan. The orphan itself is evicted only when its announcer set
%% becomes empty — if another connected peer still vouches for the same
%% wtxid, the orphan stays in the pool for them.
%% Mirrors Bitcoin Core TxOrphanage::EraseForPeer: "If an orphan has been
%% announced by another peer, don't erase, just remove this peer from the
%% list of announcers."
%%
%% Bounded eviction: walks ONLY this peer's prefix in the by-peer ordered_set
%% index, so cost is O(k log N) where k = orphans-from-this-peer (≤100), not
%% O(N) over the whole orphan pool.
%%
%% Counters: returns count of full-orphan evictions and announcer-only
%% removals separately for the debug log. An "evicted" orphan was the last
%% one to vouch for that wtxid; a "kept" orphan still has other announcers.
-spec erase_orphans_for_peer(term()) -> ok.
erase_orphans_for_peer(PeerId) ->
    Wtxids = peer_orphan_wtxids(PeerId),
    {Evicted, Kept} = lists:foldl(
      fun(Wtxid, {Ev, Kp}) ->
              case erase_announcer(Wtxid, PeerId) of
                  evicted -> {Ev + 1, Kp};
                  kept    -> {Ev, Kp + 1}
              end
      end, {0, 0}, Wtxids),
    case Evicted + Kept > 0 of
        true ->
            logger:debug("mempool: peer=~p disconnect — evicted ~B orphans, kept ~B with other announcers",
                         [PeerId, Evicted, Kept]);
        false -> ok
    end,
    ok.

%%% ===================================================================
%%% Internal: TRUC (v3 transaction) policy checks
%%% BIP 431 - Topologically Restricted Until Confirmation
%%% ===================================================================

%% @doc Check TRUC rules for a single transaction (no direct-conflict set).
%% Convenience wrapper used in tests; production code calls check_truc_rules/4.
-spec check_truc_rules(#transaction{}, non_neg_integer(), [binary()]) ->
    ok | {error, {truc_violation, term()}} | {sibling_eviction, binary()}.
check_truc_rules(Tx, VSize, MempoolParentTxids) ->
    check_truc_rules(Tx, VSize, MempoolParentTxids, sets:new()).

%% @doc Check TRUC rules for a single transaction.
%% DirectConflicts is the set of txids being evicted by RBF for this tx; if the
%% existing TRUC child is among them, the descendant-count gate is bypassed.
%% Mirrors Core SingleTRUCChecks(pool, ptx, mempool_parents, direct_conflicts, vsize)
%% in truc_policy.cpp.
-spec check_truc_rules(#transaction{}, non_neg_integer(), [binary()], sets:set(binary())) ->
    ok | {error, {truc_violation, term()}} | {sibling_eviction, binary()}.
check_truc_rules(Tx, VSize, MempoolParentTxids, DirectConflicts) ->
    TxVersion = Tx#transaction.version,
    case TxVersion of
        ?TRUC_VERSION ->
            check_truc_v3_rules(Tx, VSize, MempoolParentTxids, DirectConflicts);
        _ ->
            %% Non-v3 tx cannot spend unconfirmed v3 outputs
            check_non_truc_parents(MempoolParentTxids)
    end.

%% Check that a non-v3 tx doesn't have any v3 parents in mempool.
check_non_truc_parents([]) ->
    ok;
check_non_truc_parents([ParentTxid | Rest]) ->
    case mempool_entry_lookup(ParentTxid) of
        {ok, Entry} ->
            ParentTx = Entry#mempool_entry.tx,
            case ParentTx#transaction.version of
                ?TRUC_VERSION ->
                    {error, {truc_violation, non_truc_spends_truc}};
                _ ->
                    check_non_truc_parents(Rest)
            end;
        not_found ->
            check_non_truc_parents(Rest)
    end.

%% Check TRUC rules for a v3 transaction.
check_truc_v3_rules(Tx, VSize, MempoolParentTxids, DirectConflicts) ->
    %% Rule 1: v3 tx must be <= TRUC_MAX_VSIZE
    %% Core truc_policy.cpp:200-204
    case VSize > ?TRUC_MAX_VSIZE of
        true ->
            {error, {truc_violation, {tx_too_large, VSize, ?TRUC_MAX_VSIZE}}};
        false ->
            check_truc_v3_ancestry(Tx, VSize, MempoolParentTxids, DirectConflicts)
    end.

check_truc_v3_ancestry(_Tx, _VSize, [], _DirectConflicts) ->
    %% No mempool parents - this is a v3 parent (no unconfirmed ancestors)
    ok;
check_truc_v3_ancestry(Tx, VSize, MempoolParentTxids, DirectConflicts) ->
    %% Has mempool parents - this is a v3 child

    %% Rule 2a: v3 child can have at most 1 direct unconfirmed parent
    %% Core truc_policy.cpp:207-211
    case length(MempoolParentTxids) > 1 of
        true ->
            {error, {truc_violation, too_many_ancestors}};
        false ->
            [ParentTxid] = MempoolParentTxids,
            %% Rule 2b: the parent itself must have no unconfirmed ancestors
            %% (ancestor_count == 1 means only itself; > 1 means it has parents).
            %% Core truc_policy.cpp:214-221: GetAncestorCount(parent) + 1 > TRUC_ANCESTOR_LIMIT
            case mempool_entry_lookup(ParentTxid) of
                {ok, ParentEntry} ->
                    case ParentEntry#mempool_entry.ancestor_count + 1 > ?TRUC_ANCESTOR_LIMIT of
                        true ->
                            {error, {truc_violation, too_many_ancestors}};
                        false ->
                            check_truc_v3_child_rules(Tx, VSize, ParentTxid, DirectConflicts)
                    end;
                not_found ->
                    %% Parent not tracked (should not happen); proceed to child checks
                    check_truc_v3_child_rules(Tx, VSize, ParentTxid, DirectConflicts)
            end
    end.

check_truc_v3_child_rules(_Tx, VSize, ParentTxid, DirectConflicts) ->
    %% Rule 3: v3 child must be <= TRUC_CHILD_MAX_VSIZE
    %% Core truc_policy.cpp:223-227
    case VSize > ?TRUC_CHILD_MAX_VSIZE of
        true ->
            {error, {truc_violation, {child_too_large, VSize, ?TRUC_CHILD_MAX_VSIZE}}};
        false ->
            check_truc_parent_version(ParentTxid, VSize, DirectConflicts)
    end.

check_truc_parent_version(ParentTxid, VSize, DirectConflicts) ->
    %% Rule 4: v3 child can only spend from v3 parent
    %% Core truc_policy.cpp:185-190 (inheritance check loop)
    case mempool_entry_lookup(ParentTxid) of
        {ok, Entry} ->
            ParentTx = Entry#mempool_entry.tx,
            case ParentTx#transaction.version of
                ?TRUC_VERSION ->
                    check_truc_parent_descendant_limit(Entry, VSize, DirectConflicts);
                _ ->
                    {error, {truc_violation, truc_spends_non_truc}}
            end;
        not_found ->
            %% Parent not in mempool (should not happen if called correctly)
            ok
    end.

check_truc_parent_descendant_limit(ParentEntry, _VSize, DirectConflicts) ->
    %% Rule 5: v3 parent can have at most 1 unconfirmed child
    %% descendant_count includes the parent itself, so the limit is 2.
    %% Core truc_policy.cpp:229-258.
    DescCount = ParentEntry#mempool_entry.descendant_count,
    case DescCount + 1 > ?TRUC_DESCENDANT_LIMIT of
        false ->
            ok;
        true ->
            %% Parent already has a child. Check whether that child is being
            %% RBF-replaced by the new tx (direct_conflicts bypass).
            %% Core truc_policy.cpp:240-243: skip limit if child_will_be_replaced.
            ParentTxid = ParentEntry#mempool_entry.txid,
            case find_truc_sibling(ParentTxid) of
                {ok, SiblingTxid} ->
                    case sets:is_element(SiblingTxid, DirectConflicts) of
                        true ->
                            %% Sibling is already being evicted via RBF — no limit violation
                            ok;
                        false ->
                            %% Sibling eviction possible only when:
                            %%   parent has exactly 1 child (desc_count == 2) AND
                            %%   that child is a direct child (ancestor_count == 2).
                            %% Core truc_policy.cpp:249-250:
                            %%   consider_sibling_eviction =
                            %%     GetDescendantCount(parent) == 2 &&
                            %%     GetAncestorCount(*descendants.begin()) == 2
                            SiblingEligible =
                                (DescCount =:= ?TRUC_DESCENDANT_LIMIT) andalso
                                case ets:lookup(?MEMPOOL_TXS, SiblingTxid) of
                                    [{_, SE}] -> SE#mempool_entry.ancestor_count =:= ?TRUC_ANCESTOR_LIMIT;
                                    [] -> false
                                end,
                            case SiblingEligible of
                                true  -> {sibling_eviction, SiblingTxid};
                                false -> {error, {truc_violation, too_many_descendants}}
                            end
                    end;
                not_found ->
                    %% No sibling found (inconsistent state or multiple children from reorg)
                    {error, {truc_violation, too_many_descendants}}
            end
    end.

%% Find the existing child of a v3 parent for sibling eviction.
%% Returns {ok, SiblingTxid} if exactly one child is found, not_found otherwise.
find_truc_sibling(ParentTxid) ->
    case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
        [{_, Entry}] ->
            ParentTx = Entry#mempool_entry.tx,
            NumOutputs = length(ParentTx#transaction.outputs),
            find_truc_sibling_in_outputs(ParentTxid, 0, NumOutputs);
        [] ->
            not_found
    end.

find_truc_sibling_in_outputs(_ParentTxid, Idx, NumOutputs) when Idx >= NumOutputs ->
    not_found;
find_truc_sibling_in_outputs(ParentTxid, Idx, NumOutputs) ->
    case ets:lookup(?MEMPOOL_OUTPOINTS, {ParentTxid, Idx}) of
        [{{ParentTxid, Idx}, ChildTxid}] ->
            %% Found a child spending this output
            {ok, ChildTxid};
        [] ->
            find_truc_sibling_in_outputs(ParentTxid, Idx + 1, NumOutputs)
    end.

%% @doc Perform sibling eviction for v3 transactions.
%% Evicts the existing sibling and returns {ok, EvictedTxids, EvictedVBytes} if successful.
-spec do_truc_sibling_eviction(binary(), #transaction{}, non_neg_integer()) ->
    {ok, [binary()], non_neg_integer()} | {error, term()}.
do_truc_sibling_eviction(SiblingTxid, NewTx, NewFee) ->
    case ets:lookup(?MEMPOOL_TXS, SiblingTxid) of
        [{_, SiblingEntry}] ->
            %% For sibling eviction, the new child must pay enough to cover
            %% the sibling's fee plus incremental relay fee
            SiblingFee = SiblingEntry#mempool_entry.fee,
            NewVSize = beamchain_serialize:tx_vsize(NewTx),
            MinFee = SiblingFee + NewVSize,  %% sibling fee + 1 sat/vB * new_vsize
            case NewFee >= MinFee of
                true ->
                    %% Stage the sibling and its descendants for eviction.
                    %% Like do_rbf/3 this removes nothing: the new child
                    %% still has later gates to pass, and the commit phase
                    %% of do_add_transaction/4 applies the eviction.
                    Descendants = get_all_descendants(SiblingTxid),
                    AllEvict = [SiblingTxid | Descendants],
                    EvictedVBytes = lists:foldl(fun(Txid, Acc) ->
                        case ets:lookup(?MEMPOOL_TXS, Txid) of
                            [{_, #mempool_entry{vsize = VS}}] -> Acc + VS;
                            [] -> Acc
                        end
                    end, 0, AllEvict),
                    logger:debug("mempool: truc sibling eviction staged ~s + ~B descendants",
                                 [short_hex(SiblingTxid), length(Descendants)]),
                    {ok, AllEvict, EvictedVBytes};
                false ->
                    {error, {truc_violation, sibling_eviction_insufficient_fee}}
            end;
        [] ->
            %% Sibling already removed
            {ok, [], 0}
    end.

%% @doc Check TRUC rules for package transactions.
%% Must check that v3 topology is maintained within the package.
-spec check_truc_package_rules(#transaction{}, non_neg_integer(),
                                [{binary(), #transaction{}}], [binary()]) ->
    ok | {error, {truc_violation, term()}}.
check_truc_package_rules(Tx, VSize, PackageTxMap, MempoolParentTxids) ->
    TxVersion = Tx#transaction.version,
    Txid = beamchain_serialize:tx_hash(Tx),

    %% Find in-package parents
    InPackageParents = find_in_package_parents(Tx, PackageTxMap, Txid),

    case TxVersion of
        ?TRUC_VERSION ->
            check_truc_v3_package_rules(VSize, PackageTxMap, Txid,
                                        MempoolParentTxids, InPackageParents);
        _ ->
            %% Non-v3: check for v3 parents in mempool or package
            check_non_truc_package_parents(MempoolParentTxids, InPackageParents, PackageTxMap)
    end.

find_in_package_parents(Tx, PackageTxMap, OwnTxid) ->
    lists:filtermap(fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
        case H =:= OwnTxid of
            true -> false;  %% Skip self-reference
            false ->
                case lists:keyfind(H, 1, PackageTxMap) of
                    {H, _ParentTx} -> {true, H};
                    false -> false
                end
        end
    end, Tx#transaction.inputs).

check_non_truc_package_parents(MempoolParentTxids, InPackageParents, PackageTxMap) ->
    %% Check mempool parents
    case check_non_truc_parents(MempoolParentTxids) of
        ok ->
            %% Check in-package parents
            check_non_truc_in_package_parents(InPackageParents, PackageTxMap);
        Error ->
            Error
    end.

check_non_truc_in_package_parents([], _PackageTxMap) ->
    ok;
check_non_truc_in_package_parents([ParentTxid | Rest], PackageTxMap) ->
    case lists:keyfind(ParentTxid, 1, PackageTxMap) of
        {ParentTxid, ParentTx} ->
            case ParentTx#transaction.version of
                ?TRUC_VERSION ->
                    {error, {truc_violation, non_truc_spends_truc}};
                _ ->
                    check_non_truc_in_package_parents(Rest, PackageTxMap)
            end;
        false ->
            check_non_truc_in_package_parents(Rest, PackageTxMap)
    end.

check_truc_v3_package_rules(VSize, PackageTxMap, Txid, MempoolParentTxids, InPackageParents) ->
    %% Rule 1: v3 tx size limit
    case VSize > ?TRUC_MAX_VSIZE of
        true ->
            {error, {truc_violation, {tx_too_large, VSize, ?TRUC_MAX_VSIZE}}};
        false ->
            AllParents = MempoolParentTxids ++ InPackageParents,
            check_truc_v3_package_ancestry(VSize, PackageTxMap, Txid,
                                           MempoolParentTxids, AllParents)
    end.

check_truc_v3_package_ancestry(_VSize, _PackageTxMap, _Txid,
                               _MempoolParentTxids, []) ->
    %% No parents - this is a v3 parent
    ok;
check_truc_v3_package_ancestry(VSize, PackageTxMap, Txid,
                               MempoolParentTxids, AllParents) ->
    %% Rule 2: max 1 unconfirmed parent total (mempool + package)
    case length(AllParents) > 1 of
        true ->
            {error, {truc_violation, too_many_ancestors}};
        false ->
            %% Rule 3: v3 child size limit
            case VSize > ?TRUC_CHILD_MAX_VSIZE of
                true ->
                    {error, {truc_violation, {child_too_large, VSize, ?TRUC_CHILD_MAX_VSIZE}}};
                false ->
                    [ParentTxid] = AllParents,
                    check_truc_v3_package_parent(ParentTxid, Txid, PackageTxMap,
                                                 MempoolParentTxids)
            end
    end.

check_truc_v3_package_parent(ParentTxid, ChildTxid, PackageTxMap, MempoolParentTxids) ->
    %% Get parent version
    ParentVersion = case lists:keyfind(ParentTxid, 1, PackageTxMap) of
        {ParentTxid, ParentTx} ->
            ParentTx#transaction.version;
        false ->
            case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
                [{_, Entry}] -> (Entry#mempool_entry.tx)#transaction.version;
                [] -> undefined
            end
    end,

    %% Rule 4: v3 child must have v3 parent
    case ParentVersion of
        ?TRUC_VERSION ->
            %% Check for siblings in package or mempool
            check_truc_v3_package_siblings(ParentTxid, ChildTxid, PackageTxMap,
                                           MempoolParentTxids);
        undefined ->
            %% Parent not found - let other validation catch this
            ok;
        _ ->
            {error, {truc_violation, truc_spends_non_truc}}
    end.

check_truc_v3_package_siblings(ParentTxid, ChildTxid, PackageTxMap, MempoolParentTxids) ->
    %% Check if any other tx in the package spends from the same parent
    OtherPackageChildren = lists:filtermap(fun({OtherTxid, OtherTx}) ->
        case OtherTxid =:= ChildTxid of
            true -> false;
            false ->
                SpendsParent = lists:any(fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
                    H =:= ParentTxid
                end, OtherTx#transaction.inputs),
                case SpendsParent of
                    true -> {true, OtherTxid};
                    false -> false
                end
        end
    end, PackageTxMap),

    case OtherPackageChildren of
        [_|_] ->
            {error, {truc_violation, too_many_descendants}};
        [] ->
            %% Check mempool for existing children
            case lists:member(ParentTxid, MempoolParentTxids) of
                true ->
                    %% Parent is in mempool - check its descendant count
                    case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
                        [{_, Entry}] ->
                            case Entry#mempool_entry.descendant_count >= ?TRUC_DESCENDANT_LIMIT of
                                true ->
                                    {error, {truc_violation, too_many_descendants}};
                                false ->
                                    ok
                            end;
                        [] ->
                            ok
                    end;
                false ->
                    ok
            end
    end.

%%% ===================================================================
%%% Cluster mempool public API
%%% ===================================================================

%% @doc Get the cluster ID for a transaction.
-spec get_cluster(binary()) -> {ok, binary()} | not_found.
get_cluster(Txid) ->
    gen_server:call(?SERVER, {get_cluster, Txid}).

%% @doc Get all txids in a cluster.
-spec get_cluster_txids(binary()) -> {ok, [binary()]} | not_found.
get_cluster_txids(ClusterId) ->
    case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
        [{ClusterId, ClusterData}] ->
            {ok, ClusterData#cluster_data.txids};
        [] ->
            not_found
    end.

%% @doc Get the linearization (optimal ordering) for a cluster.
-spec get_cluster_linearization(binary()) -> {ok, [binary()]} | not_found.
get_cluster_linearization(ClusterId) ->
    case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
        [{ClusterId, ClusterData}] ->
            {ok, ClusterData#cluster_data.linearization};
        [] ->
            not_found
    end.

%% @doc Get all transactions in mining order (best fee-rate prefixes first).
%% Returns a list of txids ordered for optimal block construction.
-spec get_mining_order() -> [binary()].
get_mining_order() ->
    %% Collect all clusters with their linearizations and aggregate fee rates
    AllClusters = ets:tab2list(?MEMPOOL_CLUSTERS),
    %% Sort clusters by fee rate (descending)
    SortedClusters = lists:sort(
        fun({_, A}, {_, B}) ->
            A#cluster_data.fee_rate >= B#cluster_data.fee_rate
        end,
        AllClusters),
    %% Flatten linearizations in order
    lists:flatmap(
        fun({_, ClusterData}) ->
            ClusterData#cluster_data.linearization
        end,
        SortedClusters).

%% @doc Get all cluster IDs.
-spec get_all_clusters() -> [binary()].
get_all_clusters() ->
    [Id || {Id, _} <- ets:tab2list(?MEMPOOL_CLUSTERS)].

%%% ===================================================================
%%% Internal: Union-Find for cluster tracking
%%% ===================================================================

%% @doc Find the root (cluster ID) for a txid with path compression.
%% Returns {Root, UpdatedUnionFind} where Root is the cluster ID.
-spec uf_find(binary(), map()) -> {binary(), map()}.
uf_find(Txid, UnionFind) ->
    case maps:get(Txid, UnionFind, Txid) of
        Txid ->
            %% Txid is its own root
            {Txid, UnionFind};
        Parent ->
            %% Recursively find root with path compression
            {Root, UF2} = uf_find(Parent, UnionFind),
            %% Path compression: point directly to root
            {Root, maps:put(Txid, Root, UF2)}
    end.

%% @doc Union two sets (clusters) by their txids.
%% Returns {NewRoot, UpdatedUnionFind}.
-spec uf_union(binary(), binary(), map()) -> {binary(), map()}.
uf_union(Txid1, Txid2, UnionFind) ->
    {Root1, UF1} = uf_find(Txid1, UnionFind),
    {Root2, UF2} = uf_find(Txid2, UF1),
    case Root1 =:= Root2 of
        true ->
            %% Already in the same cluster
            {Root1, UF2};
        false ->
            %% Merge: make Root1 the parent of Root2
            %% (arbitrary choice, could use rank heuristic)
            {Root1, maps:put(Root2, Root1, UF2)}
    end.

%% @doc Get all txids in the same cluster as Txid.
-spec uf_get_cluster_members(binary(), map()) -> [binary()].
uf_get_cluster_members(Txid, UnionFind) ->
    {Root, _} = uf_find(Txid, UnionFind),
    %% Find all txids that have this root
    [T || T <- maps:keys(UnionFind),
          element(1, uf_find(T, UnionFind)) =:= Root].

%%% ===================================================================
%%% Internal: Cluster linearization (chunking algorithm)
%%% ===================================================================

%% @doc Build a dependency graph for transactions in a cluster.
%% Returns a map: txid -> {parents, children, fee, vsize}
-spec build_dep_graph([binary()]) -> map().
build_dep_graph(Txids) ->
    TxidSet = sets:from_list(Txids),
    lists:foldl(
        fun(Txid, Graph) ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{Txid, Entry}] ->
                    Tx = Entry#mempool_entry.tx,
                    Fee = Entry#mempool_entry.fee,
                    VSize = Entry#mempool_entry.vsize,
                    %% Find parents (inputs that are in this cluster)
                    Parents = lists:filtermap(
                        fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
                            case sets:is_element(H, TxidSet) of
                                true -> {true, H};
                                false -> false
                            end
                        end,
                        Tx#transaction.inputs),
                    maps:put(Txid, #{parents => Parents, children => [],
                                     fee => Fee, vsize => VSize}, Graph);
                [] ->
                    Graph
            end
        end,
        #{},
        Txids),
    %% Second pass: populate children from parents
    Graph = lists:foldl(
        fun(Txid, G) ->
            case maps:get(Txid, G, undefined) of
                undefined -> G;
                TxData ->
                    Parents = maps:get(parents, TxData),
                    lists:foldl(
                        fun(ParentTxid, G2) ->
                            case maps:get(ParentTxid, G2, undefined) of
                                undefined -> G2;
                                ParentData ->
                                    Children = maps:get(children, ParentData),
                                    maps:put(ParentTxid,
                                             ParentData#{children => [Txid | Children]},
                                             G2)
                            end
                        end,
                        G,
                        Parents)
            end
        end,
        build_dep_graph_initial(Txids),
        Txids),
    Graph.

build_dep_graph_initial(Txids) ->
    TxidSet = sets:from_list(Txids),
    lists:foldl(
        fun(Txid, Graph) ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{Txid, Entry}] ->
                    Tx = Entry#mempool_entry.tx,
                    Fee = Entry#mempool_entry.fee,
                    VSize = Entry#mempool_entry.vsize,
                    Parents = lists:filtermap(
                        fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
                            case sets:is_element(H, TxidSet) of
                                true -> {true, H};
                                false -> false
                            end
                        end,
                        Tx#transaction.inputs),
                    maps:put(Txid, #{parents => Parents, children => [],
                                     fee => Fee, vsize => VSize}, Graph);
                [] ->
                    Graph
            end
        end,
        #{},
        Txids).

%% @doc Linearize a cluster using the greedy chunking algorithm.
%% This implements a simplified version of the SFL algorithm:
%% Repeatedly find the highest fee-rate connected subset and place it first.
-spec linearize_cluster([binary()]) -> {[binary()], non_neg_integer(), non_neg_integer()}.
linearize_cluster([]) ->
    {[], 0, 0};
linearize_cluster([SingleTxid]) ->
    case ets:lookup(?MEMPOOL_TXS, SingleTxid) of
        [{SingleTxid, Entry}] ->
            %% FIX (prioritisetransaction): a singleton cluster's total_fee —
            %% which becomes its aggregate fee_rate used by find_worst_cluster
            %% for eviction — must use the MODIFIED fee (base + delta), so an
            %% operator-prioritised tx is protected from trim-eviction and a
            %% de-prioritised one is evicted first. Multi-tx clusters still
            %% aggregate raw fees (delta folding across ancestors is a separate
            %% follow-up, mirroring rustoshi W106 G8). Core: the chunk feerate
            %% in TrimToSize uses GetModifiedFee.
            {[SingleTxid], modified_fee_of_entry(Entry),
             Entry#mempool_entry.vsize};
        [] ->
            {[], 0, 0}
    end;
linearize_cluster(Txids) ->
    DepGraph = build_dep_graph(Txids),
    linearize_with_graph(Txids, DepGraph).

%% @doc Linearize using dependency graph with greedy chunking.
%% The algorithm:
%% 1. Find all transactions with no unplaced parents (ready set)
%% 2. For each ready transaction, calculate its "chunk" - the highest
%%    fee-rate set that can be mined together
%% 3. Place the best chunk first, mark as placed, repeat
-spec linearize_with_graph([binary()], map()) -> {[binary()], non_neg_integer(), non_neg_integer()}.
linearize_with_graph(Txids, DepGraph) ->
    Remaining = sets:from_list(Txids),
    linearize_loop(Remaining, DepGraph, [], 0, 0).

linearize_loop(Remaining, DepGraph, Acc, TotalFee, TotalVSize) ->
    case sets:size(Remaining) of
        0 ->
            {lists:reverse(Acc), TotalFee, TotalVSize};
        _ ->
            %% Find ready transactions (no unplaced parents)
            Ready = find_ready_txids(Remaining, DepGraph),
            case Ready of
                [] ->
                    %% Shouldn't happen with valid DAG, but handle gracefully
                    %% Just take any remaining tx
                    [AnyTxid | _] = sets:to_list(Remaining),
                    TxData = maps:get(AnyTxid, DepGraph, #{fee => 0, vsize => 1}),
                    Fee = maps:get(fee, TxData, 0),
                    VSize = maps:get(vsize, TxData, 1),
                    Remaining2 = sets:del_element(AnyTxid, Remaining),
                    linearize_loop(Remaining2, DepGraph, [AnyTxid | Acc],
                                   TotalFee + Fee, TotalVSize + VSize);
                _ ->
                    %% Find the best chunk among ready transactions
                    BestChunk = find_best_chunk(Ready, Remaining, DepGraph),
                    %% Add chunk to linearization
                    {ChunkTxids, ChunkFee, ChunkVSize} = BestChunk,
                    Remaining2 = lists:foldl(fun sets:del_element/2, Remaining, ChunkTxids),
                    linearize_loop(Remaining2, DepGraph, lists:reverse(ChunkTxids) ++ Acc,
                                   TotalFee + ChunkFee, TotalVSize + ChunkVSize)
            end
    end.

%% @doc Find transactions that are ready to be placed (all parents already placed).
-spec find_ready_txids(sets:set(), map()) -> [binary()].
find_ready_txids(Remaining, DepGraph) ->
    lists:filter(
        fun(Txid) ->
            case maps:get(Txid, DepGraph, undefined) of
                undefined -> false;
                TxData ->
                    Parents = maps:get(parents, TxData, []),
                    %% Ready if no parents are in remaining set
                    not lists:any(fun(P) -> sets:is_element(P, Remaining) end, Parents)
            end
        end,
        sets:to_list(Remaining)).

%% @doc Find the best (highest fee-rate) chunk starting from ready transactions.
%% A chunk is a topologically valid subset that can be mined together.
-spec find_best_chunk([binary()], sets:set(), map()) -> {[binary()], non_neg_integer(), non_neg_integer()}.
find_best_chunk(ReadyTxids, Remaining, DepGraph) ->
    %% For each ready tx, calculate the best chunk starting from it
    Chunks = lists:map(
        fun(StartTxid) ->
            build_chunk(StartTxid, Remaining, DepGraph)
        end,
        ReadyTxids),
    %% Return the chunk with highest fee rate
    lists:foldl(
        fun({_Txids, Fee, VSize} = Chunk, {_, BestFee, BestVSize} = Best) ->
            ChunkRate = Fee / max(1, VSize),
            BestRate = BestFee / max(1, BestVSize),
            case ChunkRate > BestRate of
                true -> Chunk;
                false -> Best
            end
        end,
        {[], 0, 0},
        Chunks).

%% @doc Build a chunk starting from a transaction.
%% Uses greedy absorption: include descendants if they increase the chunk fee rate.
-spec build_chunk(binary(), sets:set(), map()) -> {[binary()], non_neg_integer(), non_neg_integer()}.
build_chunk(StartTxid, Remaining, DepGraph) ->
    TxData = maps:get(StartTxid, DepGraph, #{fee => 0, vsize => 1}),
    StartFee = maps:get(fee, TxData, 0),
    StartVSize = maps:get(vsize, TxData, 1),
    %% Start with just this transaction
    Chunk = [StartTxid],
    %% Try to absorb children greedily
    absorb_children(Chunk, StartFee, StartVSize, Remaining, DepGraph).

%% @doc Try to absorb children into the chunk if it improves fee rate.
absorb_children(Chunk, ChunkFee, ChunkVSize, Remaining, DepGraph) ->
    ChunkSet = sets:from_list(Chunk),
    ChunkRate = ChunkFee / max(1, ChunkVSize),
    %% Find children of chunk members that are in remaining and ready
    Candidates = find_absorbable_children(ChunkSet, Remaining, DepGraph),
    case Candidates of
        [] ->
            %% No more candidates, return current chunk (topo-sorted)
            {topo_sort_chunk(Chunk, DepGraph), ChunkFee, ChunkVSize};
        _ ->
            %% Try each candidate and pick the best absorption
            BestAbsorption = lists:foldl(
                fun(CandTxid, Best) ->
                    TxData = maps:get(CandTxid, DepGraph, #{fee => 0, vsize => 1}),
                    CandFee = maps:get(fee, TxData, 0),
                    CandVSize = maps:get(vsize, TxData, 1),
                    NewFee = ChunkFee + CandFee,
                    NewVSize = ChunkVSize + CandVSize,
                    NewRate = NewFee / max(1, NewVSize),
                    case NewRate >= ChunkRate of
                        true ->
                            %% Absorption improves or maintains rate
                            case Best of
                                none -> {CandTxid, NewFee, NewVSize, NewRate};
                                {_, _, _, BestRate} when NewRate > BestRate ->
                                    {CandTxid, NewFee, NewVSize, NewRate};
                                _ -> Best
                            end;
                        false ->
                            Best
                    end
                end,
                none,
                Candidates),
            case BestAbsorption of
                none ->
                    %% No beneficial absorption found
                    {topo_sort_chunk(Chunk, DepGraph), ChunkFee, ChunkVSize};
                {BestCand, NewFee, NewVSize, _} ->
                    %% Absorb and continue
                    absorb_children([BestCand | Chunk], NewFee, NewVSize, Remaining, DepGraph)
            end
    end.

%% @doc Find children that can be absorbed (all parents in chunk or already placed).
find_absorbable_children(ChunkSet, Remaining, DepGraph) ->
    AllChildren = lists:usort(lists:flatmap(
        fun(Txid) ->
            TxData = maps:get(Txid, DepGraph, #{children => []}),
            maps:get(children, TxData, [])
        end,
        sets:to_list(ChunkSet))),
    %% Filter to those in Remaining and whose parents are all in ChunkSet
    lists:filter(
        fun(ChildTxid) ->
            sets:is_element(ChildTxid, Remaining) andalso
            not sets:is_element(ChildTxid, ChunkSet) andalso
            begin
                TxData = maps:get(ChildTxid, DepGraph, #{parents => []}),
                Parents = maps:get(parents, TxData, []),
                lists:all(fun(P) ->
                    sets:is_element(P, ChunkSet) orelse not sets:is_element(P, Remaining)
                end, Parents)
            end
        end,
        AllChildren).

%% @doc Topologically sort the chunk (parents before children).
topo_sort_chunk(Chunk, DepGraph) ->
    ChunkSet = sets:from_list(Chunk),
    topo_sort_loop(Chunk, ChunkSet, DepGraph, []).

topo_sort_loop([], _, _, Acc) ->
    lists:reverse(Acc);
topo_sort_loop(Remaining, ChunkSet, DepGraph, Acc) ->
    %% Find a tx with no unplaced parents in chunk
    PlacedSet = sets:from_list(Acc),
    Ready = lists:filter(
        fun(Txid) ->
            TxData = maps:get(Txid, DepGraph, #{parents => []}),
            Parents = maps:get(parents, TxData, []),
            InChunkParents = [P || P <- Parents, sets:is_element(P, ChunkSet)],
            lists:all(fun(P) -> sets:is_element(P, PlacedSet) end, InChunkParents)
        end,
        Remaining),
    case Ready of
        [] ->
            %% Should not happen, but handle gracefully
            lists:reverse(Acc) ++ Remaining;
        [First | _] ->
            topo_sort_loop(Remaining -- [First], ChunkSet, DepGraph, [First | Acc])
    end.

%%% ===================================================================
%%% Internal: Cluster management operations
%%% ===================================================================

%% @doc Add a transaction to the cluster system.
%% Creates a new cluster or merges with existing cluster(s).
-spec cluster_add_tx(binary(), #transaction{}, non_neg_integer(), non_neg_integer(), #state{}) -> #state{}.
cluster_add_tx(Txid, Tx, Fee, VSize, State) ->
    %% Find all mempool parents of this transaction
    ParentTxids = get_parent_txids(Tx),

    case ParentTxids of
        [] ->
            %% No mempool parents - create new singleton cluster
            create_singleton_cluster(Txid, Fee, VSize, State);
        _ ->
            %% Has mempool parents - find their clusters and merge
            merge_into_clusters(Txid, Fee, VSize, ParentTxids, State)
    end.

%% @doc Create a new singleton cluster for a transaction.
create_singleton_cluster(Txid, Fee, VSize, #state{union_find = UF, cluster_count = CC} = State) ->
    %% Add to union-find (self-referential)
    UF2 = maps:put(Txid, Txid, UF),

    %% Create cluster data
    ClusterData = #cluster_data{
        id = Txid,
        txids = [Txid],
        total_fee = Fee,
        total_vsize = VSize,
        linearization = [Txid],
        fee_rate = Fee / max(1, VSize)
    },
    cluster_store(Txid, ClusterData),

    State#state{union_find = UF2, cluster_count = CC + 1}.

%% @doc Merge a new transaction into existing cluster(s).
merge_into_clusters(Txid, Fee, VSize, ParentTxids, #state{union_find = UF} = State) ->
    %% Find all unique cluster roots for parents
    {Roots, UF2} = lists:foldl(
        fun(ParentTxid, {RootsAcc, UFAcc}) ->
            case maps:is_key(ParentTxid, UFAcc) of
                true ->
                    {Root, UFAcc2} = uf_find(ParentTxid, UFAcc),
                    {[Root | RootsAcc], UFAcc2};
                false ->
                    {RootsAcc, UFAcc}
            end
        end,
        {[], UF},
        ParentTxids),

    UniqueRoots = lists:usort(Roots),

    case UniqueRoots of
        [] ->
            %% All parents confirmed - create singleton
            create_singleton_cluster(Txid, Fee, VSize, State#state{union_find = UF2});
        [SingleRoot] ->
            %% Single cluster - add to it
            add_to_cluster(Txid, Fee, VSize, SingleRoot, State#state{union_find = UF2});
        _ ->
            %% Multiple clusters - merge them all
            merge_clusters_and_add(Txid, Fee, VSize, UniqueRoots, State#state{union_find = UF2})
    end.

%% @doc Add a transaction to an existing cluster.
add_to_cluster(Txid, _Fee, _VSize, ClusterId, #state{union_find = UF} = State) ->
    %% Add to union-find
    UF2 = maps:put(Txid, ClusterId, UF),

    %% Update cluster directly from its cached member list (O(|Cluster|))
    case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
        [{_, #cluster_data{txids = OldMembers}}] ->
            Members = case lists:member(Txid, OldMembers) of
                true -> OldMembers;
                false -> [Txid | OldMembers]
            end,
            recompute_cluster_members(ClusterId, Members);
        [] ->
            recompute_cluster(ClusterId, UF2)
    end,

    State#state{union_find = UF2}.

%% @doc Merge multiple clusters and add a new transaction.
merge_clusters_and_add(Txid, _Fee, _VSize, ClusterIds, #state{union_find = UF, cluster_count = CC} = State) ->
    [FirstCluster | RestClusters] = ClusterIds,
    FirstMembers = case ets:lookup(?MEMPOOL_CLUSTERS, FirstCluster) of
        [{_, FCD}] -> FCD#cluster_data.txids;
        [] -> undefined
    end,

    %% Merge all clusters into the first one
    {UF2, RestMembersOk, RestMembers} = lists:foldl(
        fun(OtherCluster, {UFAcc, OkAcc, MemAcc}) ->
            %% Get all members of OtherCluster
            case ets:lookup(?MEMPOOL_CLUSTERS, OtherCluster) of
                [{_, ClusterData}] ->
                    Members = ClusterData#cluster_data.txids,
                    %% Update union-find to point all members to FirstCluster
                    UFAcc2 = lists:foldl(
                        fun(MemberTxid, UF3) ->
                            maps:put(MemberTxid, FirstCluster, UF3)
                        end,
                        UFAcc,
                        Members),
                    {UFAcc2, OkAcc, Members ++ MemAcc};
                [] ->
                    {UFAcc, false, MemAcc}
            end
        end,
        {UF, FirstMembers =/= undefined, []},
        RestClusters),

    %% Add new txid to first cluster
    UF3 = maps:put(Txid, FirstCluster, UF2),

    %% Delete merged cluster records
    lists:foreach(fun(CId) ->
        cluster_drop(CId)
    end, RestClusters),

    %% Recompute the merged cluster in O(|Cluster|)
    case RestMembersOk of
        true ->
            AllMembers = lists:usort([Txid | FirstMembers ++ RestMembers]),
            recompute_cluster_members(FirstCluster, AllMembers);
        false ->
            recompute_cluster(FirstCluster, UF3)
    end,

    %% Update cluster count (merged n clusters into 1, added new tx)
    NewCC = CC - length(RestClusters),

    State#state{union_find = UF3, cluster_count = NewCC}.

%% @doc Recompute cluster data after modification (O(|Cluster|) via cached
%% members when present, falling back to UnionFind scan only if uncached).
recompute_cluster(ClusterId, UnionFind) ->
    AllTxids = case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
        [{_, #cluster_data{txids = CachedTxids}}] when CachedTxids =/= [] ->
            CachedTxids;
        _ ->
            [T || T <- maps:keys(UnionFind),
                  element(1, uf_find(T, UnionFind)) =:= ClusterId]
    end,
    recompute_cluster_members(ClusterId, AllTxids).

recompute_cluster_members(ClusterId, AllTxids) ->
    %% Check cluster size limit — should never trigger post-acceptance because
    %% check_cluster_limits/2 guards at admission time; defensive belt-and-suspenders.
    case length(AllTxids) > ?MAX_CLUSTER_SIZE of
        true ->
            logger:error("mempool: BUG cluster ~s exceeds limit (~B txs > ~B) — "
                         "check_cluster_limits/2 should have prevented this",
                         [short_hex(ClusterId), length(AllTxids), ?MAX_CLUSTER_SIZE]),
            ok;
        false ->
            %% Recompute linearization
            {Linearization, TotalFee, TotalVSize} = linearize_cluster(AllTxids),

            ClusterData = #cluster_data{
                id = ClusterId,
                txids = AllTxids,
                total_fee = TotalFee,
                total_vsize = TotalVSize,
                linearization = Linearization,
                fee_rate = TotalFee / max(1, TotalVSize)
            },
            cluster_store(ClusterId, ClusterData)
    end.

%% @doc Remove a batch of transactions from the cluster system, updating each
%% affected cluster once instead of k times when k members leave together.
-spec cluster_remove_txs([binary()], #state{}) -> #state{}.
cluster_remove_txs([], State) ->
    State;
cluster_remove_txs([SingleTxid], State) ->
    cluster_remove_tx(SingleTxid, State);
cluster_remove_txs(Txids, #state{union_find = UF0} = State) ->
    {ByCluster, PresentTxids, UF1} = lists:foldl(
        fun(Txid, {MapAcc, PresAcc, UFAcc}) ->
            case maps:is_key(Txid, UFAcc) of
                false ->
                    {MapAcc, PresAcc, UFAcc};
                true ->
                    {ClusterId, UFAcc2} = uf_find(Txid, UFAcc),
                    Prev = maps:get(ClusterId, MapAcc, []),
                    {maps:put(ClusterId, [Txid | Prev], MapAcc),
                     [Txid | PresAcc],
                     UFAcc2}
            end
        end,
        {#{}, [], UF0},
        Txids),
    UF2 = maps:without(PresentTxids, UF1),
    maps:fold(
        fun(ClusterId, RemovedList, AccState) ->
            case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
                [{_, #cluster_data{txids = OldMembers}}] ->
                    RemSet = sets:from_list(RemovedList, [{version, 2}]),
                    Remaining = [M || M <- OldMembers,
                                      not sets:is_element(M, RemSet)],
                    handle_cluster_after_removal(ClusterId, Remaining, AccState);
                [] ->
                    AccState
            end
        end,
        State#state{union_find = UF2},
        ByCluster).

%% @doc Remove a transaction from the cluster system.
%% May split a cluster if the removed tx was connecting parts.
-spec cluster_remove_tx(binary(), #state{}) -> #state{}.
cluster_remove_tx(Txid, #state{union_find = UF} = State) ->
    case maps:is_key(Txid, UF) of
        false ->
            State;
        true ->
            {ClusterId, UF2} = uf_find(Txid, UF),

            %% Remove txid from union-find
            UF3 = maps:remove(Txid, UF2),

            %% Get remaining cluster members
            case ets:lookup(?MEMPOOL_CLUSTERS, ClusterId) of
                [{_, ClusterData}] ->
                    RemainingTxids = ClusterData#cluster_data.txids -- [Txid],
                    handle_cluster_after_removal(ClusterId, RemainingTxids, State#state{union_find = UF3});
                [] ->
                    State#state{union_find = UF3}
            end
    end.

%% @doc Handle cluster state after transaction(s) are removed.
handle_cluster_after_removal(ClusterId, [], #state{cluster_count = CC} = State) ->
    %% Cluster is now empty - delete it
    cluster_drop(ClusterId),
    State#state{cluster_count = max(0, CC - 1)};
handle_cluster_after_removal(ClusterId, RemainingTxids,
                             #state{union_find = UF} = State) ->
    %% Check if cluster needs to be split
    Components = find_connected_components(RemainingTxids),
    case Components of
        [SingleComponent] ->
            %% Still one connected component: re-point members directly to the
            %% active cluster root (re-rooting if ClusterId itself was removed).
            case lists:member(ClusterId, SingleComponent) of
                true ->
                    UF2 = lists:foldl(
                        fun(T, Acc) -> maps:put(T, ClusterId, Acc) end,
                        UF,
                        SingleComponent),
                    recompute_cluster_members(ClusterId, SingleComponent),
                    State#state{union_find = UF2};
                false ->
                    [NewClusterId | _] = SingleComponent,
                    cluster_drop(ClusterId),
                    UF2 = lists:foldl(
                        fun(T, Acc) -> maps:put(T, NewClusterId, Acc) end,
                        UF,
                        SingleComponent),
                    recompute_cluster_members(NewClusterId, SingleComponent),
                    State#state{union_find = UF2}
            end;
        _ ->
            %% Split into multiple clusters
            split_cluster(ClusterId, Components, State)
    end.

%% @doc Find connected components among a set of txids.
find_connected_components(Txids) ->
    TxidSet = sets:from_list(Txids),
    find_components_loop(Txids, TxidSet, []).

find_components_loop([], _, Components) ->
    Components;
find_components_loop([Txid | Rest], TxidSet, Components) ->
    case sets:is_element(Txid, TxidSet) of
        false ->
            find_components_loop(Rest, TxidSet, Components);
        true ->
            %% BFS to find all connected txids
            {Component, TxidSet2} = bfs_component([Txid], TxidSet, []),
            find_components_loop(Rest, TxidSet2, [Component | Components])
    end.

bfs_component([], TxidSet, Component) ->
    {Component, TxidSet};
bfs_component([Txid | Queue], TxidSet, Component) ->
    case sets:is_element(Txid, TxidSet) of
        false ->
            bfs_component(Queue, TxidSet, Component);
        true ->
            TxidSet2 = sets:del_element(Txid, TxidSet),
            %% Find neighbors (parents and children in mempool)
            Neighbors = find_mempool_neighbors(Txid, TxidSet2),
            bfs_component(Neighbors ++ Queue, TxidSet2, [Txid | Component])
    end.

%% @doc Find mempool neighbors (parents and children) of a transaction.
find_mempool_neighbors(Txid, TxidSet) ->
    case ets:lookup(?MEMPOOL_TXS, Txid) of
        [{Txid, Entry}] ->
            Tx = Entry#mempool_entry.tx,
            %% Find parents that are in TxidSet
            Parents = lists:filtermap(
                fun(#tx_in{prev_out = #outpoint{hash = H}}) ->
                    case sets:is_element(H, TxidSet) of
                        true -> {true, H};
                        false -> false
                    end
                end,
                Tx#transaction.inputs),
            %% Find children that are in TxidSet
            Children = find_children_in_set(Txid, TxidSet),
            Parents ++ Children;
        [] ->
            []
    end.

%% @doc Find children of a txid that are in the given set.
find_children_in_set(ParentTxid, TxidSet) ->
    case ets:lookup(?MEMPOOL_TXS, ParentTxid) of
        [{_, Entry}] ->
            NumOutputs = length((Entry#mempool_entry.tx)#transaction.outputs),
            lists:filtermap(fun(Vout) ->
                case ets:lookup(?MEMPOOL_OUTPOINTS, {ParentTxid, Vout}) of
                    [{_, ChildTxid}] ->
                        case sets:is_element(ChildTxid, TxidSet) of
                            true -> {true, ChildTxid};
                            false -> false
                        end;
                    [] -> false
                end
            end, lists:seq(0, NumOutputs - 1));
        [] ->
            []
    end.

%% @doc Split a cluster into multiple components.
split_cluster(OldClusterId, Components, #state{union_find = UF, cluster_count = CC} = State) ->
    %% Delete old cluster
    cluster_drop(OldClusterId),

    %% Create new clusters for each component
    {UF2, NewClusterCount} = lists:foldl(
        fun(Component, {UFAcc, CountAcc}) ->
            %% Use first txid as new cluster ID
            [NewClusterId | _] = Component,
            %% Update union-find for all members
            UFAcc2 = lists:foldl(
                fun(Txid, UF3) ->
                    maps:put(Txid, NewClusterId, UF3)
                end,
                UFAcc,
                Component),
            %% Recompute cluster directly from known component members
            recompute_cluster_members(NewClusterId, Component),
            {UFAcc2, CountAcc + 1}
        end,
        {UF, 0},
        Components),

    %% Adjust cluster count (removed 1, added N)
    NewCC = CC - 1 + NewClusterCount,

    State#state{union_find = UF2, cluster_count = NewCC}.

%%% ===================================================================
%%% W96: AcceptToMemoryPool gates — Core MemPoolAccept PreChecks +
%%% PolicyScriptChecks + ConsensusScriptChecks (validation.cpp:782-1190).
%%% ===================================================================

%% @doc ValidateInputsStandardness — Core policy/policy.cpp:214-263.
%% Per-input gates applied AFTER witness standardness and BEFORE the global
%% sigops cap.  Three failure modes, all returning the canonical Core token
%% 'bad-txns-nonstandard-inputs' (TX_INPUTS_NOT_STANDARD):
%%
%%   (a) Input scriptPubKey is NONSTANDARD (doesn't match any standard template).
%%   (b) Input scriptPubKey is WITNESS_UNKNOWN (a future-witness program).
%%   (c) For P2SH inputs: redeem-script sigop count > MAX_P2SH_SIGOPS (15).
%%       This is a per-redeem cap distinct from the global 16k sigop budget.
%%
%% Coinbase txs are exempt (they cannot reach the mempool but we guard anyway).
-spec validate_inputs_standardness(#transaction{}, [#utxo{}]) ->
    ok | {error, atom()}.
validate_inputs_standardness(Tx, _InputCoins)
  when is_record(Tx, transaction), Tx#transaction.inputs =:= [] ->
    ok;
validate_inputs_standardness(#transaction{inputs = Inputs} = Tx, InputCoins) ->
    case is_coinbase_tx(Inputs) of
        true ->
            ok;
        false ->
            validate_inputs_standardness_loop(
                lists:zip(Inputs, InputCoins), 0, Tx)
    end.

validate_inputs_standardness_loop([], _Idx, _Tx) ->
    ok;
validate_inputs_standardness_loop([{#tx_in{script_sig = SS}, Coin} | Rest],
                                  Idx, Tx) ->
    SPK = Coin#utxo.script_pubkey,
    case classify_input_template(SPK) of
        nonstandard ->
            {error, 'bad-txns-nonstandard-inputs'};
        witness_unknown ->
            %% Future witness version 2-16 with a 2-40-byte program is
            %% standard at OUTPUT side (relayable forward-compat) but is
            %% NONSTANDARD on the INPUT side: spending it locally requires
            %% known semantics.  Core returns the same canonical token.
            {error, 'bad-txns-nonstandard-inputs'};
        scripthash ->
            %% P2SH: cap redeem-script sigops at MAX_P2SH_SIGOPS (=15).
            %% Extract the redeem script (last data push in scriptSig) and run
            %% accurate sigop counting on it.  A non-push-only scriptSig yields
            %% the same null redeem script Core sees (sigops = 0).
            case beamchain_validation:get_p2sh_redeem_script(SS) of
                {ok, RedeemScript} ->
                    N = beamchain_validation:count_sigops_accurate(RedeemScript),
                    if
                        N > ?MAX_P2SH_SIGOPS ->
                            {error, 'bad-txns-nonstandard-inputs'};
                        true ->
                            validate_inputs_standardness_loop(Rest, Idx + 1, Tx)
                    end;
                _NoRedeem ->
                    %% No identifiable redeem script — Core treats as 0 sigops.
                    validate_inputs_standardness_loop(Rest, Idx + 1, Tx)
            end;
        _Standard ->
            validate_inputs_standardness_loop(Rest, Idx + 1, Tx)
    end.

%% @doc Classify a scriptPubKey from the INPUT side (Core's Solver applied to
%% prevouts).  Returns atoms matching Core's TxoutType enum surface where it
%% diverges from the output-side classifier:
%%   - 'witness_unknown' for witness v2-v16 with a 2-40 byte program.
%%   - 'witness_unknown' for witness v0 with neither 20 nor 32 bytes.
%%   - 'scripthash' for P2SH (so the redeem-script sigop cap fires).
%% Standard types (p2pkh, p2wpkh, p2wsh, p2tr, p2a, multisig, pubkey, op_return)
%% return their canonical atom.
classify_input_template(<<16#a9, 16#14, _:20/binary, 16#87>>) ->
    scripthash;
classify_input_template(<<16#76, 16#a9, 16#14, _:20/binary, 16#88, 16#ac>>) ->
    p2pkh;
classify_input_template(<<16#00, 16#14, _:20/binary>>) ->
    p2wpkh;
classify_input_template(<<16#00, 16#20, _:32/binary>>) ->
    p2wsh;
classify_input_template(<<16#51, 16#20, _:32/binary>>) ->
    p2tr;
classify_input_template(<<16#51, 16#02, 16#4e, 16#73>>) ->
    p2a;
%% v0 program with wrong length: witness-unknown on the input side
classify_input_template(<<16#00, Len:8, _:Len/binary>>)
  when Len =/= 20, Len =/= 32, Len >= 2, Len =< 40 ->
    witness_unknown;
%% v1 program with wrong length (not 32): witness-unknown
classify_input_template(<<16#51, Len:8, _:Len/binary>>)
  when Len =/= 32, Len >= 2, Len =< 40 ->
    witness_unknown;
%% Future witness versions (v2..v16, programs 2..40 bytes)
classify_input_template(<<WitVer:8, Len:8, _:Len/binary>>)
  when WitVer >= 16#52 andalso WitVer =< 16#60,
       Len >= 2 andalso Len =< 40 ->
    witness_unknown;
%% Bare multisig OP_M <pk1>..<pkN> OP_N OP_CHECKMULTISIG — accept up to 3-of-3
classify_input_template(<<M, Rest/binary>>) when M >= 16#51, M =< 16#60 ->
    case classify_multisig_tail(Rest, M - 16#50) of
        true -> multisig;
        false -> classify_remainder(<<M, Rest/binary>>)
    end;
classify_input_template(Other) ->
    classify_remainder(Other).

%% Fallback: bare-pubkey (compressed 33-byte or uncompressed 65-byte) OP_CHECKSIG,
%% OP_RETURN, or nonstandard.
classify_remainder(<<16#21, _:33/binary, 16#ac>>) -> pubkey;
classify_remainder(<<16#41, _:65/binary, 16#ac>>) -> pubkey;
classify_remainder(<<16#6a, _/binary>>)            -> op_return;
classify_remainder(_)                              -> nonstandard.

%% Crude bare-multisig tail check.  M was already extracted; expect:
%%   N * pubkey pushes, OP_N (16#50+N), OP_CHECKMULTISIG (16#ae) with N >= M, N =< 3.
%%
%% Each pubkey is read with a PUSHDATA-aware decoder, mirroring Bitcoin Core's
%% MatchMultisig (script/solver.cpp:85-105), which walks keys via
%% script.GetOp(it, opcode, data) (GetScriptOp decodes direct + OP_PUSHDATA1/2/4)
%% and accepts each iff CPubKey::ValidSize(data) — i.e. the *decoded* payload is
%% 33 (compressed) or 65 (uncompressed) bytes (pubkey.h ValidSize).  Matching only
%% the direct-push opcodes (0x21 / 0x41) over-rejected PUSHDATA-prefixed bare
%% multisig that Core relays as standard MULTISIG.  Core's MatchMultisig does NOT
%% require a minimal push for the keys, so a 33-byte key pushed via OP_PUSHDATA1 is
%% just as standard as the direct 0x21 push.  Relay standardness only — never
%% consensus (this path is reached solely from validate_inputs_standardness,
%% i.e. mempool AreInputsStandard).
classify_multisig_tail(Bin, M) ->
    classify_multisig_tail(Bin, M, 0).

%% Direct pushes of 33 / 65 bytes (0x21 / 0x41).
classify_multisig_tail(<<16#21, _:33/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
classify_multisig_tail(<<16#41, _:65/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
%% OP_PUSHDATA1 (0x4c) + 1-byte length, payload a valid pubkey size (33 / 65).
classify_multisig_tail(<<16#4c, 33, _:33/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
classify_multisig_tail(<<16#4c, 65, _:65/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
%% OP_PUSHDATA2 (0x4d) + 2-byte LE length, payload a valid pubkey size (33 / 65).
classify_multisig_tail(<<16#4d, 33, 0, _:33/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
classify_multisig_tail(<<16#4d, 65, 0, _:65/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
%% OP_PUSHDATA4 (0x4e) + 4-byte LE length, payload a valid pubkey size (33 / 65).
classify_multisig_tail(<<16#4e, 33, 0, 0, 0, _:33/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
classify_multisig_tail(<<16#4e, 65, 0, 0, 0, _:65/binary, Rest/binary>>, M, Acc) ->
    classify_multisig_tail(Rest, M, Acc + 1);
classify_multisig_tail(<<N, 16#ae>>, M, Acc)
  when N >= 16#51, N =< 16#60 ->
    Nn = N - 16#50,
    Nn =:= Acc andalso Acc >= M andalso Acc =< 3;
classify_multisig_tail(_, _, _) ->
    false.

%% @doc Per-coin + accumulated MoneyRange — Core consensus/tx_verify.cpp:175-200.
%% Each coin's value must satisfy MoneyRange (0..MAX_MONEY) and the running sum
%% must not exceed MAX_MONEY.  Without this, inputs summing to >MAX_MONEY can
%% be passed through if some downstream gate fails to check.
-spec check_tx_inputs_money_range([#utxo{}], binary()) -> ok | no_return().
check_tx_inputs_money_range(InputCoins, _Txid) ->
    lists:foldl(fun(Coin, Acc) ->
        V = Coin#utxo.value,
        (V >= 0 andalso V =< ?MAX_MONEY)
            orelse throw('bad-txns-inputvalues-outofrange'),
        NewAcc = Acc + V,
        NewAcc =< ?MAX_MONEY
            orelse throw('bad-txns-inputvalues-outofrange'),
        NewAcc
    end, 0, InputCoins),
    ok.

%% @doc IsDust — Core policy/policy.cpp:24-43 (single-output variant).
%% An output is dust if its value is less than the threshold computed from
%% the scriptPubKey size and the dust_relay_feerate.  OP_RETURN outputs are
%% NEVER dust (Core: GetDustThreshold returns 0).
-spec is_dust_output(#tx_out{}) -> boolean().
is_dust_output(#tx_out{value = V, script_pubkey = <<16#6a, _/binary>>}) ->
    %% OP_RETURN: never dust regardless of value.
    _ = V,
    false;
is_dust_output(#tx_out{value = V, script_pubkey = SPK}) ->
    V < dust_threshold(SPK).

%% @doc PreCheckEphemeralTx — Core policy/ephemeral_policy.cpp:23-31.
%% Reject any tx that has at least one dust output AND a non-zero fee.
%% Rationale: an ephemeral dust output (e.g. anchor) must rely on a child to
%% pay for it via CPFP; if the parent itself pays fees, a miner has an
%% incentive to mine the parent alone, stranding the dust permanently.
%%
%% Note: beamchain previously only applied this to P2A outputs.  Core 28+
%% generalizes it to any IsDust(output) — including v0/v1 witness outputs
%% with very small value.
-spec pre_check_ephemeral_tx(#transaction{}, integer() | undefined) ->
    ok | {error, atom()}.
pre_check_ephemeral_tx(_Tx, 0) ->
    %% Fee == 0: dust is permitted (will be enforced by CheckEphemeralSpends in
    %% the package path).
    ok;
pre_check_ephemeral_tx(_Tx, undefined) ->
    ok;
pre_check_ephemeral_tx(#transaction{outputs = Outputs}, Fee) when Fee > 0 ->
    case lists:any(fun(O) -> is_dust_output(O) end, Outputs) of
        true ->
            {error, dust};
        false ->
            ok
    end.

%% @doc Consensus-script flags for the second-pass check.
%% Core's ConsensusScriptChecks computes GetBlockScriptFlags(tip) which returns
%% the MANDATORY_SCRIPT_VERIFY_FLAGS plus any soft-fork flags currently active.
%% On a post-Taproot chain (mainnet block 709632, testnet earlier) the active
%% set is: P2SH | DERSIG | NULLDUMMY | CLTV | CSV | WITNESS | TAPROOT.
%% (NULLFAIL was made mandatory in 0.18.0; LOW_S is policy-only.)
-spec consensus_script_flags() -> integer().
consensus_script_flags() ->
    ?SCRIPT_VERIFY_P2SH bor
    ?SCRIPT_VERIFY_DERSIG bor
    ?SCRIPT_VERIFY_NULLDUMMY bor
    ?SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY bor
    ?SCRIPT_VERIFY_CHECKSEQUENCEVERIFY bor
    ?SCRIPT_VERIFY_WITNESS bor
    ?SCRIPT_VERIFY_NULLFAIL bor
    ?SCRIPT_VERIFY_TAPROOT.

%% @doc ConsensusScriptChecks — Core validation.cpp:1158-1189.
%% Re-runs script verification with current-tip consensus flags AFTER the
%% policy-flags pass succeeded.  If this fails the standard pass succeeded but
%% the consensus pass failed, indicating a bug in the script interpreter.
%% Core logs "BUG! PLEASE REPORT THIS!" and refuses to admit; we do the same.
-spec consensus_script_checks(#transaction{}, [#utxo{}]) -> ok | no_return().
consensus_script_checks(Tx, InputCoins) ->
    Flags = consensus_script_flags(),
    Inputs = Tx#transaction.inputs,
    AllPrevOuts = [{C#utxo.value, C#utxo.script_pubkey} || C <- InputCoins],
    try
        lists:foldl(fun({Input, Coin}, Idx) ->
            ScriptSig = Input#tx_in.script_sig,
            ScriptPubKey = Coin#utxo.script_pubkey,
            Witness = Input#tx_in.witness,
            Amount = Coin#utxo.value,
            SigChecker = {Tx, Idx, Amount, AllPrevOuts},
            case verify_script_policy(
                    ScriptSig, ScriptPubKey, Witness, Flags, SigChecker) of
                true -> Idx + 1;
                false ->
                    %% BUG: PolicyScriptChecks passed (called immediately
                    %% before) but ConsensusScriptChecks failed.  Bail.
                    logger:error("BUG! PLEASE REPORT THIS! "
                                 "ConsensusScriptChecks failed against latest-"
                                 "block flags but PolicyScriptChecks passed: "
                                 "txid=~p input=~B",
                                 [beamchain_serialize:tx_hash(Tx), Idx]),
                    throw({consensus_script_bug, Idx})
            end
        end, 0, lists:zip(Inputs, InputCoins)),
        ok
    catch
        throw:{consensus_script_bug, _} = E ->
            throw(E)
    end.

%% @doc 'txn-already-known' detection — Core validation.cpp:858-864.
%% When all this tx's inputs are missing from the UTXO set + mempool, the
%% normal interpretation is "orphan, wait for parents".  But if ANY of this
%% tx's outputs is already in the UTXO cache, the tx (or a same-txid tx) has
%% already been mined.  In that case it's NOT an orphan — it's a confirmed
%% replay and we return TX_CONFLICT, not TX_MISSING_INPUTS, so we don't waste
%% orphan-pool slots on replays.
-spec check_tx_already_known(#transaction{}) -> already_known | not_known.
check_tx_already_known(#transaction{outputs = Outputs} = Tx) ->
    Txid = beamchain_serialize:tx_hash(Tx),
    NumOutputs = length(Outputs),
    Indexes = lists:seq(0, max(0, NumOutputs - 1)),
    case lists:any(fun(I) ->
            case beamchain_chainstate:get_utxo(Txid, I) of
                {ok, _} -> true;
                not_found -> false
            end
        end, Indexes) of
        true -> already_known;
        false -> not_known
    end.

%% @doc Look up a mempool entry by wtxid (witness hash).
%% O(1) through the ?MEMPOOL_WTXID index (Core mapTx index_by_wtxid). A hit
%% is verified against ?MEMPOOL_TXS, so a stale index row can never return a
%% tx that has left the pool. A miss is authoritative only while the index
%% covers every entry (same size as ?MEMPOOL_TXS -- always true when entries
%% go through insert_entry/remove_entry); if anything ever inserted into
%% ?MEMPOOL_TXS directly the sizes differ and we fall back to the old scan,
%% so the answer stays correct in every case and fast in production.
lookup_entry_by_wtxid(Wtxid) ->
    case wtxid_index_lookup(Wtxid) of
        {ok, _} = Hit -> Hit;
        miss ->
            case wtxid_index_complete() of
                true  -> not_found;
                false -> lookup_entry_by_wtxid_scan(Wtxid)
            end
    end.

wtxid_index_lookup(Wtxid) ->
    try ets:lookup(?MEMPOOL_WTXID, Wtxid) of
        [{Wtxid, Txid}] ->
            case ets:lookup(?MEMPOOL_TXS, Txid) of
                [{Txid, #mempool_entry{wtxid = Wtxid} = Entry}] -> {ok, Entry};
                _ -> miss
            end;
        [] -> miss
    catch error:badarg -> miss
    end.

wtxid_index_complete() ->
    case {ets:info(?MEMPOOL_WTXID, size), ets:info(?MEMPOOL_TXS, size)} of
        {N, N} when is_integer(N) -> true;
        _ -> false
    end.

lookup_entry_by_wtxid_scan(Wtxid) ->
    case ets:match_object(?MEMPOOL_TXS,
                          {'_', #mempool_entry{wtxid = Wtxid, _ = '_'}}) of
        [{_, Entry}] -> {ok, Entry};
        []           -> not_found;
        _Many        -> not_found  %% defensive; wtxid must be unique
    end.

%% @doc Get a mempool transaction by wtxid (Core mapTxByWtxid lookup, used by
%% getdata MSG_WTX / FindTxForGetData with a Wtxid GenTxid).
-spec get_tx_by_wtxid(binary()) -> {ok, #transaction{}} | not_found.
get_tx_by_wtxid(Wtxid) ->
    case lookup_entry_by_wtxid(Wtxid) of
        {ok, Entry} -> {ok, Entry#mempool_entry.tx};
        not_found   -> not_found
    end.

%%% ===================================================================
%%% Internal: helpers
%%% ===================================================================

%% @doc Compute the current rolling minimum fee rate (sat/vB).
%% Mirrors Bitcoin Core CTxMemPool::GetMinFee (txmempool.cpp:829-851).
%%
%% Gates:
%%   1. If no block has arrived since last bump OR rolling_min_fee == 0,
%%      return the raw floor without decay (Core line 831-832).
%%   2. After 10 seconds, decay exponentially with a halflife that depends on
%%      how full the mempool is (Core line 836-841):
%%        - DynamicMemoryUsage < sizelimit/4 → halflife / 4
%%        - DynamicMemoryUsage < sizelimit/2 → halflife / 2
%%        - otherwise                        → halflife (12 h = 43200 s)
%%   3. If the decayed rate drops below incremental_relay/2 → zero it out and
%%      return CFeeRate(0) (Core line 845-848).
%%   4. Return max(decayed_rate, incremental_relay_feerate) (Core line 850).
%%
%% Returns sat/vB as a float (multiply by 1000 for sat/kvB comparisons).
-spec get_min_fee(#state{}) -> {float(), #state{}}.
get_min_fee(#state{rolling_min_fee = R} = State) when R =:= 0 ->
    %% Gate 1b: rolling rate is zero — return incremental relay floor.
    IncrFee = ?DEFAULT_INCREMENTAL_RELAY_FEE / 1000.0,  %% sat/kvB → sat/vB
    {IncrFee, State};
get_min_fee(#state{block_since_bump = false} = State) ->
    %% Gate 1a: no block since last bump — return raw floor without decay,
    %% clamped to at least incremental_relay (Core line 831: early return).
    IncrFee = ?DEFAULT_INCREMENTAL_RELAY_FEE / 1000.0,
    Floor = max(State#state.rolling_min_fee / 1000.0, IncrFee),
    {Floor, State};
get_min_fee(#state{rolling_min_fee = RollingRate,
                   last_fee_update = LastUpdate,
                   max_size = MaxSize} = State) ->
    %% Gate 2: decay only if > 10 s have passed (Core line 835).
    %% Core reads GetTime(), which setmocktime moves.
    Now = rolling_fee_now(),
    %% Core lines 837-840 compare DynamicMemoryUsage(), the same quantity
    %% TrimToSize limits, against the size limit.
    Usage = dynamic_memory_usage(),
    case Now > LastUpdate + 10 of
        false ->
            %% Not enough time passed — return current floor
            IncrFee = ?DEFAULT_INCREMENTAL_RELAY_FEE / 1000.0,
            Floor = max(RollingRate / 1000.0, IncrFee),
            {Floor, State};
        true ->
            %% Core ROLLING_FEE_HALFLIFE = 60 * 60 * 12 = 43200 seconds.
            BaseHalflife = 43200.0,
            Halflife = if
                Usage < MaxSize div 4 -> BaseHalflife / 4.0;
                Usage < MaxSize div 2 -> BaseHalflife / 2.0;
                true                       -> BaseHalflife
            end,
            Elapsed = Now - LastUpdate,
            Decayed = RollingRate / math:pow(2.0, Elapsed / Halflife),
            IncrFee = ?DEFAULT_INCREMENTAL_RELAY_FEE,  %% sat/kvB
            %% Gate 3: zero-floor — if below incremental/2, reset to 0 (Core line 845).
            {NewRate, NewState} = case Decayed < IncrFee / 2.0 of
                true ->
                    {0.0, State#state{rolling_min_fee = 0.0,
                                      last_fee_update = Now}};
                false ->
                    {Decayed, State#state{rolling_min_fee = Decayed,
                                         last_fee_update = Now}}
            end,
            %% Gate 4: return max(CFeeRate(llround(decayed)), incremental_relay)
            %% — Core line 850. The rolling rate is kept unrounded; only the
            %% returned fee rate is a whole sat/kvB.
            Floor = max(float(round(NewRate)), float(IncrFee)) / 1000.0,  %% → sat/vB
            {Floor, NewState}
    end.

%% @doc Update rolling minimum fee when a chunk is evicted from the pool.
%% Mirrors Bitcoin Core CTxMemPool::trackPackageRemoved (txmempool.cpp:853-859).
%%
%% Called during TrimToSize: rate = feerate_of_evicted_chunk + incremental_relay.
%% If this rate exceeds the current rolling floor, bump it and clear block_since_bump.
-spec track_package_removed(float(), #state{}) -> #state{}.
track_package_removed(RateSatKvB, #state{rolling_min_fee = Current} = State) ->
    case RateSatKvB > Current of
        true ->
            State#state{rolling_min_fee = RateSatKvB,
                        block_since_bump = false};
        false ->
            State
    end.

%% Clock for the rolling minimum fee (Core GetTime() in GetMinFee and
%% removeForBlock): the node clock, which setmocktime overrides on regtest
%% (the same `beamchain_mocktime' key beamchain_validation reads).
rolling_fee_now() ->
    case persistent_term:get(beamchain_mocktime, undefined) of
        T when is_integer(T) -> T;
        _ -> erlang:system_time(second)
    end.

%%% ===================================================================
%%% Dynamic memory usage (Core CTxMemPool::DynamicMemoryUsage)
%%% ===================================================================

%% @doc The pool's memory usage estimate in bytes: what -maxmempool limits
%% (TrimToSize), what picks the rolling-fee halflife (GetMinFee) and what
%% getmempoolinfo reports as `usage'.
-spec dynamic_memory_usage() -> non_neg_integer().
dynamic_memory_usage() ->
    Entries = try ets:lookup(?MEMPOOL_USAGE, total) of
                  [{total, N}] -> max(0, N);
                  [] -> 0
              catch error:badarg -> 0
              end,
    Entries + txns_randomized_usage(usage_counter(trcap)).

%% Core's txns_randomized is a std::vector<std::pair<Wtxid, txiter>>
%% (40-byte elements) whose heap block DynamicMemoryUsage() counts as
%% memusage::DynamicUsage(txns_randomized) = MallocUsage(40 * capacity)
%% (txmempool.cpp:781, memusage.h). It is a pool-level allocation, so it is
%% tracked here by size and libstdc++ capacity rather than per entry.
-define(TXNS_RANDOMIZED_ELEM, 40).

-spec txns_randomized_usage(non_neg_integer()) -> non_neg_integer().
txns_randomized_usage(Capacity) ->
    malloc_usage(?TXNS_RANDOMIZED_ELEM * Capacity).

usage_counter(Key) ->
    try ets:lookup(?MEMPOOL_USAGE, Key) of
        [{Key, N}] -> N;
        [] -> 0
    catch error:badarg -> 0
    end.

txns_randomized_push() ->
    txns_randomized_put(tr_push(txns_randomized_get())).

txns_randomized_pop() ->
    txns_randomized_put(tr_pop(txns_randomized_get())).

txns_randomized_get() ->
    {usage_counter(trsize), usage_counter(trcap)}.

txns_randomized_put({Size, Cap}) ->
    catch ets:insert(?MEMPOOL_USAGE, [{trsize, Size}, {trcap, Cap}]),
    ok.

%% emplace_back: a full libstdc++ vector doubles its capacity (1 when empty).
tr_push({Size, Cap}) when Size >= Cap -> {Size + 1, max(1, Cap * 2)};
tr_push({Size, Cap}) -> {Size + 1, Cap}.

%% removeUnchecked: with more than one element, pop_back and shrink_to_fit
%% once under half full; the last element goes by clear(), which keeps the
%% capacity. A drained pool still reports the vector's allocation, as Core
%% does (64 bytes after one transaction came and went).
tr_pop({Size, Cap}) when Size > 1, (Size - 1) * 2 < Cap -> {Size - 1, Size - 1};
tr_pop({Size, Cap}) when Size > 1 -> {Size - 1, Cap};
tr_pop({_Size, Cap}) -> {0, Cap}.

%% @doc {Size, Capacity} of txns_randomized after Pushes emplace_backs and
%% then Pops removals, starting from {Size0, Cap0}.
-spec txns_randomized_replay({non_neg_integer(), non_neg_integer()},
                             non_neg_integer(), non_neg_integer()) ->
    {non_neg_integer(), non_neg_integer()}.
txns_randomized_replay(SizeCap, Pushes, Pops) ->
    Pushed = lists:foldl(fun(_, SC) -> tr_push(SC) end, SizeCap, lists:seq(1, Pushes)),
    lists:foldl(fun(_, SC) -> tr_pop(SC) end, Pushed, lists:seq(1, Pops)).

bump_dynamic_usage(Delta) ->
    try ets:update_counter(?MEMPOOL_USAGE, total, Delta, {total, 0}) of
        _ -> ok
    catch error:badarg -> ok
    end.

%% Recompute the counter from the entries (init: the tables may outlive a
%% gen_server restart when another process owns them).
reset_dynamic_usage() ->
    Total = ets:foldl(fun({_Txid, #mempool_entry{tx = Tx}}, Acc) ->
                              Acc + entry_dynamic_usage(Tx);
                         (_, Acc) -> Acc
                      end, 0, ?MEMPOOL_TXS),
    %% Plus each multi-tx cluster's TxGraph term (cluster_store/2).
    ets:match_delete(?MEMPOOL_USAGE, {{txgraph_excess, '_'}, '_'}),
    Excess = ets:foldl(fun({Id, #cluster_data{txids = Txids}}, Acc) ->
                               case txgraph_excess(Txids) of
                                   0 -> Acc;
                                   E -> ets:insert(?MEMPOOL_USAGE, {{txgraph_excess, Id}, E}),
                                        Acc + E
                               end;
                          (_, Acc) -> Acc
                       end, 0, ?MEMPOOL_CLUSTERS),
    ets:insert(?MEMPOOL_USAGE, {total, Total + Excess}),
    %% txns_randomized as Core rebuilds it by pushing every entry back
    %% (LoadMempool): capacity is the smallest power of two that holds them.
    Count = ets:info(?MEMPOOL_TXS, size),
    ets:insert(?MEMPOOL_USAGE, [{trsize, Count}, {trcap, pow2_ceil(Count)}]),
    ok.

pow2_ceil(0) -> 0;
pow2_ceil(N) -> pow2_ceil(N, 1).
pow2_ceil(N, P) when P >= N -> P;
pow2_ceil(N, P) -> pow2_ceil(N, P * 2).

%% @doc Bytes one transaction adds to Core's CTxMemPool::DynamicMemoryUsage()
%% (txmempool.cpp:778) on x86_64 / glibc, which is where -maxmempool is
%% enforced:
%%   MallocUsage(sizeof(CTxMemPoolEntry) + 9 pointers)   mapTx node     224
%% + RecursiveDynamicUsage(CTransactionRef)              cachedInnerUsage
%% + one indirectmap node per input                      mapNextTx      64 each
%% + the txgraph's cost of a singleton cluster            m_txgraph      216
%% Struct sizes are those of Core v31 (sizeof CTransaction 128, CTxIn 112,
%% CTxOut 48, CTxMemPoolEntry 136, shared_ptr control block 24, CScript
%% inline capacity 36). The txgraph term is a singleton cluster's cost
%% (SingletonClusterImpl + its m_clusters slot + TxGraphImpl::Entry + chunk
%% index node, txgraph_cluster_usage(1, 1)), measured against Core v31.1
%% getmempoolinfo.usage (single 1-in/1-out, 1-in P2WSH and 2-in/2-out pools
%% match it exactly). A tx in a multi-tx cluster costs Core a different
%% amount; that difference is tracked per cluster (cluster_store/2).
%% txns_randomized is pool-level and added by dynamic_memory_usage/0;
%% mapDeltas is not counted.
-spec entry_dynamic_usage(#transaction{}) -> non_neg_integer().
entry_dynamic_usage(#transaction{inputs = Ins, outputs = Outs}) ->
    NIn = length(Ins),
    NOut = length(Outs),
    TxRef = malloc_usage(128) + malloc_usage(24),
    Vecs = malloc_usage(NIn * 112) + malloc_usage(NOut * 48),
    InUsage = lists:foldl(fun(#tx_in{script_sig = Sig, witness = W}, Acc) ->
                                  Acc + script_usage(Sig) + witness_usage(W)
                          end, 0, Ins),
    OutUsage = lists:foldl(fun(#tx_out{script_pubkey = Spk}, Acc) ->
                                   Acc + script_usage(Spk)
                           end, 0, Outs),
    malloc_usage(136 + 9 * 8) + TxRef + Vecs + InUsage + OutUsage
        + NIn * malloc_usage(48) + txgraph_cluster_usage(1, 1).

%%% -------------------------------------------------------------------
%%% TxGraph cluster memory (Core TxGraphImpl::GetMainMemoryUsage)
%%% -------------------------------------------------------------------
%%% entry_dynamic_usage/1 charges every tx the TxGraph cost of a singleton
%%% cluster. Core's m_txgraph->GetMainMemoryUsage() (txgraph.cpp:3535) is
%%%   sum of Cluster::TotalMemoryUsage() over the main clusters
%%% + sizeof(TxGraphImpl::Entry) per transaction
%%% + memusage::DynamicUsage(m_main_chunkindex), one std::set node per chunk,
%%% so a tx in a multi-tx cluster costs a different amount. The difference,
%%% txgraph_cluster_usage(N, Chunks) - N * txgraph_cluster_usage(1, 1), is
%%% kept per cluster in ?MEMPOOL_USAGE under {txgraph_excess, ClusterId} and
%%% folded into the `total' counter whenever a cluster is stored or dropped.

%% sizeof(TxGraphImpl::Entry) (txgraph.cpp:602): Ref* 8, ChunkIndex::iterator
%% 8, Locator[2] 2 * 16, FeePerWeight 16, int32 + 2 * uint32 12 -> 76, 80
%% aligned. Counted as sizeof (not MallocUsage): m_entries is one vector.
-define(TXGRAPH_ENTRY, 80).
%% m_main_chunkindex is std::set<ChunkData>; ChunkData (txgraph.cpp:468) is
%% GraphIndex + LinearizationIndex = 8, a stl_tree_node adds 32 (memusage.h).
-define(TXGRAPH_CHUNK_NODE, 32 + 8).
%% The ClusterSet::m_clusters slot, sizeof(std::unique_ptr<Cluster>).
-define(TXGRAPH_CLUSTER_SLOT, 8).
%% sizeof(SingletonClusterImpl) (txgraph.cpp:311): Cluster base (vptr 8,
%% QualityLevel 4, ClusterSetIndex 4, m_sequence 8 = 24) + FeePerWeight 16 +
%% GraphIndex 4 = 44, padded to 48 (8-byte alignment: vptr, uint64, int64).
-define(TXGRAPH_SINGLETON_IMPL, 48).
%% sizeof(GenericClusterImpl) (txgraph.cpp:252): Cluster base 24 +
%% DepGraph<BitSet<64>> (entries vector 24 + m_used 8) + m_mapping 24 +
%% m_linearization 24 -> 104.
-define(TXGRAPH_GENERIC_IMPL, 104).
%% Element sizes: GraphIndex / DepGraphIndex are uint32; DepGraph::Entry is
%% FeeFrac 16 + ancestors 8 + descendants 8 (cluster_linearize.h:33).
-define(TXGRAPH_INDEX_ELEM, 4).
-define(TXGRAPH_DEPGRAPH_ELEM, 32).

%% @doc Bytes Core's TxGraph holds for one main cluster of N transactions
%% whose linearization has Chunks chunks: the Cluster object, its m_clusters
%% slot, its N Entry objects and its chunk index nodes.
%%
%% A cluster of two or more is a GenericClusterImpl (GenericClusterImpl::
%% TotalMemoryUsage, txgraph.cpp:915). Its three vectors have capacity N:
%% every path that builds or shrinks one ends in Compact(), which is
%% shrink_to_fit on all three (Merge txgraph.cpp:2110, Split :1503,
%% ApplyRemovals :1295), CopyToStaging copy-assigns them (capacity = size)
%% and Relinearize moves in a vector Linearize() reserved to exactly N
%% (cluster_linearize.h:1469). Measured against Core v31.1
%% getmempoolinfo.usage: 2-tx clusters of 1 and 2 chunks, five 21-tx single-
%% chunk clusters (rbf/clusters) and 64-tx clusters of 19 and 30 chunks
%% (seed_warden_e, warden_e).
-spec txgraph_cluster_usage(pos_integer(), non_neg_integer()) -> non_neg_integer().
txgraph_cluster_usage(1, _Chunks) ->
    %% SingletonClusterImpl::TotalMemoryUsage (txgraph.cpp:927): one chunk.
    malloc_usage(?TXGRAPH_SINGLETON_IMPL) + ?TXGRAPH_CLUSTER_SLOT
        + ?TXGRAPH_ENTRY + malloc_usage(?TXGRAPH_CHUNK_NODE);
txgraph_cluster_usage(N, Chunks) when N > 1 ->
    malloc_usage(?TXGRAPH_GENERIC_IMPL) + ?TXGRAPH_CLUSTER_SLOT
        + 2 * malloc_usage(?TXGRAPH_INDEX_ELEM * N)   %% m_mapping, m_linearization
        + malloc_usage(?TXGRAPH_DEPGRAPH_ELEM * N)    %% m_depgraph.entries
        + N * ?TXGRAPH_ENTRY
        + Chunks * malloc_usage(?TXGRAPH_CHUNK_NODE).

%% Store / drop a cluster record, keeping the TxGraph usage term and the
%% secondary member / feerate ETS indexes in step.
%% Every production write to ?MEMPOOL_CLUSTERS goes through these two; tests
%% that recreate or populate ?MEMPOOL_CLUSTERS directly self-sync on demand via
%% ensure_cluster_indexes/0.
cluster_store(ClusterId,
              #cluster_data{txids = Txids, fee_rate = FeeRate} = ClusterData) ->
    ClustersTabId = ets:info(?MEMPOOL_CLUSTERS, id),
    PrevSize = ets:info(?MEMPOOL_CLUSTERS, size),
    OldEntry = ets:lookup(?MEMPOOL_CLUSTERS, ClusterId),
    ets:insert(?MEMPOOL_CLUSTERS, {ClusterId, ClusterData}),
    case ClustersTabId of
        undefined ->
            ok;
        _ ->
            ensure_cluster_index_tables(),
            SyncedId = case ets:lookup(?MEMPOOL_TX_CLUSTER, '$clusters_tab_id') of
                [{'$clusters_tab_id', Id}] -> Id;
                _ -> undefined
            end,
            case SyncedId =:= ClustersTabId of
                true ->
                    case OldEntry of
                        [{_, #cluster_data{txids = OldTxids,
                                           fee_rate = OldRate}}] ->
                            ets:delete(?MEMPOOL_CLUSTERS_BY_FEE,
                                       {OldRate, ClusterId}),
                            lists:foreach(
                                fun(OldT) ->
                                    case lists:member(OldT, Txids) of
                                        true ->
                                            ok;
                                        false ->
                                            case ets:lookup(?MEMPOOL_TX_CLUSTER,
                                                            OldT) of
                                                [{OldT, ClusterId}] ->
                                                    ets:delete(?MEMPOOL_TX_CLUSTER,
                                                               OldT);
                                                _ ->
                                                    ok
                                            end
                                    end
                                end,
                                OldTxids);
                        [] ->
                            ok
                    end,
                    ets:insert(?MEMPOOL_CLUSTERS_BY_FEE,
                               {{FeeRate, ClusterId}, true}),
                    case Txids of
                        [] -> ok;
                        _ ->
                            ets:insert(?MEMPOOL_TX_CLUSTER,
                                       [{T, ClusterId} || T <- Txids])
                    end;
                false when PrevSize =:= 0 ->
                    ets:delete_all_objects(?MEMPOOL_TX_CLUSTER),
                    ets:delete_all_objects(?MEMPOOL_CLUSTERS_BY_FEE),
                    ets:insert(?MEMPOOL_TX_CLUSTER,
                               {'$clusters_tab_id', ClustersTabId}),
                    ets:insert(?MEMPOOL_CLUSTERS_BY_FEE,
                               {{FeeRate, ClusterId}, true}),
                    case Txids of
                        [] -> ok;
                        _ ->
                            ets:insert(?MEMPOOL_TX_CLUSTER,
                                       [{T, ClusterId} || T <- Txids])
                    end;
                false ->
                    ok
            end
    end,
    set_txgraph_excess(ClusterId, txgraph_excess(Txids)).

cluster_drop(ClusterId) ->
    OldEntry = case ets:info(?MEMPOOL_CLUSTERS) of
        undefined -> [];
        _ -> ets:lookup(?MEMPOOL_CLUSTERS, ClusterId)
    end,
    ets:delete(?MEMPOOL_CLUSTERS, ClusterId),
    case OldEntry of
        [{_, #cluster_data{txids = OldTxids, fee_rate = OldRate}}] ->
            case ets:info(?MEMPOOL_CLUSTERS_BY_FEE) of
                undefined -> ok;
                _ -> ets:delete(?MEMPOOL_CLUSTERS_BY_FEE, {OldRate, ClusterId})
            end,
            case ets:info(?MEMPOOL_TX_CLUSTER) of
                undefined ->
                    ok;
                _ ->
                    lists:foreach(
                        fun(T) ->
                            case ets:lookup(?MEMPOOL_TX_CLUSTER, T) of
                                [{T, ClusterId}] ->
                                    ets:delete(?MEMPOOL_TX_CLUSTER, T);
                                _ ->
                                    ok
                            end
                        end,
                        OldTxids)
            end;
        [] ->
            ok
    end,
    set_txgraph_excess(ClusterId, 0).

ensure_cluster_index_tables() ->
    ensure_table(?MEMPOOL_TX_CLUSTER, [set, public, named_table,
                                       {read_concurrency, true}]),
    ensure_table(?MEMPOOL_CLUSTERS_BY_FEE, [ordered_set, public, named_table]),
    ok.

ensure_cluster_indexes() ->
    case ets:info(?MEMPOOL_CLUSTERS, id) of
        undefined ->
            ok;
        ClustersTabId ->
            ensure_cluster_index_tables(),
            ClustersSize = ets:info(?MEMPOOL_CLUSTERS, size),
            ByFeeSize = ets:info(?MEMPOOL_CLUSTERS_BY_FEE, size),
            SyncedId = case ets:lookup(?MEMPOOL_TX_CLUSTER, '$clusters_tab_id') of
                [{'$clusters_tab_id', Id}] -> Id;
                _ -> undefined
            end,
            case SyncedId =:= ClustersTabId andalso ByFeeSize =:= ClustersSize of
                true -> ok;
                false -> rebuild_cluster_indexes()
            end
    end.

rebuild_cluster_indexes() ->
    case ets:info(?MEMPOOL_CLUSTERS, id) of
        undefined ->
            ok;
        ClustersTabId ->
            ensure_cluster_index_tables(),
            ets:delete_all_objects(?MEMPOOL_TX_CLUSTER),
            ets:delete_all_objects(?MEMPOOL_CLUSTERS_BY_FEE),
            ets:insert(?MEMPOOL_TX_CLUSTER, {'$clusters_tab_id', ClustersTabId}),
            ets:foldl(
                fun({ClusterId, #cluster_data{txids = Txids, fee_rate = FeeRate}},
                    ok) ->
                    ets:insert(?MEMPOOL_CLUSTERS_BY_FEE,
                               {{FeeRate, ClusterId}, true}),
                    case Txids of
                        [] -> ok;
                        _ ->
                            ets:insert(?MEMPOOL_TX_CLUSTER,
                                       [{T, ClusterId} || T <- Txids]),
                            ok
                    end
                end,
                ok,
                ?MEMPOOL_CLUSTERS),
            ok
    end.

set_txgraph_excess(ClusterId, New) ->
    Key = {txgraph_excess, ClusterId},
    Old = usage_counter(Key),
    case New of
        0 -> catch ets:delete(?MEMPOOL_USAGE, Key);
        _ -> catch ets:insert(?MEMPOOL_USAGE, {Key, New})
    end,
    bump_dynamic_usage(New - Old).

%% Core's cost of the cluster minus what entry_dynamic_usage/1 already
%% charged its members (a singleton cluster's cost each).
txgraph_excess(Txids) when length(Txids) < 2 ->
    0;
txgraph_excess(Txids) ->
    case txgraph_nodes(Txids) of
        Nodes when length(Nodes) < 2 ->
            0;
        Nodes ->
            N = length(Nodes),
            txgraph_cluster_usage(N, txgraph_chunk_count(Nodes))
                - N * txgraph_cluster_usage(1, 1)
    end.

%% The cluster as Core's TxGraph sees it: per tx the modified fee (signed,
%% Core SetTransactionFee(GetModifiedFee)) and the sigop-adjusted weight
%% (txmempool.cpp:1017), and its parents inside the cluster.
txgraph_nodes(Txids) ->
    InCluster = sets:from_list(Txids, [{version, 2}]),
    lists:filtermap(
      fun(Txid) ->
          case ets:lookup(?MEMPOOL_TXS, Txid) of
              [{Txid, #mempool_entry{tx = Tx} = E}] ->
                  Parents = lists:usort(
                              [H || #tx_in{prev_out = #outpoint{hash = H}}
                                        <- Tx#transaction.inputs,
                                    sets:is_element(H, InCluster)]),
                  {true, {Txid, modified_fee_signed_of_entry(E),
                          txgraph_weight(E), Parents}};
              [] ->
                  false
          end
      end, Txids).

txgraph_weight(#mempool_entry{adj_weight = W}) when is_integer(W), W > 0 -> W;
txgraph_weight(#mempool_entry{weight = W}) when is_integer(W), W > 0 -> W;
txgraph_weight(#mempool_entry{vsize = V}) when is_integer(V), V > 0 -> 4 * V;
txgraph_weight(_) -> 1.

%% @doc The number of chunks in Core's linearization of a cluster, given as
%% [{Id, Fee, Size, ParentIds}] (ParentIds outside the list are ignored).
%%
%% Core keeps clusters optimally linearized with minimal chunks: Linearize
%% runs the spanning-forest search to optimality and then MinimizeStep until
%% no chunk splits into an equal-feerate topological prefix and rest
%% (cluster_linearize.h:1829), and ChunkLinearization only merges a chunk
%% into its predecessor when its feerate is strictly higher. So the first
%% chunks are the minimal pieces of the highest-feerate closed set (a set
%% holding every in-cluster parent of its members), then the same for what is
%% left, and so on. Each peel finds that feerate exactly (Dinkelbach steps,
%% each a max-weight closure solved as a min cut) and counts the minimal
%% pieces as the strongly connected components of the final residual graph
%% restricted to the maximal optimal closure (Picard-Queyranne: the min cuts
%% are the residual closures, and a maximal chain of them adds one SCC at a
%% time).
%%
%% This is the OPTIMAL result. Core's linearization work is cost-bounded, so
%% a cluster too large to finish in budget can sit at QualityLevel
%% ACCEPTABLE (txgraph.cpp:52) with a different chunking until it is
%% relinearized. Every calibrated shape (up to 64 txs) is optimal in Core.
-spec txgraph_chunk_count([{term(), integer(), pos_integer(), [term()]}]) -> non_neg_integer().
txgraph_chunk_count(Nodes) ->
    Ids = [Id || {Id, _, _, _} <- Nodes],
    Index = maps:from_list(lists:zip(Ids, lists:seq(1, length(Ids)))),
    Info = maps:from_list(
             [{maps:get(Id, Index),
               {Fee, max(1, Size),
                lists:usort([maps:get(P, Index) || P <- Ps, maps:is_key(P, Index)])}}
              || {Id, Fee, Size, Ps} <- Nodes]),
    chunk_peel(lists:seq(1, length(Ids)), Info, 0).

chunk_peel([], _Info, Count) ->
    Count;
chunk_peel(Rem, Info, Count) ->
    RemSet = sets:from_list(Rem, [{version, 2}]),
    {F0, S0} = best_ancestor_feerate(Rem, RemSet, Info),
    {Best, Pieces} = chunk_dinkelbach(Rem, RemSet, Info, F0, S0),
    chunk_peel([I || I <- Rem, not sets:is_element(I, Best)], Info, Count + Pieces).

%% A first lower bound for the best feerate: the best ancestor set.
best_ancestor_feerate(Rem, RemSet, Info) ->
    lists:foldl(
      fun(I, {BF, BS} = Best) ->
          {F, S} = set_feerate(closure([I], RemSet, Info, sets:new([{version, 2}])), Info),
          case BS =:= 0 orelse F * BS > BF * S of
              true -> {F, S};
              false -> Best
          end
      end, {0, 0}, Rem).

closure([], _RemSet, _Info, Acc) ->
    sets:to_list(Acc);
closure([I | Rest], RemSet, Info, Acc) ->
    case sets:is_element(I, Acc) of
        true ->
            closure(Rest, RemSet, Info, Acc);
        false ->
            {_, _, Ps} = maps:get(I, Info),
            closure([P || P <- Ps, sets:is_element(P, RemSet)] ++ Rest,
                    RemSet, Info, sets:add_element(I, Acc))
    end.

set_feerate(Members, Info) ->
    lists:foldl(fun(I, {F, S}) ->
                        {Fee, Size, _} = maps:get(I, Info),
                        {F + Fee, S + Size}
                end, {0, 0}, Members).

%% Max-weight closure at feerate F/S: weight(i) = fee(i) * S - size(i) * F.
%% Source 0, sink N+1; a source edge for positive weight, a sink edge for
%% negative, and an unbounded edge from each tx to each remaining parent.
chunk_dinkelbach(Rem, RemSet, Info, F, S) ->
    Sink = maps:size(Info) + 1,
    W = maps:from_list([begin
                            {Fee, Size, _} = maps:get(I, Info),
                            {I, Fee * S - Size * F}
                        end || I <- Rem]),
    Inf = 1 + lists:sum([abs(X) || X <- maps:values(W)]),
    Edges = lists:flatmap(
              fun(I) ->
                  {_, _, Ps} = maps:get(I, Info),
                  Wi = maps:get(I, W),
                  Term = if Wi > 0 -> [{0, I, Wi}];
                            Wi < 0 -> [{I, Sink, -Wi}];
                            true -> []
                         end,
                  Term ++ [{I, P, Inf} || P <- Ps, sets:is_element(P, RemSet)]
              end, Rem),
    {Res, Adj} = flow_graph(Edges),
    Res2 = max_flow(Res, Adj, 0, Sink),
    SourceSide = [I || I <- reach_from(0, Res2, Adj), I =/= 0],
    case lists:sum([maps:get(I, W) || I <- SourceSide]) > 0 of
        true ->
            %% A closed set beats F/S: its feerate is the next bound.
            {F2, S2} = set_feerate(SourceSide, Info),
            chunk_dinkelbach(Rem, RemSet, Info, F2, S2);
        false ->
            ToSink = sets:from_list(reach_to(Sink, Res2, Adj), [{version, 2}]),
            Best = [I || I <- Rem, not sets:is_element(I, ToSink)],
            BestSet = sets:from_list(Best, [{version, 2}]),
            {BestSet, scc_count(Best, BestSet, Res2, Adj)}
    end.

flow_graph(Edges) ->
    lists:foldl(
      fun({U, V, C}, {Res, Adj}) ->
              Res1 = maps:update_with({U, V}, fun(X) -> X + C end, C, Res),
              Res2 = maps:update_with({V, U}, fun(X) -> X end, 0, Res1),
              Adj1 = maps:update_with(U, fun(L) -> [V | L] end, [V], Adj),
              {Res2, maps:update_with(V, fun(L) -> [U | L] end, [U], Adj1)}
      end, {#{}, #{}}, Edges).

%% Edmonds-Karp.
max_flow(Res, Adj, Src, Sink) ->
    case bfs_path(Res, Adj, Src, Sink) of
        none ->
            Res;
        Path ->
            Bottleneck = lists:min([maps:get(E, Res) || E <- Path]),
            Res2 = lists:foldl(
                     fun({U, V} = E, R) ->
                             R1 = maps:update(E, maps:get(E, R) - Bottleneck, R),
                             maps:update({V, U}, maps:get({V, U}, R1) + Bottleneck, R1)
                     end, Res, Path),
            max_flow(Res2, Adj, Src, Sink)
    end.

bfs_path(Res, Adj, Src, Sink) ->
    bfs_path(queue:from_list([Src]), #{Src => root}, Res, Adj, Sink).

bfs_path(Q, Prev, Res, Adj, Sink) ->
    case queue:out(Q) of
        {empty, _} ->
            none;
        {{value, U}, Q2} ->
            {Q3, Prev2} = lists:foldl(
                            fun(V, {QA, PA}) ->
                                    case not maps:is_key(V, PA)
                                         andalso maps:get({U, V}, Res) > 0 of
                                        true -> {queue:in(V, QA), PA#{V => U}};
                                        false -> {QA, PA}
                                    end
                            end, {Q2, Prev}, maps:get(U, Adj, [])),
            case maps:is_key(Sink, Prev2) of
                true -> path_edges(Sink, Prev2, []);
                false -> bfs_path(Q3, Prev2, Res, Adj, Sink)
            end
    end.

path_edges(V, Prev, Acc) ->
    case maps:get(V, Prev) of
        root -> Acc;
        U -> path_edges(U, Prev, [{U, V} | Acc])
    end.

%% Nodes reachable from Src along residual edges.
reach_from(Src, Res, Adj) ->
    walk([Src], fun(U, V) -> maps:get({U, V}, Res) > 0 end, Adj,
         sets:from_list([Src], [{version, 2}])).

%% Nodes that reach Dst along residual edges.
reach_to(Dst, Res, Adj) ->
    walk([Dst], fun(V, U) -> maps:get({U, V}, Res) > 0 end, Adj,
         sets:from_list([Dst], [{version, 2}])).

walk([], _Edge, _Adj, Seen) ->
    sets:to_list(Seen);
walk([U | Rest], Edge, Adj, Seen) ->
    Next = [V || V <- maps:get(U, Adj, []), not sets:is_element(V, Seen), Edge(U, V)],
    walk(lists:usort(Next) ++ Rest, Edge, Adj,
         lists:foldl(fun sets:add_element/2, Seen, Next)).

%% Strongly connected components of the residual graph restricted to Nodes.
scc_count(Nodes, NodeSet, Res, Adj) ->
    Within = fun(U, V) -> sets:is_element(V, NodeSet) andalso maps:get({U, V}, Res) > 0 end,
    Back = fun(V, U) -> sets:is_element(U, NodeSet) andalso maps:get({U, V}, Res) > 0 end,
    {Count, _} = lists:foldl(
                   fun(U, {C, Done}) ->
                           case sets:is_element(U, Done) of
                               true ->
                                   {C, Done};
                               false ->
                                   One = fun(E) -> sets:from_list(
                                                     walk([U], E, Adj,
                                                          sets:from_list([U], [{version, 2}])),
                                                     [{version, 2}]) end,
                                   Comp = sets:intersection(One(Within), One(Back)),
                                   {C + 1, sets:union(Done, Comp)}
                           end
                   end, {0, sets:new([{version, 2}])}, Nodes),
    Count.

%% CScript is prevector<36>: no heap allocation up to 36 bytes.
script_usage(Script) when is_binary(Script), byte_size(Script) > 36 ->
    malloc_usage(byte_size(Script));
script_usage(_) ->
    0.

%% CScriptWitness::stack is std::vector<std::vector<unsigned char>>.
witness_usage(Items) when is_list(Items) ->
    lists:foldl(fun(Item, Acc) -> Acc + malloc_usage(byte_size(Item)) end,
                malloc_usage(length(Items) * 24), Items);
witness_usage(_) ->
    0.

%% memusage::MallocUsage on a 64-bit glibc target (memusage.h).
malloc_usage(0) -> 0;
malloc_usage(N) -> ((N + 31) bsr 4) bsl 4.

short_hex(<<H:4/binary, _/binary>>) ->
    beamchain_serialize:hex_encode(H);
short_hex(Other) ->
    beamchain_serialize:hex_encode(Other).

-ifdef(TEST).
test_insert_entry(Entry) -> insert_entry(Entry).
test_remove_entry(Txid) -> remove_entry(Txid).
-endif.
