-module(beamchain_db).
-behaviour(gen_server).

-include("beamchain.hrl").
-include_lib("kernel/include/file.hrl").

%% Dialyzer suppressions for false positives:
%% init/1: dialyzer cannot prove all called functions return (rocksdb APIs
%%   returning error tuples trigger defensive patterns, making init look like
%%   it has no local return due to cascaded analysis).
%% handle_call/3, handle_cast/2: do_prune_step's {error,_} branches are
%%   defensive (a failed RocksDB write).
-dialyzer({nowarn_function, [init/1, handle_call/3, handle_cast/2]}).

%% API
-export([start_link/0, stop/0]).

%% Block storage
-export([store_block/2, get_block/1, get_block_by_height/1,
         get_block_by_height/2, has_block/1]).

%% Flat file block storage
-export([write_block/2, read_block/1, get_block_file_info/0]).

%% UTXO set
-export([get_utxo/2, store_utxo/3, spend_utxo/2, has_utxo/2]).
-export([clear_chainstate_cf/0]).
-export([fold_utxos/2, fold_utxos/3]).
-export([utxo_snapshot/0, release_utxo_snapshot/1, cumulative_tx_count_at/2]).
-export([scrub_unspendable/0]).

%% Block index
-export([store_block_index/5, store_block_index/6, get_block_index/1, get_block_index/2,
         get_block_index_by_hash/1]).
-export([update_block_status/2, raise_block_status/3, raised_status/3,
         get_all_block_indexes/0]).
-export([fold_height_slots_from/3]).

%% Side-branch (off-active-chain) block index, hash-keyed.
%% Active-chain block_index is keyed by HEIGHT and so structurally cannot
%% hold two blocks at the same height — so a side-branch's block-index
%% entry has nowhere to live in cf_block_idx. We store side-branch
%% entries in the meta CF under prefix "sbidx:<hash>" with a value
%% format that prepends Height to the existing block-index encoding
%% (Height|Hash|HeaderBin|CWLen|Chainwork|Status|NTx). When a side-branch
%% block is reorg-promoted to the active chain, the entry is removed
%% from the side-branch index (the active block_index entry takes
%% over). Counterpart to Core's BlockManager::AcceptBlock which
%% writes pindexNew->nChainWork unconditionally for every accepted
%% block, regardless of whether it's on the active chain.
-export([store_side_branch_index/2, get_side_branch_index/1,
         delete_side_branch_index/1, get_all_side_branch_indexes/0]).

%% Block status constants (Bitcoin Core compatible)
%% These correspond to bits in the nStatus field of CBlockIndex.
-define(BLOCK_VALID_HEADER, 1).         %% Parsed, version ok, hash satisfies claimed PoW
-define(BLOCK_VALID_TREE, 2).           %% Valid header, parent is known
-define(BLOCK_VALID_TRANSACTIONS, 3).   %% All txs loaded and parseable
-define(BLOCK_VALID_CHAIN, 4).          %% All txs valid for this block and all parents
-define(BLOCK_VALID_SCRIPTS, 5).        %% All script/signature verification passed
-define(BLOCK_HAVE_DATA, 8).            %% Block data stored in blk*.dat
-define(BLOCK_HAVE_UNDO, 16).           %% Block undo data available
-define(BLOCK_FAILED_VALID, 32).        %% Block or ancestor failed validation
-define(BLOCK_FAILED_CHILD, 64).        %% Descends from a failed block (unused in Core)

-export_type([block_status/0]).
-type block_status() :: non_neg_integer().

%% Chain tip (fully validated blocks)
-export([get_chain_tip/0, set_chain_tip/2]).

%% Header tip (headers-only sync progress)
-export([get_header_tip/0, set_header_tip/2]).

%% Transaction index
-export([store_tx_index/4, get_tx_location/1]).
-export([txindex_status/0]).
-export([first_utxo_of_txid/2]).

%% Undo data
-export([store_undo/2, get_undo/1, delete_undo/1]).

%% Batch writes
-export([write_batch/1]).

%% Direct write (bypasses gen_server for performance-critical paths)
-export([direct_write_batch/1]).
-export([direct_store_undo/2]).
-export([direct_atomic_connect_writes/5]).
-export([read_height_slots/2, restore_height_slots/1]).

%% Atomic block connect (block + index + tx_index in single WriteBatch)
-export([atomic_connect_writes/5]).

%% Generic metadata and stats
-export([get_meta/1, put_meta/2, get_db_stats/0]).
-export([coins_db_cache_bytes/0, set_coins_db_cache_bytes/1]).
-export([db_cf_options/2, db_bloom_bits/0]).

%% Pruning
-export([prune_block_files/0, prune_block_files_manual/1,
         is_block_pruned/1, trigger_pruning/1]).
-export([get_prune_state/0, history_floor/1, holds_full_history/0]).
%% Pure prune planner, exported for tests.
-export([plan_prune/6]).
-ifdef(TEST).
%% -prune=N has a 550 MiB floor; tests shrink the target of the running
%% server instead of writing 550 MiB.
-export([test_set_prune_target/1]).
-endif.
%% Exported for cross-module testing of the prune file-eligibility
%% calculation (CORE-PARITY-AUDIT/_pruning-cross-impl-audit-2026-05-05.md
%% Bug 1).
-export([find_max_height_in_file/1]).

%% Block height/time indexes
-export([get_hash_by_height/1, get_blocks_in_time_range/2]).
-export([store_block_stats/2, get_block_stats/1]).
-export([get_cumulative_tx_count/1, store_cumulative_tx_count/2]).
-export([index_block/3, unindex_block/2]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

-define(SERVER, ?MODULE).

%% Column family names
-define(CF_DEFAULT, "default").
-define(CF_BLOCKS, "blocks").
-define(CF_BLOCK_INDEX, "block_index").
-define(CF_CHAINSTATE, "chainstate").
-define(CF_TX_INDEX, "tx_index").
-define(CF_META, "meta").
-define(CF_UNDO, "undo").

%% Flat file constants
-define(MAX_BLOCKFILE_SIZE, 134217728).  %% 128 MB
-define(BLOCK_INDEX_ETS, beamchain_block_index).

%% Coins-DB (on-disk chainstate) block-cache budget. This is the shared
%% RocksDB LRU block cache handed to every column family in init/1 — the
%% equivalent of Bitcoin Core's Chainstate::m_coinsdb_cache_size_bytes
%% (the LevelDB/CCoinsViewDB read cache). 256 MiB. Surfaced read-only via
%% coins_db_cache_bytes/0 for the getchainstates RPC.
-define(COINS_DB_CACHE_BYTES, 256 * 1024 * 1024).

%% Block index ETS tables
-define(HEIGHT_TO_HASH_ETS, beamchain_height_to_hash).
-define(TIME_INDEX_ETS, beamchain_time_index).
-define(BLOCK_STATS_ETS, beamchain_block_stats).

%% Pruning constants
-define(MIN_PRUNE_TARGET_MB, 550).  %% Minimum disk usage in MB
-define(REORG_SAFETY_BLOCKS, 288).  %% Keep at least 2 days of blocks
%% Core MIN_BLOCKS_TO_KEEP (validation.h) is the same 288.
%% Core FindFilesToPrune leaves BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE
%% (16 MiB + 1 MiB) of headroom under the target.
-define(PRUNE_BUFFER_BYTES, (16 * 1024 * 1024 + 1024 * 1024)).
%% Heights examined per prune step. A step runs inside this gen_server, so
%% it is bounded; the rest is re-queued behind other requests.
-define(PRUNE_STEP_HEIGHTS, 2000).
%% ...and at most this many bytes of bodies + undo, which the step reads
%% to size them (a mainnet block is ~1-4 MB, so 2000 heights alone could
%% mean gigabytes of reads in one call).
-define(PRUNE_STEP_BYTES, (64 * 1024 * 1024)).
-define(PRUNE_LAST_KEY, <<"prune_last_height">>).
%% Bytes deleted but not yet compacted away, persisted with every prune
%% batch so a restart resumes the compaction instead of counting dead
%% bytes as usage (which would prune further than the target asks).
-define(PRUNE_RECLAIM_KEY, <<"prune_reclaim_pending">>).
%% A compaction works in 2^12 key-range slices (see compact_slices/3).
-define(PRUNE_COMPACT_CHUNK_BITS, 12).
-define(PRUNE_COMPACT_CHUNKS, 4096).
%% Bytes of deletes that justify a compaction in automatic mode. A manual
%% prune compacts at the end of every walk.
-define(PRUNE_COMPACT_MIN_BYTES, (64 * 1024 * 1024)).


-record(state, {
    db_handle   :: rocksdb:db_handle() | undefined,
    cf_blocks   :: rocksdb:cf_handle() | undefined,
    cf_block_idx :: rocksdb:cf_handle() | undefined,
    cf_chainstate :: rocksdb:cf_handle() | undefined,
    cf_tx_index :: rocksdb:cf_handle() | undefined,
    cf_meta     :: rocksdb:cf_handle() | undefined,
    cf_undo     :: rocksdb:cf_handle() | undefined,
    %% Shared RocksDB block cache. The DB's table factories hold their own
    %% references; kept here so the handle visibly lives as long as the DB.
    block_cache :: term(),
    data_dir    :: string(),
    %% Flat file state
    blocks_dir  :: string() | undefined,
    current_file :: non_neg_integer(),
    current_pos  :: non_neg_integer(),
    write_fd    :: file:fd() | undefined,
    network_magic :: binary(),
    %% Pruning state
    prune_target :: non_neg_integer(),  %% Target disk usage in bytes (0 = disabled)
    prune_manual_mode :: boolean(),     %% true = -prune=1 (RPC-only)
    pruned_files :: sets:set(non_neg_integer()),  %% Legacy flat-file set (read_block_flat only)
    %% Body pruning. Block bodies live in CF_BLOCKS and undo data in
    %% CF_UNDO, both keyed by block hash; nothing writes blk/rev files.
    %% prune_last_height is the highest active-chain height whose body and
    %% undo have been deleted (0 = nothing pruned; genesis is never
    %% pruned). Persisted in meta ?PRUNE_LAST_KEY in the same WriteBatch
    %% as the deletes. Core: GetPruneHeight (rpc/blockchain.cpp).
    prune_last_height = 0 :: non_neg_integer(),
    %% Bytes deleted that a compaction has not yet reclaimed from disk.
    %% Subtracted from the measured SST size so deletes count at once,
    %% the way Core's nCurrentUsage drops when a blk/rev pair is unlinked.
    reclaim_pending = 0 :: non_neg_integer(),
    %% In-flight whole-CF compaction of CF_BLOCKS + CF_UNDO, if any.
    compactor = undefined :: undefined | {pid(), reference(), non_neg_integer()},
    file_info :: #{non_neg_integer() => #{size => non_neg_integer(),
                                           height_first => non_neg_integer(),
                                           height_last => non_neg_integer()}}
}).

%%% ===================================================================
%%% API
%%% ===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

stop() ->
    gen_server:stop(?SERVER).

%% @doc Store a block with its height
-spec store_block(#block{}, non_neg_integer()) -> ok | {error, term()}.
store_block(Block, Height) ->
    gen_server:call(?SERVER, {store_block, Block, Height}, 30000).

%% @doc Get a block by hash
-spec get_block(binary()) -> {ok, #block{}} | not_found.
get_block(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {get_block, Hash}, infinity).

%% @doc Get a block by height.
%%
%% Infinity timeout: a slow rocksdb read (the box often runs several
%% coverage slices) must not crash the caller. The live 2026-09-17
%% boot loop was `roll_forward_from_disk` dying on the 5 s default
%% (`{timeout,{gen_server,call,[beamchain_db,{get_block_by_height,_}]}}`
%% in chainstate init). Core's ReplayBlocks / LoadBlockIndex reads are
%% unbounded. Use get_block_by_height/2 only when a caller has a real
%% deadline (RPC).
-spec get_block_by_height(non_neg_integer()) -> {ok, #block{}} | not_found.
get_block_by_height(Height) ->
    get_block_by_height(Height, infinity).

-spec get_block_by_height(non_neg_integer(), timeout()) ->
    {ok, #block{}} | not_found.
get_block_by_height(Height, Timeout) ->
    gen_server:call(?SERVER, {get_block_by_height, Height}, Timeout).

%% @doc Check if a block exists
-spec has_block(binary()) -> boolean().
has_block(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {has_block, Hash}, infinity).

%% @doc Get a UTXO by outpoint.
%% Uses direct RocksDB read (bypasses gen_server for lower latency).
-spec get_utxo(binary(), non_neg_integer()) -> {ok, #utxo{}} | not_found.
get_utxo(Txid, Vout) when byte_size(Txid) =:= 32 ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_chainstate),
    Key = encode_outpoint(Txid, Vout),
    case rocksdb:get(Db, CF, Key, []) of
        {ok, Bin} -> {ok, decode_utxo(Bin)};
        not_found -> not_found
    end.

%% @doc First on-disk UTXO of Txid (lowest vout) whose vout passes Keep,
%% via one prefix seek on the chainstate CF (keys are Txid||Vout:32/big).
%% Direct read through the persistent_term handle — no gen_server hop.
-spec first_utxo_of_txid(binary(), fun((non_neg_integer()) -> boolean())) ->
    {ok, #utxo{}} | not_found.
first_utxo_of_txid(Txid, Keep) when byte_size(Txid) =:= 32 ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_chainstate),
    {ok, It} = rocksdb:iterator(Db, CF, []),
    try first_utxo_of_txid(rocksdb:iterator_move(It, {seek, <<Txid/binary, 0:32>>}),
                           It, Txid, Keep)
    after
        rocksdb:iterator_close(It)
    end.

first_utxo_of_txid({ok, <<T:32/binary, Vout:32/big>>, Bin}, It, Txid, Keep)
  when T =:= Txid ->
    case Keep(Vout) of
        true -> {ok, decode_utxo(Bin)};
        false -> first_utxo_of_txid(rocksdb:iterator_move(It, next), It, Txid, Keep)
    end;
first_utxo_of_txid(_, _It, _Txid, _Keep) ->
    not_found.

%% @doc Store a UTXO
-spec store_utxo(binary(), non_neg_integer(), #utxo{}) -> ok.
store_utxo(Txid, Vout, Utxo) when byte_size(Txid) =:= 32 ->
    gen_server:call(?SERVER, {store_utxo, Txid, Vout, Utxo}, infinity).

%% @doc Spend (remove) a UTXO, returns the spent UTXO for undo data
-spec spend_utxo(binary(), non_neg_integer()) -> {ok, #utxo{}} | not_found.
spend_utxo(Txid, Vout) when byte_size(Txid) =:= 32 ->
    gen_server:call(?SERVER, {spend_utxo, Txid, Vout}, infinity).

%% @doc Check if a UTXO exists.
%% Uses direct RocksDB read (bypasses gen_server for lower latency).
-spec has_utxo(binary(), non_neg_integer()) -> boolean().
has_utxo(Txid, Vout) when byte_size(Txid) =:= 32 ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_chainstate),
    Key = encode_outpoint(Txid, Vout),
    case rocksdb:get(Db, CF, Key, []) of
        {ok, _} -> true;
        not_found -> false
    end.

%% @doc Fold over every UTXO persisted in the chainstate column family.
%%
%% Mirrors the cursor walk in
%% bitcoin-core/src/kernel/coinstats.cpp ComputeUTXOStats — Core builds
%% its `dumptxoutset` body and the HASH_SERIALIZED commitment by
%% walking `view->Cursor()` over the full chainstate, which is the same
%% on-disk store this CF backs.
%%
%% The dump path also calls beamchain_chainstate:flush/0 first to ensure
%% every in-memory ETS UTXO has been promoted to RocksDB; that flush
%% writes a HEAD_BLOCKS marker plus dirty puts and spent deletes in a
%% single WriteBatch (see beamchain_chainstate:do_flush/1), so by the
%% time this fold runs the CF is the authoritative UTXO set.
%%
%% Fun :: fun(({Txid :: binary(), Vout :: non_neg_integer(),
%%             Utxo :: #utxo{}}, Acc) -> Acc).
%% Returns the final accumulator (or {error, Reason} on iterator failure).
%%
%% Keys in the chainstate CF are encoded by encode_outpoint/2:
%% txid (32 bytes) || vout (4 big-endian). Values are encoded by
%% encode_utxo/1: value (8 LE) || height (4 LE) || coinbase flag (1) ||
%% scriptPubKey (rest).
-spec fold_utxos(fun(({binary(), non_neg_integer(), #utxo{}}, Acc) -> Acc),
                 Acc) -> Acc | {error, term()}.
fold_utxos(Fun, Acc0) when is_function(Fun, 2) ->
    fold_utxos(Fun, Acc0, []).

%% fold_utxos/3: ReadOpts is passed to the iterator, e.g. [{snapshot, Snap}]
%% from utxo_snapshot/0 so a whole-set walk sees ONE point-in-time view
%% (Core PrepareUTXOSnapshot's CCoinsViewCursor).
fold_utxos(Fun, Acc0, ReadOpts) when is_function(Fun, 2), is_list(ReadOpts) ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_chainstate),
    case rocksdb:iterator(Db, CF, ReadOpts) of
        {ok, Iter} ->
            try
                fold_utxos_loop(rocksdb:iterator_move(Iter, first), Iter,
                                Fun, Acc0)
            after
                _ = rocksdb:iterator_close(Iter)
            end;
        {error, _} = Err ->
            Err
    end.

fold_utxos_loop({error, invalid_iterator}, _Iter, _Fun, Acc) ->
    Acc;
fold_utxos_loop({error, iterator_closed}, _Iter, _Fun, Acc) ->
    Acc;
fold_utxos_loop({error, _Reason} = Err, _Iter, _Fun, _Acc) ->
    Err;
fold_utxos_loop({ok, <<Txid:32/binary, Vout:32/big>>, ValueBin}, Iter,
                Fun, Acc) ->
    Utxo = decode_utxo(ValueBin),
    Acc1 = Fun({Txid, Vout, Utxo}, Acc),
    fold_utxos_loop(rocksdb:iterator_move(Iter, next), Iter, Fun, Acc1);
fold_utxos_loop({ok, OtherKey, _ValueBin}, Iter, Fun, Acc) ->
    %% Defensive: chainstate keys are always 36 bytes, but if a stray
    %% entry slipped in (e.g. an older format), skip it loudly rather
    %% than crash the whole dump.
    logger:warning("beamchain_db: fold_utxos skipping non-outpoint key "
                   "(~B bytes)", [byte_size(OtherKey)]),
    fold_utxos_loop(rocksdb:iterator_move(Iter, next), Iter, Fun, Acc).

%% @doc Point-in-time RocksDB snapshot for dumptxoutset. Call only from
%% beamchain_chainstate:prepare_utxo_snapshot/0 (after a flush, under the
%% chainstate process) so the snapshot matches the tip it is labelled with.
-spec utxo_snapshot() -> {ok, term()} | {error, term()}.
utxo_snapshot() ->
    rocksdb:snapshot(persistent_term:get(beamchain_db_handle)).

-spec release_utxo_snapshot(term()) -> ok.
release_utxo_snapshot(Snap) ->
    _ = (catch rocksdb:release_snapshot(Snap)),
    _ = beamchain_fault:fire(utxo_snapshot_release, [Snap]),
    ok.

%% @doc Core CBlockIndex::m_chain_tx_count of the active block at Height,
%% read through ReadOpts (e.g. the dump's snapshot). undefined if absent.
-spec cumulative_tx_count_at(integer(), list()) -> non_neg_integer() | undefined.
cumulative_tx_count_at(Height, ReadOpts) ->
    Db = persistent_term:get(beamchain_db_handle),
    MetaCF = persistent_term:get(beamchain_cf_meta),
    Key = <<"cumtx:", (integer_to_binary(Height))/binary>>,
    case rocksdb:get(Db, MetaCF, Key, ReadOpts) of
        {ok, <<Count:64/big>>} -> Count;
        _ -> undefined
    end.

%% @doc One-shot scrub of orphan unspendable UTXOs from the chainstate CF.
%%
%% Walks the chainstate column family with fold_utxos/2, deletes every
%% entry whose scriptPubKey is unspendable per
%% beamchain_chainstate:is_unspendable_script/1 (OP_RETURN-prefixed or
%% > MAX_SCRIPT_SIZE bytes), and returns {Removed, BytesFreed}.
%%
%% Bytes-freed accounting matches encode_utxo/1's on-disk layout:
%%   key   = 36 bytes (txid 32 + vout 4)
%%   value = 8 (value LE) + 4 (height LE) + 1 (coinbase) + byte_size(SPK)
%% i.e. 49 + byte_size(SPK) per coin. This is the raw sum across the
%% scrubbed entries; actual reclaimed disk depends on RocksDB compaction.
%%
%% Idempotent: a second call after the first finds nothing to delete
%% because is_unspendable_script/1 is the same predicate add_utxo/3 now
%% applies on the write side (commit 79fa3e5).
%%
%% Operator-invoked only — never runs on startup. Deletes are batched in
%% chunks via direct_write_batch/1 to keep WriteBatch footprint bounded
%% on a multi-million-coin chainstate.
-spec scrub_unspendable() -> {non_neg_integer(), non_neg_integer()}.
scrub_unspendable() ->
    Acc0 = #{batch => [], removed => 0, bytes => 0},
    Result = fold_utxos(fun scrub_visit/2, Acc0),
    case Result of
        #{batch := PendingOps, removed := Removed, bytes := Bytes} ->
            ok = scrub_flush_batch(PendingOps),
            logger:info("[scrubunspendable] removed ~B entries", [Removed]),
            {Removed, Bytes};
        {error, Reason} ->
            logger:error("beamchain_db: scrub_unspendable fold failed: ~p",
                         [Reason]),
            {0, 0}
    end.

%% Per-coin visitor for scrub_unspendable/0. Skips spendable coins;
%% queues a delete op for unspendable ones and flushes every 5k entries.
-define(SCRUB_BATCH_SIZE, 5000).
scrub_visit({Txid, Vout, #utxo{script_pubkey = SPK}},
            #{batch := Batch, removed := N, bytes := B} = Acc) ->
    case beamchain_chainstate:is_unspendable_script(SPK) of
        false ->
            Acc;
        true ->
            Key = encode_outpoint(Txid, Vout),
            %% 49 = 36 (key) + 8 (value) + 4 (height) + 1 (coinbase flag)
            EntryBytes = 49 + byte_size(SPK),
            NewBatch = [{delete, chainstate, Key} | Batch],
            Acc1 = Acc#{batch := NewBatch,
                        removed := N + 1,
                        bytes := B + EntryBytes},
            case length(NewBatch) >= ?SCRUB_BATCH_SIZE of
                true ->
                    ok = scrub_flush_batch(NewBatch),
                    Acc1#{batch := []};
                false ->
                    Acc1
            end
    end.

scrub_flush_batch([]) ->
    ok;
scrub_flush_batch(Ops) ->
    case direct_write_batch(Ops) of
        ok -> ok;
        {error, Reason} ->
            logger:error("beamchain_db: scrub_unspendable batch write "
                         "failed: ~p", [Reason]),
            error({scrub_unspendable_write_failed, Reason})
    end.

%% @doc Clear all entries in the chainstate column family (RocksDB).
%% Used during full chainstate wipe to remove stale UTXOs that persist
%% on disk even after ETS caches are cleared. Uses delete_range over the
%% entire key space.
-spec clear_chainstate_cf() -> ok | {error, term()}.
clear_chainstate_cf() ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_chainstate),
    %% delete_range is [BeginKey, EndKey) — use empty binary as start
    %% and a key of all 0xFF bytes as end to cover the entire key space.
    %% Outpoint keys are 36 bytes (32-byte txid + 4-byte vout), so a
    %% 36-byte 0xFF key is sufficient.
    BeginKey = <<>>,
    EndKey = binary:copy(<<16#FF>>, 36),
    case rocksdb:delete_range(Db, CF, BeginKey, EndKey, [{sync, true}]) of
        ok ->
            logger:info("beamchain_db: cleared chainstate column family"),
            ok;
        {error, Reason} = Err ->
            logger:error("beamchain_db: failed to clear chainstate CF: ~p", [Reason]),
            Err
    end.

%% @doc Store block index entry (header metadata for a given height)
-spec store_block_index(non_neg_integer(), binary(), #block_header{},
                        binary(), integer()) -> ok.
store_block_index(Height, Hash, Header, Chainwork, Status) ->
    gen_server:call(?SERVER, {store_block_index, Height, Hash, Header,
                              Chainwork, Status, 0}, 30000).

%% @doc Store a block index entry with an explicit transaction count.
-spec store_block_index(non_neg_integer(), binary(), #block_header{},
                        binary(), integer(), non_neg_integer()) -> ok.
store_block_index(Height, Hash, Header, Chainwork, Status, NTx) ->
    gen_server:call(?SERVER, {store_block_index, Height, Hash, Header,
                              Chainwork, Status, NTx}, 30000).

%% @doc Get block index by height
-spec get_block_index(non_neg_integer()) ->
    {ok, #{hash => binary(), header => #block_header{},
           chainwork => binary(), status => integer()}} | not_found.
get_block_index(Height) ->
    gen_server:call(?SERVER, {get_block_index, Height}, 30000).

%% @doc get_block_index/1 with an explicit call timeout (boot roll-forward
%% uses `infinity`, like get_block_by_height/1: a slow rocksdb read must not
%% kill chainstate init).
-spec get_block_index(non_neg_integer(), timeout()) ->
    {ok, map()} | not_found.
get_block_index(Height, Timeout) ->
    gen_server:call(?SERVER, {get_block_index, Height}, Timeout).

%% @doc Get block index by hash (reverse lookup)
-spec get_block_index_by_hash(binary()) ->
    {ok, #{height => integer(), header => #block_header{},
           chainwork => binary(), status => integer()}} | not_found.
get_block_index_by_hash(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {get_block_index_by_hash, Hash}, 30000).

%% @doc Update block index status (for invalidateblock/reconsiderblock)
-spec update_block_status(binary(), non_neg_integer()) -> ok | {error, term()}.
update_block_status(Hash, NewStatus) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {update_block_status, Hash, NewStatus}, 30000).

%% @doc Raise a block-index status without clearing anything (Core
%% CBlockIndex::RaiseValidity plus `nStatus |= Flags`, chain.h). The validity
%% level (low 3 bits) becomes max(current, Level); Flags (HAVE_DATA,
%% HAVE_UNDO, FAILED_*) are OR-ed in. Read-modify-write happens inside the db
%% process, so it cannot interleave with another gen_server status write.
%% update_block_status/2 ASSIGNS and is kept for reconsiderblock, which must
%% clear FAILED bits; every other status write should use this.
-spec raise_block_status(binary(), 0..7, non_neg_integer()) ->
    ok | {error, term()}.
raise_block_status(Hash, Level, Flags)
  when byte_size(Hash) =:= 32, Level >= 0, Level =< 7, Flags >= 0 ->
    gen_server:call(?SERVER, {raise_block_status, Hash, Level, Flags}, 30000).

%% @doc Pure status arithmetic behind raise_block_status/3 (exported for
%% the boot repair sweep and tests). Never lowers a bit or the level.
-spec raised_status(non_neg_integer(), 0..7, non_neg_integer()) ->
    non_neg_integer().
raised_status(Old, Level, Flags) ->
    (Old band (bnot 7)) bor max(Old band 7, Level) bor (Flags band (bnot 7)).

%% @doc Get all block index entries (for finding descendants)
-spec get_all_block_indexes() -> {ok, [map()]} | {error, term()}.
get_all_block_indexes() ->
    gen_server:call(?SERVER, get_all_block_indexes, 60000).

%% @doc Fold Fun(Entry, Acc) over the height slots at Height and above, in
%% height order (Entry carries height).  Direct RocksDB iterator: it does not
%% go through (or block) the db gen_server, and keeps nothing per entry, so a
%% caller can stream a range as long as the whole header chain.  Read-only;
%% used by getchaintips (beamchain_chaintips) for the slots above the tip.
-spec fold_height_slots_from(non_neg_integer(),
                             fun((map(), Acc) -> Acc), Acc) -> Acc.
fold_height_slots_from(Height, Fun, Acc0)
  when is_integer(Height), Height >= 0, is_function(Fun, 2) ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_block_idx),
    {ok, Iter} = rocksdb:iterator(Db, CF, []),
    try
        fold_slots(rocksdb:iterator_move(Iter, {seek, encode_height(Height)}),
                   Iter, Fun, Acc0)
    after
        _ = rocksdb:iterator_close(Iter)
    end.

fold_slots({ok, <<H:64/big>>, Value}, Iter, Fun, Acc) ->
    Entry = decode_block_index_entry(Value),
    fold_slots(rocksdb:iterator_move(Iter, next), Iter, Fun,
               Fun(Entry#{height => H}, Acc));
fold_slots(_, _Iter, _Fun, Acc) ->
    Acc.

%% @doc Store a side-branch block index entry (hash-keyed in meta CF).
%% Entry must include height, hash, header, chainwork, status, n_tx.
%% Used when a block is accepted whose parent is in the index but is
%% NOT the active tip — i.e. a fork that hasn't yet overtaken the
%% current best chain. See beamchain_chainstate:do_connect_block for
%% the call-site rationale.
-spec store_side_branch_index(binary(),
                              #{height := non_neg_integer(),
                                header := #block_header{},
                                chainwork := binary(),
                                status := integer(),
                                n_tx := non_neg_integer()}) -> ok.
store_side_branch_index(Hash, Entry) when byte_size(Hash) =:= 32, is_map(Entry) ->
    gen_server:call(?SERVER, {store_side_branch_index, Hash, Entry}, 30000).

%% @doc Get a side-branch block index entry by hash.
-spec get_side_branch_index(binary()) ->
    {ok, #{hash => binary(), height => non_neg_integer(),
           header => #block_header{}, chainwork => binary(),
           status => integer(), n_tx => non_neg_integer()}} | not_found.
get_side_branch_index(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {get_side_branch_index, Hash}, 30000).

%% @doc Delete a side-branch block index entry by hash. Used when a
%% side-branch block is reorg-promoted to the active chain — the
%% active block_index entry now holds the canonical record.
-spec delete_side_branch_index(binary()) -> ok.
delete_side_branch_index(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {delete_side_branch_index, Hash}, 30000).

%% @doc Iterate all side-branch index entries. Used by
%% find_best_valid_chain so reorg dispatch can compare side-branch
%% chainwork against the active tip without rebuilding the chain
%% from scratch on every comparison.
-spec get_all_side_branch_indexes() -> {ok, [map()]} | {error, term()}.
get_all_side_branch_indexes() ->
    gen_server:call(?SERVER, get_all_side_branch_indexes, 60000).

%% @doc Get the current chain tip.
%% Infinity: this is on the chainstate init / roll-forward boot path
%% (load_chain_tip/0). Same 5 s cliff as get_block_by_height/1.
-spec get_chain_tip() -> {ok, #{hash => binary(), height => integer()}} | not_found.
get_chain_tip() ->
    gen_server:call(?SERVER, get_chain_tip, infinity).

%% @doc Set the chain tip
-spec set_chain_tip(binary(), non_neg_integer()) -> ok.
set_chain_tip(Hash, Height) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {set_chain_tip, Hash, Height}, 30000).

%% @doc Get the current header tip (headers-only sync progress)
-spec get_header_tip() -> {ok, #{hash => binary(), height => integer()}} | not_found.
get_header_tip() ->
    %% Infinity: header_sync init/1 reads this on every boot (same class
    %% as get_chain_tip). A slow rocksdb read must not kill header_sync.
    gen_server:call(?SERVER, get_header_tip, infinity).

%% @doc Set the header tip
-spec set_header_tip(binary(), non_neg_integer()) -> ok.
set_header_tip(Hash, Height) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {set_header_tip, Hash, Height}, infinity).

%% @doc Store transaction index entry
-spec store_tx_index(binary(), binary(), non_neg_integer(),
                     non_neg_integer()) -> ok.
store_tx_index(Txid, BlockHash, Height, Position) ->
    gen_server:call(?SERVER, {store_tx_index, Txid, BlockHash, Height, Position}, 30000).

%% @doc Get transaction location (which block, height, position)
-spec get_tx_location(binary()) ->
    {ok, #{block_hash => binary(), height => integer(),
           position => integer()}} | not_found.
get_tx_location(Txid) when byte_size(Txid) =:= 32 ->
    gen_server:call(?SERVER, {get_tx_location, Txid}).

%% @doc Store undo data for a block (spent UTXOs, for reorgs)
-spec store_undo(binary(), binary()) -> ok.
store_undo(BlockHash, UndoData) when byte_size(BlockHash) =:= 32 ->
    gen_server:call(?SERVER, {store_undo, BlockHash, UndoData}, infinity).

%% @doc Get undo data for a block
-spec get_undo(binary()) -> {ok, binary()} | not_found.
get_undo(BlockHash) when byte_size(BlockHash) =:= 32 ->
    gen_server:call(?SERVER, {get_undo, BlockHash}).

%% @doc Delete undo data for a block (after successful reorg)
-spec delete_undo(binary()) -> ok.
delete_undo(BlockHash) when byte_size(BlockHash) =:= 32 ->
    gen_server:call(?SERVER, {delete_undo, BlockHash}).

%% @doc Atomic batch write across column families
%% Ops = [{put, CF, Key, Value} | {delete, CF, Key}]
%% CF is one of: blocks, block_index, chainstate, tx_index, meta, undo
-spec write_batch([tuple()]) -> ok | {error, term()}.
write_batch(Ops) ->
    gen_server:call(?SERVER, {write_batch, Ops}, infinity).

%% @doc Atomically write block data, block index, and tx index in a single
%% RocksDB WriteBatch.  This prevents partial writes that can corrupt the
%% chain state when submitblock or the feeder is interrupted mid-flight.
-spec atomic_connect_writes(#block{}, non_neg_integer(), binary(),
                            binary(), integer()) -> ok | {error, term()}.
atomic_connect_writes(Block, Height, Chainwork, BlockHash, Status) ->
    gen_server:call(?SERVER,
                    {atomic_connect_writes, Block, Height, Chainwork,
                     BlockHash, Status}, 60000).

%% @doc Get a value from the meta column family
-spec get_meta(binary()) -> {ok, binary()} | not_found.
get_meta(Key) when is_binary(Key) ->
    gen_server:call(?SERVER, {get_meta, Key}, 30000).

%% @doc Put a value in the meta column family
-spec put_meta(binary(), binary()) -> ok.
put_meta(Key, Value) when is_binary(Key), is_binary(Value) ->
    gen_server:call(?SERVER, {put_meta, Key, Value}, 60000).

%% @doc Get database statistics
-spec get_db_stats() -> map().
get_db_stats() ->
    gen_server:call(?SERVER, get_db_stats).

%% @doc Write a block to flat file storage.
%% Returns {ok, {FileNum, Offset, Size}} on success.
%% The block is prefixed with network magic (4 bytes) and size (4 bytes LE).
-spec write_block(#block{}, non_neg_integer()) ->
    {ok, {non_neg_integer(), non_neg_integer(), non_neg_integer()}} | {error, term()}.
write_block(Block, Height) ->
    gen_server:call(?SERVER, {write_block_flat, Block, Height}, 30000).

%% @doc Read a block from flat file storage by hash.
%% Looks up the block index to find file/offset, then reads from disk.
-spec read_block(binary()) -> {ok, #block{}} | not_found | {error, term()}.
read_block(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {read_block_flat, Hash}).

%% @doc Get current flat file info (for debugging/monitoring).
-spec get_block_file_info() -> map().
get_block_file_info() ->
    gen_server:call(?SERVER, get_block_file_info).

%% @doc Run automatic pruning to completion: delete the oldest block
%% bodies (CF_BLOCKS) and undo data (CF_UNDO) until the block store is
%% below the -prune target, never touching the last 288 blocks below the
%% flushed tip. Core FindFilesToPrune, per block instead of per blk/rev
%% pair. Returns the number of heights pruned.
-spec prune_block_files() -> {ok, non_neg_integer()} | {error, term()}.
prune_block_files() ->
    prune_steps(auto, 0).

%% @doc Manual pruneblockchain RPC entry point. Deletes bodies and undo
%% data of every height up to min(TargetHeight, flushed_tip - 288).
%% Core PruneBlockFilesManual / FindFilesToPruneManual. Runs in bounded
%% steps so other beamchain_db requests interleave.
%% Returns {ok, #{pruned_count, effective_height, last_pruned}} where
%% last_pruned is the highest pruned height (0 = none), or {error, _}.
-spec prune_block_files_manual(non_neg_integer()) ->
    {ok, map()} | {error, term()}.
prune_block_files_manual(TargetHeight) ->
    prune_steps({manual, TargetHeight}, 0).

prune_steps(Mode, Count0) ->
    case gen_server:call(?SERVER, {prune_step, Mode}, 60000) of
        {ok, #{pruned_count := N, more := true}} ->
            prune_steps(Mode, Count0 + N);
        {ok, #{pruned_count := N} = R} ->
            case Mode of
                auto -> {ok, Count0 + N};
                {manual, _} ->
                    {ok, maps:remove(more, R#{pruned_count => Count0 + N})}
            end;
        {error, _} = E ->
            E
    end.

%% @doc True unless the node is known NOT to hold every block body from
%% height 1 up to its flushed tip (a pruned store, or a snapshot-boot
%% datadir that never downloaded the old bodies). Direct RocksDB reads, no
%% gen_server hop: advertised_services/0 calls it on every version
%% message. Unknown (DB not open, nothing flushed yet) answers true, the
%% state of a node that is still syncing from genesis.
-spec holds_full_history() -> boolean().
holds_full_history() ->
    try
        Db = persistent_term:get(beamchain_db_handle),
        MetaCF = persistent_term:get(beamchain_cf_meta),
        case rocksdb:get(Db, MetaCF, <<"chain_tip">>, []) of
            {ok, <<_:32/binary, Tip:64/big>>} when Tip >= 1 ->
                case rocksdb:get(Db, MetaCF, ?PRUNE_LAST_KEY, []) of
                    {ok, <<Last:64/big>>} when Last > 0 ->
                        false;
                    _ ->
                        IdxCF = persistent_term:get(beamchain_cf_block_idx),
                        BlocksCF = persistent_term:get(beamchain_cf_blocks),
                        case rocksdb:get(Db, IdxCF, encode_height(1), []) of
                            {ok, <<Hash:32/binary, _/binary>>} ->
                                case rocksdb:get(Db, BlocksCF, Hash, []) of
                                    {ok, _} -> true;
                                    not_found -> false;
                                    _ -> true
                                end;
                            not_found -> false;
                            _ -> true
                        end
                end;
            _ ->
                true
        end
    catch
        _:_ -> true
    end.

%% @doc Check if a block has been pruned.
%% Returns true if the block data has been deleted.
-spec is_block_pruned(binary()) -> boolean().
is_block_pruned(Hash) when byte_size(Hash) =:= 32 ->
    gen_server:call(?SERVER, {is_block_pruned, Hash}).

%% @doc Trigger pruning check after connecting a block at given height.
%% Called by chainstate after block connection if pruning is enabled.
-spec trigger_pruning(non_neg_integer()) -> ok.
trigger_pruning(Height) ->
    gen_server:cast(?SERVER, {trigger_pruning, Height}).

%% @doc Snapshot of current prune state for getblockchaininfo / RPC.
%% Returns:
%%   enabled            — true iff -prune=N with N>0 (manual or auto)
%%   manual_mode        — true iff -prune=1 (RPC-triggered only)
%%   automatic_pruning  — true iff -prune=N with N>=550 (auto-target)
%%   target_bytes       — auto-prune disk target in bytes (0 in manual)
%%   prune_height       — lowest block height whose data is still on disk
%%                        (analogue of Core's `pruneheight` field; for the
%%                         empty-prune case this is 0)
-spec get_prune_state() -> map().
get_prune_state() ->
    gen_server:call(?SERVER, get_prune_state).

%% @doc Lowest height of the contiguous tip-connected block-BODY range
%% when the node does not hold bodies from height 1.
%%
%% Bitcoin Core's block index is dense from genesis even on a pruned
%% node — getblockhash(1) always resolves, and pruned/pruneheight
%% describe missing *bodies*. beamchain snapshot-boot datadirs keep
%% genesis plus a suffix of bodies and nothing in 1..floor-1. Live
%% mainnet (2026-09-17): getblock misses at 1 / 500000 / 900000 / 940000
%% and HAVEs from 960000, while getblockchaininfo claimed pruned:false.
%%
%% Returns `undefined` if Tip =:= 0 or height 1 has a body (no prefix
%% hole). Otherwise the first height in 1..Tip whose body is stored, or
%% Tip itself if even the tip body is missing.
%%
%% Honest-limitation detector only — does not backfill genesis→floor.
-spec history_floor(non_neg_integer()) -> undefined | pos_integer().
history_floor(Tip) when is_integer(Tip), Tip >= 0 ->
    gen_server:call(?SERVER, {history_floor, Tip}, 30000).

-ifdef(TEST).
test_set_prune_target(Bytes) when is_integer(Bytes), Bytes > 0 ->
    _ = sys:replace_state(?SERVER, fun(S) -> S#state{prune_target = Bytes} end),
    ok.
-endif.

%%% ===================================================================
%%% Direct-write API (bypasses gen_server for hot paths)
%%%
%%% These functions use persistent_term to access RocksDB handles
%%% directly from the calling process. This avoids gen_server message
%%% passing overhead during block connection, which is critical during
%%% IBD where we connect hundreds of blocks per second.
%%%
%%% SAFETY: RocksDB write operations are thread-safe. The gen_server
%%% is only needed for operations that modify Erlang state (flat file
%%% position, pruning sets, etc.).
%%% ===================================================================

%% @doc Direct write batch — bypasses gen_server.
%% Ops = [{put, CF, Key, Value} | {delete, CF, Key}]
%% CF is one of: blocks, block_index, chainstate, tx_index, meta, undo
-spec direct_write_batch([tuple()]) -> ok | {error, term()}.
direct_write_batch(Ops) ->
    case beamchain_fault:fire(direct_write_batch, [Ops]) of
        passthrough -> direct_write_batch_real(Ops);
        Injected -> Injected
    end.

direct_write_batch_real(Ops) ->
    Db = persistent_term:get(beamchain_db_handle),
    WriteActions = lists:map(fun(Op) -> resolve_direct_batch_op(Op) end, Ops),
    rocksdb:write(Db, WriteActions, []).

%% @doc Direct store undo data — bypasses gen_server.
-spec direct_store_undo(binary(), binary()) -> ok | {error, term()}.
direct_store_undo(BlockHash, UndoData) ->
    case beamchain_fault:fire(direct_store_undo, [BlockHash, UndoData]) of
        passthrough -> direct_store_undo_real(BlockHash, UndoData);
        Injected -> Injected
    end.

direct_store_undo_real(BlockHash, UndoData) ->
    Db = persistent_term:get(beamchain_db_handle),
    CF = persistent_term:get(beamchain_cf_undo),
    rocksdb:put(Db, CF, BlockHash, UndoData, []).

%% @doc Direct atomic connect writes — bypasses gen_server.
%% Writes block data + block index + tx index in a single WriteBatch.
-spec direct_atomic_connect_writes(#block{}, non_neg_integer(), binary(),
                                   binary(), integer()) -> ok | {error, term()}.
direct_atomic_connect_writes(Block, Height, Chainwork, BlockHash, Status) ->
    case beamchain_fault:fire(direct_atomic_connect_writes,
                              [Block, Height, Chainwork, BlockHash, Status]) of
        passthrough ->
            direct_atomic_connect_writes_real(Block, Height, Chainwork,
                                              BlockHash, Status);
        Injected -> Injected
    end.

direct_atomic_connect_writes_real(Block, Height, Chainwork, BlockHash, Status) ->
    Db = persistent_term:get(beamchain_db_handle),
    BlocksCF = persistent_term:get(beamchain_cf_blocks),
    IdxCF = persistent_term:get(beamchain_cf_block_idx),
    MetaCF = persistent_term:get(beamchain_cf_meta),
    TxCF = persistent_term:get(beamchain_cf_tx_index),

    %% 1. Block data (keyed by hash)
    Hash = block_hash(Block),
    BlockBin = beamchain_serialize:encode_block(Block),
    BlockOp = {put, BlocksCF, Hash, BlockBin},

    %% 2. Block index (height -> entry)
    HeightKey = encode_height(Height),
    NTx = length(Block#block.transactions),
    IdxValue = encode_block_index_entry(BlockHash, Block#block.header,
                                        Chainwork, Status, NTx),
    IdxOp = {put, IdxCF, HeightKey, IdxValue},

    %% 3. Reverse index (hash -> height)
    RevKey = <<"blkidx:", BlockHash/binary>>,
    RevOp = {put, MetaCF, RevKey, HeightKey},

    %% 4. Tx index entries + the index's best-block marker — only when
    %% txindex is enabled (Core: -txindex, DEFAULT_TXINDEX=false). Since
    %% ARCH-2 BC-1 the default is OFF; see beamchain_config:txindex_enabled/0
    %% and txindex_boot_marker/2 for how an off period is recorded so a
    %% partial index is never reported as synced.
    TxOps = case beamchain_config:txindex_enabled() of
                true  -> [txindex_best_op(MetaCF, BlockHash, Height)
                          | build_tx_index_ops(Block#block.transactions, BlockHash,
                                               Height, 0, TxCF, [])];
                false -> []
            end,

    %% 5. Cumulative tx count (Core's CBlockIndex::m_chain_tx_count, chain.h:129):
    %% the total number of transactions from genesis up to and including this
    %% block.  Maintained as an O(1) running counter — prev_cumulative + nTx —
    %% so getchaintxstats can emit txcount / window_tx_count / txrate exactly as
    %% Core does (rpc/blockchain.cpp getchaintxstats).  Written into the SAME
    %% atomic WriteBatch as the block index so the counter can never diverge from
    %% the connected block on a partial write.  Keyed by height, matching
    %% get_cumulative_tx_count/store_cumulative_tx_count ("cumtx:<height>").
    PrevCum = direct_get_cumulative_tx_count(Height - 1),
    NewCum = PrevCum + NTx,
    CumKey = <<"cumtx:", (integer_to_binary(Height))/binary>>,
    CumOp = {put, MetaCF, CumKey, <<NewCum:64/big>>},

    AllOps = [BlockOp, IdxOp, RevOp, CumOp | TxOps] ++
        displaced_entry_ops(Db, IdxCF, MetaCF, Height, BlockHash),
    rocksdb:write(Db, AllOps, []).

%% @doc Raw copy of the height-keyed index slots From..To and their
%% cumtx:<height> counters, for undoing a failed reorg. Connecting a block
%% writes both straight to RocksDB (direct_atomic_connect_writes/5), outside
%% the reorg's deferred flush, so a reorg that fails after connecting part
%% of the new branch leaves those slots naming side-branch blocks. Each
%% element is {Height, IdxBin | not_found, CumBin | not_found}. A read error
%% is returned as {error, _}, never folded into not_found.
-spec read_height_slots(integer(), integer()) ->
    {ok, [{non_neg_integer(), binary() | not_found, binary() | not_found}]} |
    {error, term()}.
read_height_slots(From, To) when To < From ->
    {ok, []};
read_height_slots(From, To) ->
    Db = persistent_term:get(beamchain_db_handle),
    IdxCF = persistent_term:get(beamchain_cf_block_idx),
    MetaCF = persistent_term:get(beamchain_cf_meta),
    read_height_slots(Db, IdxCF, MetaCF, max(From, 0), To, []).

read_height_slots(_Db, _IdxCF, _MetaCF, H, To, Acc) when H > To ->
    {ok, lists:reverse(Acc)};
read_height_slots(Db, IdxCF, MetaCF, H, To, Acc) ->
    case {rocksdb:get(Db, IdxCF, encode_height(H), []),
          rocksdb:get(Db, MetaCF, cumtx_key(H), [])} of
        {{error, _} = E, _} -> E;
        {_, {error, _} = E} -> E;
        {Idx, Cum} ->
            read_height_slots(Db, IdxCF, MetaCF, H + 1, To,
                              [{H, slot_value(Idx), slot_value(Cum)} | Acc])
    end.

slot_value({ok, Bin}) -> Bin;
slot_value(not_found) -> not_found.

%% @doc Put back slots captured by read_height_slots/2 in one WriteBatch:
%% the height entry (or its absence), the blkidx:<hash> reverse key of the
%% restored entry, and the cumtx counter.
-spec restore_height_slots([{non_neg_integer(), binary() | not_found,
                             binary() | not_found}]) -> ok | {error, term()}.
restore_height_slots([]) ->
    ok;
restore_height_slots(Slots) ->
    direct_write_batch(lists:flatmap(fun height_slot_ops/1, Slots)).

height_slot_ops({H, Idx, Cum}) ->
    HeightKey = encode_height(H),
    IdxOps = case Idx of
        not_found ->
            [{delete, block_index, HeightKey}];
        Bin ->
            #{hash := Hash} = decode_block_index_entry(Bin),
            %% Back in its slot, so drop the copy displaced_entry_ops/5
            %% made when the failed reorg took the slot.
            [{put, block_index, HeightKey, Bin},
             {put, meta, <<"blkidx:", Hash/binary>>, HeightKey},
             {delete, meta, <<"sbidx:", Hash/binary>>}]
    end,
    CumOps = case Cum of
        not_found -> [{delete, meta, cumtx_key(H)}];
        CumBin -> [{put, meta, cumtx_key(H), CumBin}]
    end,
    IdxOps ++ CumOps.

%% Core keys its block index by hash (BlockManager::m_block_index) and never
%% drops an entry, so a block that leaves the active chain stays reachable:
%% getblockheader/getblock answer for it, reconsiderblock finds it, and
%% getchaintips walks through it.  Here an active block's entry lives only in
%% its height slot, and get_block_index_by_hash refuses it once another block
%% owns the slot (KB-190).  Before a different block takes Height, copy the
%% old entry into the hash-keyed side-branch index.  That includes a
%% header-only entry (submitheader / P2P headers above the tip): Core keeps
%% it as a headers-only leaf, and its children above it still name it as
%% their parent, so dropping it left their ancestry unreachable and
%% getchaintips omitted the branch (Core regtest row
%% warden_invalidated_submit/p2p-header/tips).  A header-only copy keeps its
%% status, without BLOCK_HAVE_DATA, so it is never a body candidate.
displaced_entry_ops(Db, IdxCF, MetaCF, Height, NewHash) ->
    case rocksdb:get(Db, IdxCF, encode_height(Height), []) of
        {ok, Bin} ->
            case decode_block_index_entry(Bin) of
                #{hash := NewHash} ->
                    [];
                #{hash := Old} = E ->
                    [{put, MetaCF, <<"sbidx:", Old/binary>>,
                      encode_side_branch_index_entry(Old, E#{height => Height})}]
            end;
        _ ->
            []
    end.

cumtx_key(Height) ->
    <<"cumtx:", (integer_to_binary(Height))/binary>>.

%% @doc Direct (gen_server-bypassing) read of the cumulative tx count at a
%% height, for use inside direct_atomic_connect_writes on the IBD-hot path.
%% Reads straight from the meta CF via the persistent_term handle.  A height
%% below genesis (-1) has a cumulative count of 0 (the genesis predecessor).
%% A missing entry at height >= 0 also yields 0: this only happens for a chain
%% connected before the counter existed; from that point forward the running
%% sum is internally consistent (window_tx_count is a difference of two
%% post-migration heights, so an old gap self-cancels once both window
%% endpoints are past the migration point).
-spec direct_get_cumulative_tx_count(integer()) -> non_neg_integer().
direct_get_cumulative_tx_count(Height) when Height < 0 ->
    0;
direct_get_cumulative_tx_count(Height) ->
    Db = persistent_term:get(beamchain_db_handle),
    MetaCF = persistent_term:get(beamchain_cf_meta),
    Key = <<"cumtx:", (integer_to_binary(Height))/binary>>,
    case rocksdb:get(Db, MetaCF, Key, []) of
        {ok, <<Count:64/big>>} -> Count;
        _ -> 0
    end.

%% @doc Resolve batch op CF name to persistent_term handle (direct path).
resolve_direct_batch_op({put, CF, Key, Value}) ->
    {put, direct_cf_handle(CF), Key, Value};
resolve_direct_batch_op({delete, CF, Key}) ->
    {delete, direct_cf_handle(CF), Key}.

direct_cf_handle(blocks) -> persistent_term:get(beamchain_cf_blocks);
direct_cf_handle(block_index) -> persistent_term:get(beamchain_cf_block_idx);
direct_cf_handle(chainstate) -> persistent_term:get(beamchain_cf_chainstate);
direct_cf_handle(tx_index) -> persistent_term:get(beamchain_cf_tx_index);
direct_cf_handle(meta) -> persistent_term:get(beamchain_cf_meta);
direct_cf_handle(undo) -> persistent_term:get(beamchain_cf_undo).

%% @doc Configured on-disk coins-DB (RocksDB block) cache budget, in bytes.
%% Mirrors Bitcoin Core's Chainstate::m_coinsdb_cache_size_bytes. Reads the
%% live shared RocksDB LRU capacity directly when the DB is open, falling back
%% to the configured startup split otherwise.
-spec coins_db_cache_bytes() -> non_neg_integer().
coins_db_cache_bytes() ->
    case persistent_term:get(beamchain_db_block_cache, undefined) of
        undefined ->
            effective_coins_db_cache_bytes();
        BlockCache ->
            rocksdb:cache_info(BlockCache, capacity)
    end.

%% @doc Resize the shared RocksDB LRU block cache in place (used at startup and
%% at the IBD-to-steady transition so ETS + RocksDB honours --dbcache).
-spec set_coins_db_cache_bytes(non_neg_integer()) -> ok.
set_coins_db_cache_bytes(Bytes) when is_integer(Bytes), Bytes > 0 ->
    case persistent_term:get(beamchain_db_block_cache, undefined) of
        undefined ->
            ok;
        BlockCache ->
            ok = rocksdb:set_capacity(BlockCache, Bytes)
    end.

%% Derive the startup coins block-cache budget in bytes from --dbcache.
%% Unset --dbcache reproduces ?COINS_DB_CACHE_BYTES (256 MiB) during IBD.
-spec effective_coins_db_cache_bytes() -> non_neg_integer().
effective_coins_db_cache_bytes() ->
    #{rocksdb_mb := MiB} = beamchain_config:dbcache_split_mb(ibd),
    MiB * 1024 * 1024.

%% @doc Per-column-family RocksDB options (ARCH-2 BC-5): the shared block
%% cache and a bloom filter, inside block_based_table_options, which is the
%% only place the NIF reads them (see init/1). BloomBits =:= 0 leaves the
%% filter off (filter_policy=nullptr) — the negative control and an
%% operator escape hatch (BEAMCHAIN_DB_BLOOM_BITS=0).
%%
%% cache_index_and_filter_blocks stays at RocksDB's default (false): index
%% and filter blocks live with the open table reader, outside the LRU, the
%% way LevelDB's table cache holds them for Core. Putting them in a
%% 64-512 MiB shared cache would make a live-sized chainstate's filters
%% (~100+ MiB) and the data blocks evict each other — the NIF exposes no
%% partitioned filters or L0 pinning to soften that.
-spec db_cf_options(term(), non_neg_integer()) -> list().
db_cf_options(BlockCache, BloomBits) ->
    Filter = case BloomBits of
                 0 -> [];
                 N when is_integer(N), N > 0 -> [{bloom_filter_policy, N}]
             end,
    [{block_based_table_options, [{block_cache, BlockCache} | Filter]}].

%%% -------------------------------------------------------------------
%%% txindex best-block marker (ARCH-2 BC-1)
%%% -------------------------------------------------------------------
%%
%% Core keeps each index in its own database with its own best block
%% (BaseIndex); turning -txindex on later syncs it from that block. beamchain
%% writes tx_index rows inside the per-block connect batch instead, so the
%% equivalent bookkeeping is two meta keys:
%%   txindex_best     <<Hash:32, Height:64/big>> — the last block indexed,
%%                    written in the same atomic batch as its rows.
%%   txindex_gap_from <<Height:64/big>> — the first height NOT indexed,
%%                    written at boot when the index is off. Cleared at a
%%                    later enabled boot only if no block was connected in
%%                    between (chain tip still below it); otherwise the
%%                    index has a hole and getindexinfo reports
%%                    synced=false at best_block_height = gap - 1.
%% There is no backfill (Core's background sync) yet: an operator who turns
%% the index on after an off period must reindex to make it complete.
-define(TXINDEX_BEST_KEY, <<"txindex_best">>).
-define(TXINDEX_GAP_KEY, <<"txindex_gap_from">>).

txindex_best_op(MetaCF, BlockHash, Height) ->
    {put, MetaCF, ?TXINDEX_BEST_KEY, <<BlockHash:32/binary, Height:64/big>>}.

%% @doc Boot-time txindex marker migration. Runs once in init/1, before the
%% gen_server serves any call: at most one small meta put or delete.
-spec txindex_boot_marker(rocksdb:db_handle(), rocksdb:cf_handle()) -> ok.
txindex_boot_marker(Db, MetaCF) ->
    TipH = case rocksdb:get(Db, MetaCF, <<"chain_tip">>, []) of
               {ok, <<_:32/binary, H:64/big>>} -> H;
               _ -> undefined
           end,
    Best = case rocksdb:get(Db, MetaCF, ?TXINDEX_BEST_KEY, []) of
               {ok, <<BH:32/binary, BHt:64/big>>} -> {BH, BHt};
               _ -> undefined
           end,
    Gap0 = case rocksdb:get(Db, MetaCF, ?TXINDEX_GAP_KEY, []) of
               {ok, <<G:64/big>>} -> G;
               _ -> undefined
           end,
    Gap = case beamchain_config:txindex_enabled() of
        false when Gap0 =/= undefined ->
            Gap0;
        false ->
            %% First boot with the index off: record where it stops. With a
            %% best-block marker that is exact; without one the datadir
            %% predates the marker and (default-on era) indexed every block
            %% it connected, so the flushed tip is the conservative bound.
            NewGap = case {Best, TipH} of
                         {{_, BestH}, _} -> BestH + 1;
                         {undefined, undefined} -> 0;
                         {undefined, T} -> T + 1
                     end,
            ok = rocksdb:put(Db, MetaCF, ?TXINDEX_GAP_KEY, <<NewGap:64/big>>, []),
            logger:info("beamchain_db: txindex off; first unindexed height "
                        "recorded as ~B", [NewGap]),
            NewGap;
        true when Gap0 =/= undefined, TipH =/= undefined, TipH >= Gap0 ->
            logger:warning("beamchain_db: txindex is ON but was off from height ~B "
                           "while the chain advanced to ~B: transactions in that "
                           "range are NOT indexed (getindexinfo reports "
                           "synced=false). Reindex to rebuild a complete index.",
                           [Gap0, TipH]),
            Gap0;
        true when Gap0 =/= undefined ->
            %% Turned back on before any block was connected past the gap.
            ok = rocksdb:delete(Db, MetaCF, ?TXINDEX_GAP_KEY, []),
            logger:info("beamchain_db: txindex re-enabled with no unindexed "
                        "blocks; gap marker cleared"),
            undefined;
        true when Best =:= undefined, TipH =/= undefined ->
            %% Pre-marker datadir run with the index on: adopt it as synced
            %% to the flushed tip (the next connect advances the marker).
            {ok, <<TipHash:32/binary, _:64/big>>} =
                rocksdb:get(Db, MetaCF, <<"chain_tip">>, []),
            ok = rocksdb:put(Db, MetaCF, ?TXINDEX_BEST_KEY,
                             <<TipHash:32/binary, TipH:64/big>>, []),
            undefined;
        true ->
            undefined
    end,
    persistent_term:put(beamchain_txindex_gap_from, Gap),
    ok.

%% @doc The txindex's coverage for getindexinfo: `off`, `synced` (written
%% atomically with every connect, so at the chain tip), or `{gap, From}`
%% (first unindexed height; the index is contiguous only below it).
-spec txindex_status() -> off | synced | {gap, non_neg_integer()}.
txindex_status() ->
    case beamchain_config:txindex_enabled() of
        false -> off;
        true ->
            case persistent_term:get(beamchain_txindex_gap_from, undefined) of
                undefined -> synced;
                G -> {gap, G}
            end
    end.

%% @doc Bloom bits per key for every CF: 10 (Core's LevelDB setting,
%% dbwrapper.cpp NewBloomFilterPolicy(10)) unless BEAMCHAIN_DB_BLOOM_BITS
%% overrides it (0 = no filter).
-spec db_bloom_bits() -> non_neg_integer().
db_bloom_bits() ->
    case os:getenv("BEAMCHAIN_DB_BLOOM_BITS") of
        false -> 10;
        S ->
            case catch list_to_integer(string:trim(S)) of
                N when is_integer(N), N >= 0, N =< 64 -> N;
                _ -> 10
            end
    end.

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

init([]) ->
    DataDir = beamchain_config:datadir(),
    DbPath = filename:join(DataDir, "chaindata"),
    BlocksDir = filename:join(DataDir, "blocks"),
    ok = filelib:ensure_dir(filename:join(DbPath, "dummy")),
    ok = filelib:ensure_dir(filename:join(BlocksDir, "dummy")),

    %% RocksDB tuning (ARCH-2 BC-5). The erlang-rocksdb NIF
    %% (9.10.0-emqx-2) reads its options in two separate passes and silently
    %% drops anything in the wrong one:
    %%   * OpenWithCf applies ONLY parse_db_option to the DB-level list, so
    %%     block_based_table_options / write_buffer_size / etc. placed there
    %%     never reached the DB (c_src/erocksdb_db.cc OpenWithCf);
    %%   * block_based_table_options is honoured only inside a CF's options,
    %%     and inside it only {block_cache, CacheHandle} sets a cache — the
    %%     old {block_cache_size, N} key is not parsed at all
    %%     (parse_bbt_option);
    %%   * a CF-level {bloom_filter_policy, N} is ignored; the filter is set
    %%     only by the same key inside block_based_table_options.
    %% Until this change every CF ran filter_policy=nullptr with a private
    %% 32 MiB default cache (live OPTIONS-019186), while getchainstates
    %% reported a 256 MiB cache that did not exist. db_cf_options/2 now puts
    %% ONE shared LRU cache (sized by --dbcache, as getchainstates reports)
    %% plus a bloom filter into EVERY column family. Write buffers are left at
    %% the values the DB actually ran with (RocksDB defaults: 64 MiB x 2) —
    %% moving to the intended x3 is a separate, memory-visible change.
    %% Read-side and per-SST only: safe on an existing DB, safe to roll back.
    CoinsBlockCacheBytes = effective_coins_db_cache_bytes(),
    {ok, BlockCache} = rocksdb:new_cache(lru, CoinsBlockCacheBytes),
    BloomBits = db_bloom_bits(),
    DbOpts = [
        {create_if_missing, true},
        {create_missing_column_families, true},
        {max_open_files, 256}
    ],
    CFOpts = db_cf_options(BlockCache, BloomBits),
    %% Chainstate CF: point lookups that almost always hit (a spent prevout
    %% must exist), so skip the bottommost level's filter — that level holds
    %% most keys, and its filter would only ever answer "maybe".
    ChainstateCFOpts = CFOpts ++ [{optimize_filters_for_hits, true}],
    %% tx_index: lookups are by txids that are almost always present, and
    %% the CF is large (~1 key per tx), so the same trade applies.
    TxIndexCFOpts = ChainstateCFOpts,
    logger:info("beamchain_db: rocksdb shared block cache ~B MiB, bloom ~B bits/key "
                "on all column families",
                [CoinsBlockCacheBytes div (1024 * 1024), BloomBits]),
    CFDescriptors = [
        {?CF_DEFAULT, CFOpts},
        {?CF_BLOCKS, CFOpts},
        {?CF_BLOCK_INDEX, CFOpts},
        {?CF_CHAINSTATE, ChainstateCFOpts},
        {?CF_TX_INDEX, TxIndexCFOpts},
        {?CF_META, CFOpts},
        {?CF_UNDO, CFOpts}
    ],
    case rocksdb:open(DbPath, DbOpts, CFDescriptors) of
        {ok, DbHandle, [_DefaultCF, BlocksCF, BlockIdxCF,
                         ChainstateCF, TxIndexCF, MetaCF, UndoCF]} ->
            %% Initialize flat file block index ETS table
            case ets:info(?BLOCK_INDEX_ETS) of
                undefined ->
                    ets:new(?BLOCK_INDEX_ETS, [named_table, set, public,
                                                {read_concurrency, true}]);
                _ -> ok
            end,

            %% Initialize height-to-hash ETS table
            case ets:info(?HEIGHT_TO_HASH_ETS) of
                undefined ->
                    ets:new(?HEIGHT_TO_HASH_ETS, [named_table, set, public,
                                                   {read_concurrency, true}]);
                _ -> ok
            end,

            %% Initialize time index ETS table (ordered_set for range queries)
            case ets:info(?TIME_INDEX_ETS) of
                undefined ->
                    ets:new(?TIME_INDEX_ETS, [named_table, ordered_set, public,
                                               {read_concurrency, true}]);
                _ -> ok
            end,

            %% Initialize block stats ETS table
            case ets:info(?BLOCK_STATS_ETS) of
                undefined ->
                    ets:new(?BLOCK_STATS_ETS, [named_table, set, public,
                                                {read_concurrency, true}]);
                _ -> ok
            end,

            %% Load block index from disk if it exists
            BlockIndexPath = filename:join(BlocksDir, "block_index.ets"),
            case filelib:is_regular(BlockIndexPath) of
                true ->
                    case ets:file2tab(BlockIndexPath) of
                        {ok, _} -> ok;
                        {error, Reason} ->
                            logger:warning("Failed to load block index: ~p", [Reason])
                    end;
                false -> ok
            end,

            %% Determine current file number and position
            {CurrentFile, CurrentPos} = find_current_blockfile(BlocksDir),

            %% Get network magic
            NetworkMagic = beamchain_config:magic(),

            %% Get pruning config.
            %% Manual mode (-prune=1): no auto-target; pruneblockchain
            %%   RPC is the only trigger. We carry a sentinel target
            %%   (1 byte) so do_prune_files's "is target = 0?" guard does
            %%   not short-circuit the manual path; the disk-usage check
            %%   is replaced by the RPC-supplied keep-height in that
            %%   path.
            %% Auto mode (-prune>=550): MB→bytes, drives auto-prune cast.
            PruneTargetMB = beamchain_config:prune_target(),
            PruneManualMode = beamchain_config:prune_manual_mode(),
            PruneTargetBytes = case PruneManualMode of
                true  -> 1;                          %% sentinel
                false -> PruneTargetMB * 1024 * 1024
            end,

            %% Load pruned files set from meta if it exists
            PrunedFiles = load_pruned_files(DbHandle, MetaCF),

            %% Build file info map
            FileInfo = scan_block_files(BlocksDir, CurrentFile),

            State = #state{
                db_handle = DbHandle,
                cf_blocks = BlocksCF,
                cf_block_idx = BlockIdxCF,
                cf_chainstate = ChainstateCF,
                cf_tx_index = TxIndexCF,
                cf_meta = MetaCF,
                cf_undo = UndoCF,
                block_cache = BlockCache,
                data_dir = DbPath,
                blocks_dir = BlocksDir,
                current_file = CurrentFile,
                current_pos = CurrentPos,
                write_fd = undefined,
                network_magic = NetworkMagic,
                prune_target = PruneTargetBytes,
                prune_manual_mode = PruneManualMode,
                pruned_files = PrunedFiles,
                prune_last_height = load_prune_last_height(DbHandle, MetaCF),
                reclaim_pending = load_reclaim_pending(DbHandle, MetaCF),
                file_info = FileInfo
            },
            %% Store handles in persistent_term for direct access
            %% (bypasses gen_server for read-only UTXO lookups and
            %%  direct writes from chainstate/validation processes)
            persistent_term:put(beamchain_db_handle, DbHandle),
            persistent_term:put(beamchain_db_block_cache, BlockCache),
            persistent_term:put(beamchain_cf_chainstate, ChainstateCF),
            persistent_term:put(beamchain_cf_blocks, BlocksCF),
            persistent_term:put(beamchain_cf_block_idx, BlockIdxCF),
            persistent_term:put(beamchain_cf_tx_index, TxIndexCF),
            persistent_term:put(beamchain_cf_meta, MetaCF),
            persistent_term:put(beamchain_cf_undo, UndoCF),
            ok = txindex_boot_marker(DbHandle, MetaCF),
            logger:info("beamchain_db: opened rocksdb at ~s, blocks at ~s (file ~p, pos ~p)",
                        [DbPath, BlocksDir, CurrentFile, CurrentPos]),
            %% Resume a prune compaction a restart interrupted (own process).
            {ok, maybe_start_prune_compaction(0, State)};
        {error, Reason} ->
            logger:error("beamchain_db: failed to open rocksdb: ~p", [Reason]),
            {stop, {db_open_failed, Reason}}
    end.

%% Block storage
handle_call({store_block, Block, _Height}, _From,
            #state{db_handle = Db, cf_blocks = CF} = State) ->
    Hash = block_hash(Block),
    BlockBin = beamchain_serialize:encode_block(Block),
    %% Store block data keyed by hash only.
    %% Height→hash mapping is handled by store_block_index.
    Result = rocksdb:put(Db, CF, Hash, BlockBin, []),
    {reply, Result, State};

handle_call({get_block, Hash}, _From,
            #state{db_handle = Db, cf_blocks = CF} = State) ->
    Result = case rocksdb:get(Db, CF, Hash, []) of
        {ok, BlockBin} ->
            {Block, <<>>} = beamchain_serialize:decode_block(BlockBin),
            {ok, Block};
        not_found ->
            not_found;
        {error, _} = Err ->
            Err
    end,
    {reply, Result, State};

handle_call({get_block_by_height, Height}, _From,
            #state{db_handle = Db, cf_blocks = BlocksCF,
                   cf_block_idx = IdxCF} = State) ->
    HeightKey = encode_height(Height),
    Result = case rocksdb:get(Db, IdxCF, HeightKey, []) of
        {ok, Bin} ->
            %% Block index entries contain: hash(32) | header(80) | ...
            %% Extract the hash from the first 32 bytes
            <<Hash:32/binary, _/binary>> = Bin,
            case rocksdb:get(Db, BlocksCF, Hash, []) of
                {ok, BlockBin} ->
                    {Block, <<>>} = beamchain_serialize:decode_block(BlockBin),
                    {ok, Block};
                not_found ->
                    not_found
            end;
        not_found ->
            not_found
    end,
    {reply, Result, State};

handle_call({has_block, Hash}, _From,
            #state{db_handle = Db, cf_blocks = CF} = State) ->
    Result = case rocksdb:get(Db, CF, Hash, []) of
        {ok, _} -> true;
        not_found -> false
    end,
    {reply, Result, State};

%% UTXO operations
handle_call({store_utxo, Txid, Vout, Utxo}, _From,
            #state{db_handle = Db, cf_chainstate = CF} = State) ->
    Key = encode_outpoint(Txid, Vout),
    Value = encode_utxo(Utxo),
    Result = rocksdb:put(Db, CF, Key, Value, []),
    {reply, Result, State};

handle_call({get_utxo, Txid, Vout}, _From,
            #state{db_handle = Db, cf_chainstate = CF} = State) ->
    Key = encode_outpoint(Txid, Vout),
    Result = case rocksdb:get(Db, CF, Key, []) of
        {ok, Bin} -> {ok, decode_utxo(Bin)};
        not_found -> not_found
    end,
    {reply, Result, State};

handle_call({spend_utxo, Txid, Vout}, _From,
            #state{db_handle = Db, cf_chainstate = CF} = State) ->
    Key = encode_outpoint(Txid, Vout),
    Result = case rocksdb:get(Db, CF, Key, []) of
        {ok, Bin} ->
            Utxo = decode_utxo(Bin),
            rocksdb:delete(Db, CF, Key, []),
            {ok, Utxo};
        not_found ->
            not_found
    end,
    {reply, Result, State};

handle_call({has_utxo, Txid, Vout}, _From,
            #state{db_handle = Db, cf_chainstate = CF} = State) ->
    Key = encode_outpoint(Txid, Vout),
    Result = case rocksdb:get(Db, CF, Key, []) of
        {ok, _} -> true;
        not_found -> false
    end,
    {reply, Result, State};

%% Block index operations
handle_call({store_block_index, Height, Hash, Header, Chainwork, Status, NTx},
            _From, #state{db_handle = Db, cf_block_idx = CF,
                          cf_meta = MetaCF} = State) ->
    HeightKey = encode_height(Height),
    Value = encode_block_index_entry(Hash, Header, Chainwork, Status, NTx),
    %% Reverse index: hash -> height for lookup by hash
    HashKey = <<"blkidx:", Hash/binary>>,
    Result = rocksdb:write(Db, displaced_entry_ops(Db, CF, MetaCF, Height, Hash) ++
                               [{put, CF, HeightKey, Value},
                                {put, MetaCF, HashKey, HeightKey}], []),
    {reply, Result, State};

handle_call({get_block_index, Height}, _From,
            #state{db_handle = Db, cf_block_idx = CF} = State) ->
    HeightKey = encode_height(Height),
    Result = case rocksdb:get(Db, CF, HeightKey, []) of
        {ok, Bin} ->
            Entry = decode_block_index_entry(Bin),
            {ok, Entry#{height => Height}};
        not_found ->
            not_found
    end,
    {reply, Result, State};

handle_call({get_block_index_by_hash, Hash}, _From,
            #state{db_handle = Db, cf_block_idx = CF,
                   cf_meta = MetaCF} = State) ->
    HashKey = <<"blkidx:", Hash/binary>>,
    Result = case rocksdb:get(Db, MetaCF, HashKey, []) of
        {ok, HeightKey} ->
            <<Height:64/big>> = HeightKey,
            case rocksdb:get(Db, CF, HeightKey, []) of
                {ok, Bin} ->
                    case decode_block_index_entry(Bin) of
                        #{hash := Hash} = Entry ->
                            {ok, Entry#{height => Height}};
                        _ ->
                            %% The blkidx:<hash> reverse key is never deleted
                            %% when another block takes over that height (a
                            %% reorg, or a later block after invalidateblock).
                            %% Answering with the block that now owns the
                            %% height made invalidate/reconsider of the old
                            %% block flip the NEW block's status.
                            not_found
                    end;
                not_found ->
                    not_found
            end;
        not_found ->
            not_found
    end,
    {reply, Result, State};

%% Chain tip metadata
handle_call(get_chain_tip, _From,
            #state{db_handle = Db, cf_meta = CF} = State) ->
    Result = case rocksdb:get(Db, CF, <<"chain_tip">>, []) of
        {ok, <<Hash:32/binary, Height:64/big>>} ->
            {ok, #{hash => Hash, height => Height}};
        not_found ->
            not_found
    end,
    {reply, Result, State};

handle_call({set_chain_tip, Hash, Height}, _From,
            #state{db_handle = Db, cf_meta = CF} = State) ->
    Value = <<Hash:32/binary, Height:64/big>>,
    Result = rocksdb:put(Db, CF, <<"chain_tip">>, Value, []),
    {reply, Result, State};

%% Header tip metadata
handle_call(get_header_tip, _From,
            #state{db_handle = Db, cf_meta = CF} = State) ->
    Result = case rocksdb:get(Db, CF, <<"header_tip">>, []) of
        {ok, <<Hash:32/binary, Height:64/big>>} ->
            {ok, #{hash => Hash, height => Height}};
        not_found ->
            not_found
    end,
    {reply, Result, State};

handle_call({set_header_tip, Hash, Height}, _From,
            #state{db_handle = Db, cf_meta = CF} = State) ->
    Value = <<Hash:32/binary, Height:64/big>>,
    Result = rocksdb:put(Db, CF, <<"header_tip">>, Value, []),
    {reply, Result, State};

%% Transaction index
handle_call({store_tx_index, Txid, BlockHash, Height, Position}, _From,
            #state{db_handle = Db, cf_tx_index = CF} = State) ->
    Value = <<BlockHash:32/binary, Height:64/big, Position:32/big>>,
    Result = rocksdb:put(Db, CF, Txid, Value, []),
    {reply, Result, State};

handle_call({get_tx_location, Txid}, _From,
            #state{db_handle = Db, cf_tx_index = CF} = State) ->
    Result = case rocksdb:get(Db, CF, Txid, []) of
        {ok, <<BlockHash:32/binary, Height:64/big, Position:32/big>>} ->
            {ok, #{block_hash => BlockHash, height => Height,
                   position => Position}};
        not_found ->
            not_found
    end,
    {reply, Result, State};

%% Undo data
handle_call({store_undo, BlockHash, UndoData}, _From,
            #state{db_handle = Db, cf_undo = CF} = State) ->
    Result = rocksdb:put(Db, CF, BlockHash, UndoData, []),
    {reply, Result, State};

handle_call({get_undo, BlockHash}, _From,
            #state{db_handle = Db, cf_undo = CF} = State) ->
    Result = case rocksdb:get(Db, CF, BlockHash, []) of
        {ok, UndoData} -> {ok, UndoData};
        not_found -> not_found
    end,
    {reply, Result, State};

handle_call({delete_undo, BlockHash}, _From,
            #state{db_handle = Db, cf_undo = CF} = State) ->
    Result = rocksdb:delete(Db, CF, BlockHash, []),
    {reply, Result, State};

%% Batch writes
handle_call({write_batch, Ops}, _From, State) ->
    WriteActions = lists:map(fun(Op) -> resolve_batch_op(Op, State) end, Ops),
    Result = rocksdb:write(State#state.db_handle, WriteActions, []),
    {reply, Result, State};

%% Atomic block connect: block data + block index + tx index in one WriteBatch
handle_call({atomic_connect_writes, Block, Height, Chainwork, BlockHash, Status},
            _From, #state{db_handle = Db, cf_blocks = BlocksCF,
                          cf_block_idx = IdxCF, cf_meta = MetaCF,
                          cf_tx_index = TxCF} = State) ->
    %% 1. Block data (keyed by hash)
    Hash = block_hash(Block),
    BlockBin = beamchain_serialize:encode_block(Block),
    BlockOp = {put, BlocksCF, Hash, BlockBin},

    %% 2. Block index (height -> entry)
    HeightKey = encode_height(Height),
    NTx = length(Block#block.transactions),
    IdxValue = encode_block_index_entry(BlockHash, Block#block.header,
                                        Chainwork, Status, NTx),
    IdxOp = {put, IdxCF, HeightKey, IdxValue},

    %% 3. Reverse index (hash -> height)
    RevKey = <<"blkidx:", BlockHash/binary>>,
    RevOp = {put, MetaCF, RevKey, HeightKey},

    %% 4. Tx index entries + the index's best-block marker — only when
    %% txindex is enabled (Core: -txindex, DEFAULT_TXINDEX=false). Since
    %% ARCH-2 BC-1 the default is OFF; see beamchain_config:txindex_enabled/0
    %% and txindex_boot_marker/2 for how an off period is recorded so a
    %% partial index is never reported as synced.
    TxOps = case beamchain_config:txindex_enabled() of
                true  -> [txindex_best_op(MetaCF, BlockHash, Height)
                          | build_tx_index_ops(Block#block.transactions, BlockHash,
                                               Height, 0, TxCF, [])];
                false -> []
            end,

    AllOps = [BlockOp, IdxOp, RevOp | TxOps] ++
        displaced_entry_ops(Db, IdxCF, MetaCF, Height, BlockHash),
    Result = rocksdb:write(Db, AllOps, []),
    {reply, Result, State};

%% Generic metadata
handle_call({get_meta, Key}, _From,
            #state{db_handle = Db, cf_meta = CF} = State) ->
    Result = case rocksdb:get(Db, CF, Key, []) of
        {ok, Value} -> {ok, Value};
        not_found -> not_found
    end,
    {reply, Result, State};

handle_call({put_meta, Key, Value}, _From,
            #state{db_handle = Db, cf_meta = CF} = State) ->
    Result = rocksdb:put(Db, CF, Key, Value, []),
    {reply, Result, State};

%% Database stats
handle_call(get_db_stats, _From,
            #state{db_handle = Db, data_dir = DataDir} = State) ->
    Stats = #{
        data_dir => DataDir,
        rocksdb_stats => case rocksdb:stats(Db) of
            {ok, S} -> S;
            _ -> <<"unavailable">>
        end
    },
    {reply, Stats, State};

%% Flat file block storage
handle_call({write_block_flat, Block, _Height}, _From, State) ->
    case do_write_block_flat(Block, State) of
        {ok, Location, NewState} ->
            {reply, {ok, Location}, NewState};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_call({read_block_flat, Hash}, _From, State) ->
    %% Check if block is pruned first
    case check_block_pruned(Hash, State) of
        true ->
            {reply, {error, block_pruned}, State};
        false ->
            Result = do_read_block_flat(Hash, State),
            {reply, Result, State}
    end;

handle_call(get_block_file_info, _From,
            #state{blocks_dir = BlocksDir, current_file = CurrentFile,
                   current_pos = CurrentPos, prune_target = PruneTarget,
                   pruned_files = PrunedFiles, file_info = FileInfo} = State) ->
    Info = #{
        blocks_dir => BlocksDir,
        current_file => CurrentFile,
        current_pos => CurrentPos,
        max_file_size => ?MAX_BLOCKFILE_SIZE,
        index_size => ets:info(?BLOCK_INDEX_ETS, size),
        prune_target_mb => PruneTarget div (1024 * 1024),
        pruned_file_count => sets:size(PrunedFiles),
        tracked_files => maps:size(FileInfo)
    },
    {reply, Info, State};

%% Pruning operations: one bounded step per call (see prune_steps/2).
handle_call({prune_step, Mode}, _From, State) ->
    case do_prune_step(Mode, State) of
        {ok, Reply, NewState} ->
            {reply, {ok, Reply}, NewState};
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_call({is_block_pruned, Hash}, _From, State) ->
    Result = check_body_pruned(Hash, State),
    {reply, Result, State};

handle_call({history_floor, Tip}, _From, State) ->
    {reply, compute_history_floor(Tip, State), State};

handle_call(get_prune_state, _From,
            #state{prune_target = TargetBytes,
                   prune_manual_mode = ManualMode,
                   prune_last_height = Last,
                   reclaim_pending = Pending,
                   compactor = Compactor} = State) ->
    Enabled = TargetBytes > 0,
    %% AutomaticPruning is true iff prune mode is on AND it's not the
    %% manual-only sentinel.  Mirrors Core's getblockchaininfo `automatic_pruning`.
    Automatic = Enabled andalso (not ManualMode),
    %% prune_height: first height whose body is still held, all lower
    %% ones pruned. Core getblockchaininfo: GetPruneHeight() + 1, or 0
    %% when nothing is pruned.
    PruneHeight = case Last of
        0 -> 0;
        _ -> Last + 1
    end,
    %% target_bytes is reported as 0 for manual-only mode (matches
    %% Core's `prune_target_size` which is the *automatic* MiB target).
    ReportedTargetBytes = case ManualMode of
        true  -> 0;
        false -> TargetBytes
    end,
    {reply, #{
        enabled           => Enabled,
        manual_mode       => ManualMode,
        automatic_pruning => Automatic,
        target_bytes      => ReportedTargetBytes,
        prune_height      => PruneHeight,
        last_pruned       => Last,
        reclaim_pending   => Pending,
        compacting        => Compactor =/= undefined
    }, State};

%% Update block index status (for invalidateblock/reconsiderblock)
handle_call({update_block_status, Hash, NewStatus}, _From,
            #state{db_handle = Db, cf_block_idx = CF, cf_meta = MetaCF} = State) ->
    %% First look up the height from the reverse index
    HashKey = <<"blkidx:", Hash/binary>>,
    Result = case rocksdb:get(Db, MetaCF, HashKey, []) of
        {ok, HeightKey} ->
            %% Get the current entry
            case rocksdb:get(Db, CF, HeightKey, []) of
                {ok, Bin} ->
                    Entry = decode_block_index_entry(Bin),
                    %% Re-encode with new status, preserving existing NTx
                    case Entry of
                        #{hash := Hash, header := Header, chainwork := Chainwork,
                          n_tx := NTx} ->
                            NewValue = encode_block_index_entry(
                                         Hash, Header, Chainwork, NewStatus, NTx),
                            case rocksdb:put(Db, CF, HeightKey, NewValue, []) of
                                ok -> ok;
                                Error -> Error
                            end;
                        _ ->
                            %% Stale reverse key: the height now belongs to
                            %% a different block — never rewrite ITS status.
                            {error, block_index_stale}
                    end;
                not_found ->
                    {error, block_index_not_found}
            end;
        not_found ->
            {error, block_not_found}
    end,
    {reply, Result, State};

%% Raise-only status write (RaiseValidity / |= flags). See raise_block_status/3.
handle_call({raise_block_status, Hash, Level, Flags}, _From,
            #state{db_handle = Db, cf_block_idx = CF, cf_meta = MetaCF} = State) ->
    HashKey = <<"blkidx:", Hash/binary>>,
    Result = case rocksdb:get(Db, MetaCF, HashKey, []) of
        {ok, HeightKey} ->
            case rocksdb:get(Db, CF, HeightKey, []) of
                {ok, Bin} ->
                    case decode_block_index_entry(Bin) of
                        #{hash := Hash, header := Header, chainwork := Chainwork,
                          status := Old, n_tx := NTx} ->
                            case raised_status(Old, Level, Flags) of
                                Old ->
                                    ok;
                                New ->
                                    rocksdb:put(Db, CF, HeightKey,
                                                encode_block_index_entry(
                                                  Hash, Header, Chainwork, New, NTx),
                                                [])
                            end;
                        _ ->
                            {error, block_index_stale}
                    end;
                not_found ->
                    {error, block_index_not_found}
            end;
        not_found ->
            {error, block_not_found}
    end,
    {reply, Result, State};

%% Get all block indexes (for finding descendants during invalidation)
handle_call(get_all_block_indexes, _From,
            #state{db_handle = Db, cf_block_idx = CF} = State) ->
    %% Iterate over all block index entries
    Result = case rocksdb:iterator(Db, CF, []) of
        {ok, Iter} ->
            Entries = collect_block_indexes(rocksdb:iterator_move(Iter, first), Iter, []),
            rocksdb:iterator_close(Iter),
            {ok, Entries};
        Error ->
            Error
    end,
    {reply, Result, State};

%% Side-branch (off-active-chain) block index, hash-keyed in meta CF.
handle_call({store_side_branch_index, Hash, Entry}, _From,
            #state{db_handle = Db, cf_meta = MetaCF} = State) ->
    Key = <<"sbidx:", Hash/binary>>,
    Value = encode_side_branch_index_entry(Hash, Entry),
    Result = rocksdb:put(Db, MetaCF, Key, Value, []),
    {reply, Result, State};

handle_call({get_side_branch_index, Hash}, _From,
            #state{db_handle = Db, cf_meta = MetaCF} = State) ->
    Key = <<"sbidx:", Hash/binary>>,
    Result = case rocksdb:get(Db, MetaCF, Key, []) of
        {ok, Bin} ->
            {ok, decode_side_branch_index_entry(Bin)};
        not_found ->
            not_found
    end,
    {reply, Result, State};

handle_call({delete_side_branch_index, Hash}, _From,
            #state{db_handle = Db, cf_meta = MetaCF} = State) ->
    Key = <<"sbidx:", Hash/binary>>,
    Result = rocksdb:delete(Db, MetaCF, Key, []),
    {reply, Result, State};

handle_call(get_all_side_branch_indexes, _From,
            #state{db_handle = Db, cf_meta = MetaCF} = State) ->
    Result = case rocksdb:iterator(Db, MetaCF, []) of
        {ok, Iter} ->
            Entries = collect_side_branch_indexes(
                        rocksdb:iterator_move(Iter, {seek, <<"sbidx:">>}),
                        Iter, []),
            rocksdb:iterator_close(Iter),
            {ok, Entries};
        Error ->
            Error
    end,
    {reply, Result, State};

handle_call(_Request, _From, State) ->
    {reply, {error, not_implemented}, State}.

handle_cast({trigger_pruning, _Height},
            #state{prune_manual_mode = true} = State) ->
    %% Manual-only mode (-prune=1): the auto cast is a no-op, only
    %% pruneblockchain RPC fires prunes. Mirrors Core's IsPruneMode +
    %% fAutoPrune split (validation.cpp `FindFilesToPruneAutomatic`
    %% vs `FindFilesToPruneManual`).
    {noreply, State};

handle_cast({trigger_pruning, _Height}, #state{prune_target = PruneTarget} = State)
  when PruneTarget > 0 ->
    %% One bounded step; if more is due, queue the next one behind
    %% whatever else is waiting on this server. The step itself reads the
    %% flushed tip and the keep window, so _Height is only the wake-up.
    case do_prune_step(auto, State) of
        {ok, #{pruned_count := N, more := More} = R, NewState} ->
            case N > 0 of
                true ->
                    logger:info("beamchain_db: pruned ~p block(s), last "
                                "pruned height now ~p",
                                [N, maps:get(last_pruned, R)]);
                false -> ok
            end,
            case More of
                true -> gen_server:cast(self(), {trigger_pruning, 0});
                false -> ok
            end,
            {noreply, NewState};
        {error, Reason} ->
            logger:warning("beamchain_db: prune step failed: ~p", [Reason]),
            {noreply, State}
    end;

handle_cast({trigger_pruning, _Height}, State) ->
    %% Pruning disabled
    {noreply, State};

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', Ref, process, Pid, Why},
            #state{compactor = {Pid, Ref, Covered}} = State) ->
    %% The compaction covered the deletes that were pending when it
    %% started; later deletes stay pending for the next one.
    case Why of
        normal -> ok;
        _ -> logger:warning("beamchain_db: prune compaction exited: ~p", [Why])
    end,
    Pending = case Why of
        normal -> erlang:max(0, State#state.reclaim_pending - Covered);
        _ -> State#state.reclaim_pending
    end,
    _ = (catch rocksdb:put(State#state.db_handle, State#state.cf_meta,
                           ?PRUNE_RECLAIM_KEY, <<Pending:64/big>>, [])),
    State1 = State#state{compactor = undefined, reclaim_pending = Pending},
    {noreply, case Why of
                  normal -> maybe_start_prune_compaction(?PRUNE_COMPACT_MIN_BYTES, State1);
                  _ -> State1
              end};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, #state{db_handle = undefined}) ->
    _ = persistent_term:erase(beamchain_db_block_cache),
    ok;
terminate(_Reason, #state{db_handle = DbHandle, write_fd = WriteFd,
                          blocks_dir = BlocksDir} = State) ->
    logger:info("beamchain_db: closing rocksdb"),
    %% A running compaction holds the DB open past rocksdb:close/1, and a
    %% restarted beamchain_db could then not take the LOCK. End it first.
    stop_prune_compaction(State),
    %% Close write file descriptor
    case WriteFd of
        undefined -> ok;
        Fd -> file:close(Fd)
    end,
    %% Persist block index to disk
    case BlocksDir of
        undefined -> ok;
        _ -> persist_block_index(BlocksDir)
    end,
    _ = persistent_term:erase(beamchain_db_block_cache),
    rocksdb:close(DbHandle),
    ok.

%%% ===================================================================
%%% Internal helpers
%%% ===================================================================

%% @doc Encode height as 8-byte big-endian for sorted storage
encode_height(Height) ->
    <<Height:64/big>>.

%% @doc Compute block hash
block_hash(#block{hash = Hash}) when is_binary(Hash), byte_size(Hash) =:= 32 ->
    Hash;
block_hash(#block{header = Header}) ->
    beamchain_serialize:block_hash(Header).

%% @doc Encode outpoint as key: txid(32) ++ vout(4 big-endian)
encode_outpoint(Txid, Vout) ->
    <<Txid:32/binary, Vout:32/big>>.

%% @doc Encode a UTXO record to binary for storage
%% Format: value(8 LE) | height(4 LE) | is_coinbase(1) | script_pubkey(rest)
encode_utxo(#utxo{value = Value, script_pubkey = Script,
                  is_coinbase = IsCoinbase, height = Height}) ->
    CoinbaseFlag = case IsCoinbase of true -> 1; false -> 0 end,
    <<Value:64/little, Height:32/little, CoinbaseFlag:8, Script/binary>>.

%% @doc Decode a UTXO from stored binary
decode_utxo(<<Value:64/little, Height:32/little, CoinbaseFlag:8,
              Script/binary>>) ->
    #utxo{
        value = Value,
        script_pubkey = Script,
        is_coinbase = CoinbaseFlag =:= 1,
        height = Height
    }.

%% @doc Encode a block index entry.
%% Format: Hash (32) | HeaderBin (80) | CWLen (2) | Chainwork (variable) | Status (4) | NTx (4)
%% NTx is 0 for header-only entries (stored before the full block arrives).
encode_block_index_entry(Hash, Header, Chainwork, Status, NTx) ->
    HeaderBin = beamchain_serialize:encode_block_header(Header),
    CWLen = byte_size(Chainwork),
    <<Hash:32/binary, HeaderBin:80/binary,
      CWLen:16/big, Chainwork:CWLen/binary,
      Status:32/little, NTx:32/big>>.

%% @doc Build tx_index write ops for atomic batch.
%% Returns [{put, TxCF, Txid, Value}] for each transaction.
build_tx_index_ops([], _BlockHash, _Height, _Pos, _CF, Acc) ->
    lists:reverse(Acc);
build_tx_index_ops([Tx | Rest], BlockHash, Height, Pos, CF, Acc) ->
    Txid = beamchain_serialize:tx_hash(Tx),
    Value = <<BlockHash:32/binary, Height:64/big, Pos:32/big>>,
    build_tx_index_ops(Rest, BlockHash, Height, Pos + 1, CF,
                       [{put, CF, Txid, Value} | Acc]).

%% @doc Decode a block index entry (supports both old and new formats with optional NTx field)
decode_block_index_entry(<<Hash:32/binary, HeaderBin:80/binary,
                           CWLen:16/big, Rest/binary>>) ->
    {Header, <<>>} = beamchain_serialize:decode_block_header(HeaderBin),
    case Rest of
        <<Chainwork:CWLen/binary, Status:32/little, NTx:32/big>> ->
            %% New format with NTx
            #{hash => Hash, header => Header,
              chainwork => Chainwork, status => Status, n_tx => NTx};
        <<Chainwork:CWLen/binary, Status:32/little>> ->
            %% Old format without NTx - default to 0
            #{hash => Hash, header => Header,
              chainwork => Chainwork, status => Status, n_tx => 0};
        _ ->
            error({invalid_block_index_entry, Rest})
    end.

%% @doc Collect all block index entries from iterator
collect_block_indexes({error, _}, _Iter, Acc) ->
    lists:reverse(Acc);
collect_block_indexes({ok, Key, Value}, Iter, Acc) ->
    <<Height:64/big>> = Key,
    Entry = decode_block_index_entry(Value),
    collect_block_indexes(rocksdb:iterator_move(Iter, next), Iter,
                          [Entry#{height => Height} | Acc]).

%% @doc Encode a side-branch index entry. Includes height inline since
%% the key is the hash, not a height key.
%% Format: Height (8) | Hash (32) | HeaderBin (80) | CWLen (2)
%%       | Chainwork (variable) | Status (4) | NTx (4)
encode_side_branch_index_entry(Hash, #{height := Height, header := Header,
                                       chainwork := Chainwork,
                                       status := Status,
                                       n_tx := NTx}) ->
    HeaderBin = beamchain_serialize:encode_block_header(Header),
    CWLen = byte_size(Chainwork),
    <<Height:64/big, Hash:32/binary, HeaderBin:80/binary,
      CWLen:16/big, Chainwork:CWLen/binary,
      Status:32/little, NTx:32/big>>.

%% @doc Decode a side-branch index entry.
decode_side_branch_index_entry(<<Height:64/big, Hash:32/binary,
                                  HeaderBin:80/binary, CWLen:16/big,
                                  Rest/binary>>) ->
    {Header, <<>>} = beamchain_serialize:decode_block_header(HeaderBin),
    case Rest of
        <<Chainwork:CWLen/binary, Status:32/little, NTx:32/big>> ->
            #{hash => Hash, height => Height, header => Header,
              chainwork => Chainwork, status => Status, n_tx => NTx};
        _ ->
            error({invalid_side_branch_index_entry, Rest})
    end.

%% @doc Collect side-branch index entries while iterating the meta CF.
%% Stops once the key prefix is no longer "sbidx:".
collect_side_branch_indexes({error, _}, _Iter, Acc) ->
    lists:reverse(Acc);
collect_side_branch_indexes({ok, <<"sbidx:", _/binary>>, Value}, Iter, Acc) ->
    Entry = decode_side_branch_index_entry(Value),
    collect_side_branch_indexes(rocksdb:iterator_move(Iter, next), Iter,
                                [Entry | Acc]);
collect_side_branch_indexes({ok, _OtherKey, _Value}, _Iter, Acc) ->
    %% Iterator moved past the "sbidx:" prefix range — stop.
    lists:reverse(Acc).

%% @doc Resolve a batch operation's CF name to a CF handle
resolve_batch_op({put, CF, Key, Value}, State) ->
    {put, cf_handle(CF, State), Key, Value};
resolve_batch_op({delete, CF, Key}, State) ->
    {delete, cf_handle(CF, State), Key}.

%% @doc Map column family name atom to handle
cf_handle(blocks, #state{cf_blocks = H}) -> H;
cf_handle(block_index, #state{cf_block_idx = H}) -> H;
cf_handle(chainstate, #state{cf_chainstate = H}) -> H;
cf_handle(tx_index, #state{cf_tx_index = H}) -> H;
cf_handle(meta, #state{cf_meta = H}) -> H;
cf_handle(undo, #state{cf_undo = H}) -> H.

%%% ===================================================================
%%% Flat file block storage helpers
%%% ===================================================================

%% @doc Find current blockfile number and write position.
%% Scans for existing blk*.dat files and returns the highest file
%% number and its current size. If no files exist, returns {0, 0}.
-spec find_current_blockfile(string()) ->
    {non_neg_integer(), non_neg_integer()}.
find_current_blockfile(BlocksDir) ->
    %% Find all blk*.dat files
    Pattern = filename:join(BlocksDir, "blk*.dat"),
    Files = filelib:wildcard(Pattern),
    case Files of
        [] ->
            {0, 0};
        _ ->
            %% Extract file numbers and find max
            FileNums = lists:filtermap(fun(Path) ->
                Basename = filename:basename(Path, ".dat"),
                case Basename of
                    "blk" ++ NumStr ->
                        case catch list_to_integer(NumStr) of
                            N when is_integer(N) -> {true, N};
                            _ -> false
                        end;
                    _ -> false
                end
            end, Files),
            case FileNums of
                [] -> {0, 0};
                _ ->
                    MaxFile = lists:max(FileNums),
                    FilePath = blockfile_path(BlocksDir, MaxFile),
                    case file:read_file_info(FilePath) of
                        {ok, #file_info{size = Size}} -> {MaxFile, Size};
                        _ -> {MaxFile, 0}
                    end
            end
    end.

%% @doc Generate path to a block file.
-spec blockfile_path(string(), non_neg_integer()) -> string().
blockfile_path(BlocksDir, FileNum) ->
    Filename = io_lib:format("blk~5..0B.dat", [FileNum]),
    filename:join(BlocksDir, lists:flatten(Filename)).

%% @doc Write a block to flat file storage.
%% Format: <<Magic:4/binary, Size:32/little, BlockData/binary>>
-spec do_write_block_flat(#block{}, #state{}) ->
    {ok, {non_neg_integer(), non_neg_integer(), non_neg_integer()}, #state{}} |
    {error, term()}.
do_write_block_flat(Block, #state{blocks_dir = BlocksDir,
                                   current_file = CurrentFile,
                                   current_pos = CurrentPos,
                                   write_fd = WriteFd0,
                                   network_magic = Magic} = State) ->
    Hash = block_hash(Block),
    BlockData = beamchain_serialize:encode_block(Block),
    BlockSize = byte_size(BlockData),
    %% Header: 4-byte magic + 4-byte size (little-endian)
    HeaderSize = 8,
    TotalSize = HeaderSize + BlockSize,

    %% Check if we need to start a new file
    {FileNum, WritePos, WriteFd1, State1} =
        case CurrentPos + TotalSize > ?MAX_BLOCKFILE_SIZE of
            true ->
                %% Close current file, open new one
                case WriteFd0 of
                    undefined -> ok;
                    OldFd -> file:close(OldFd)
                end,
                NewFileNum = CurrentFile + 1,
                {NewFileNum, 0, undefined,
                 State#state{current_file = NewFileNum, current_pos = 0,
                             write_fd = undefined}};
            false ->
                {CurrentFile, CurrentPos, WriteFd0, State}
        end,

    %% Ensure we have an open file descriptor
    case WriteFd1 of
        undefined ->
            FilePath = blockfile_path(BlocksDir, FileNum),
            case file:open(FilePath, [raw, binary, append]) of
                {ok, NewFd} ->
                    write_block_data(NewFd, Magic, BlockSize, BlockData, Hash,
                                     FileNum, WritePos, State1);
                {error, Reason} ->
                    {error, {open_failed, Reason}}
            end;
        ExistingFd ->
            write_block_data(ExistingFd, Magic, BlockSize, BlockData, Hash,
                             FileNum, WritePos, State1)
    end.

%% @doc Helper to actually write block data and update state.
-spec write_block_data(file:fd(), binary(), non_neg_integer(), binary(),
                        binary(), non_neg_integer(), non_neg_integer(),
                        #state{}) ->
    {ok, {non_neg_integer(), non_neg_integer(), non_neg_integer()}, #state{}} |
    {error, term()}.
write_block_data(Fd, Magic, BlockSize, BlockData, Hash, FileNum, WritePos, State) ->
    %% Write header: magic + size (little-endian)
    Header = <<Magic:4/binary, BlockSize:32/little>>,
    case file:write(Fd, Header) of
        ok ->
            case file:write(Fd, BlockData) of
                ok ->
                    TotalSize = 8 + BlockSize,
                    %% Store in ETS index: Hash -> {FileNum, Offset, Size}
                    %% Offset points to start of block data (after header)
                    DataOffset = WritePos + 8,
                    ets:insert(?BLOCK_INDEX_ETS, {Hash, {FileNum, DataOffset, BlockSize}}),
                    NewPos = WritePos + TotalSize,
                    Location = {FileNum, DataOffset, BlockSize},
                    {ok, Location, State#state{current_pos = NewPos, write_fd = Fd}};
                {error, Reason} ->
                    {error, {write_failed, Reason}}
            end;
        {error, Reason} ->
            {error, {write_header_failed, Reason}}
    end.

%% @doc Read a block from flat file storage by hash.
-spec do_read_block_flat(binary(), #state{}) ->
    {ok, #block{}} | not_found | {error, term()}.
do_read_block_flat(Hash, #state{blocks_dir = BlocksDir, network_magic = Magic}) ->
    case ets:lookup(?BLOCK_INDEX_ETS, Hash) of
        [{Hash, {FileNum, Offset, Size}}] ->
            FilePath = blockfile_path(BlocksDir, FileNum),
            case file:open(FilePath, [raw, binary, read]) of
                {ok, Fd} ->
                    Result = try
                        %% Read block data from offset
                        case file:pread(Fd, Offset, Size) of
                            {ok, BlockData} when byte_size(BlockData) =:= Size ->
                                %% Verify magic by reading header (offset - 8)
                                case file:pread(Fd, Offset - 8, 8) of
                                    {ok, <<ReadMagic:4/binary, ReadSize:32/little>>} ->
                                        case ReadMagic =:= Magic andalso ReadSize =:= Size of
                                            true ->
                                                {Block, <<>>} = beamchain_serialize:decode_block(BlockData),
                                                {ok, Block};
                                            false ->
                                                {error, {magic_mismatch, ReadMagic, Magic}}
                                        end;
                                    {ok, _} ->
                                        {error, invalid_header};
                                    eof ->
                                        {error, unexpected_eof};
                                    {error, Reason} ->
                                        {error, {pread_header_failed, Reason}}
                                end;
                            {ok, _} ->
                                {error, size_mismatch};
                            eof ->
                                {error, unexpected_eof};
                            {error, Reason} ->
                                {error, {pread_failed, Reason}}
                        end
                    catch
                        _:Err ->
                            {error, {decode_failed, Err}}
                    after
                        file:close(Fd)
                    end,
                    Result;
                {error, Reason} ->
                    {error, {open_failed, Reason}}
            end;
        [] ->
            not_found
    end.

%% @doc Persist block index ETS table to disk.
-spec persist_block_index(string()) -> ok | {error, term()}.
persist_block_index(BlocksDir) ->
    IndexPath = filename:join(BlocksDir, "block_index.ets"),
    case ets:tab2file(?BLOCK_INDEX_ETS, IndexPath) of
        ok ->
            logger:info("beamchain_db: persisted block index to ~s", [IndexPath]),
            ok;
        {error, Reason} ->
            logger:error("beamchain_db: failed to persist block index: ~p", [Reason]),
            {error, Reason}
    end.

%%% ===================================================================
%%% Pruning helpers
%%% ===================================================================

%% @doc Load the set of pruned file numbers from metadata.
-spec load_pruned_files(rocksdb:db_handle(), rocksdb:cf_handle()) ->
    sets:set(non_neg_integer()).
load_pruned_files(Db, MetaCF) ->
    case rocksdb:get(Db, MetaCF, <<"pruned_files">>, []) of
        {ok, Bin} ->
            try binary_to_term(Bin)
            catch _:_ -> sets:new()
            end;
        not_found ->
            sets:new()
    end.

%% @doc Scan block files to build file info map.
-spec scan_block_files(string(), non_neg_integer()) ->
    #{non_neg_integer() => #{size => non_neg_integer()}}.
scan_block_files(BlocksDir, MaxFile) ->
    scan_block_files(BlocksDir, 0, MaxFile, #{}).

scan_block_files(_BlocksDir, N, MaxFile, Acc) when N > MaxFile ->
    Acc;
scan_block_files(BlocksDir, N, MaxFile, Acc) ->
    FilePath = blockfile_path(BlocksDir, N),
    case file:read_file_info(FilePath) of
        {ok, #file_info{size = Size}} ->
            Info = #{size => Size},
            scan_block_files(BlocksDir, N + 1, MaxFile, Acc#{N => Info});
        {error, _} ->
            %% File doesn't exist, skip it
            scan_block_files(BlocksDir, N + 1, MaxFile, Acc)
    end.

%% @doc Check if a block has been pruned by looking up its file number.
-spec check_block_pruned(binary(), #state{}) -> boolean().
check_block_pruned(Hash, #state{pruned_files = PrunedFiles}) ->
    case ets:lookup(?BLOCK_INDEX_ETS, Hash) of
        [{Hash, {FileNum, _Offset, _Size}}] ->
            sets:is_element(FileNum, PrunedFiles);
        [{Hash, {FileNum, _Offset, _Size, pruned}}] ->
            %% Explicitly marked as pruned
            true orelse sets:is_element(FileNum, PrunedFiles);
        [] ->
            %% Block not in index - could be pruned or never stored
            false
    end.

%% @doc Get the current chain height from meta.
-spec get_current_height(rocksdb:db_handle(), rocksdb:cf_handle()) ->
    non_neg_integer() | undefined.
get_current_height(Db, MetaCF) ->
    case rocksdb:get(Db, MetaCF, <<"chain_tip">>, []) of
        {ok, <<_Hash:32/binary, Height:64/big>>} -> Height;
        not_found -> undefined
    end.

%%% -------------------------------------------------------------------
%%% Body pruning (CF_BLOCKS + CF_UNDO)
%%%
%%% Core prunes whole blk/rev file pairs (BlockManager::FindFilesToPrune /
%%% FindFilesToPruneManual, node/blockstorage.cpp). beamchain never writes
%%% blk/rev files: a body is one CF_BLOCKS value and its undo one CF_UNDO
%%% value, both keyed by block hash. So the unit here is one height, walked
%%% upward from prune_last_height + 1, with Core's limits:
%%%   * never above flushed_tip - MIN_BLOCKS_TO_KEEP (288). The flushed tip
%%%     (meta chain_tip) is <= the live tip, and boot roll-forward replays
%%%     the bodies above it, so this keeps both the reorg window and the
%%%     crash-recovery range;
%%%   * auto mode only once the flushed tip is above PruneAfterHeight, and
%%%     only while usage + 17 MiB >= target;
%%%   * genesis is never deleted.
%%% Keys are hashes, so a pruned prefix is not a key range and
%%% DeleteFilesInRange cannot drop it; the deletes are point tombstones and
%%% a whole-CF compaction (in a separate process) gives the space back.
%%% -------------------------------------------------------------------

load_prune_last_height(Db, MetaCF) ->
    case rocksdb:get(Db, MetaCF, ?PRUNE_LAST_KEY, []) of
        {ok, <<H:64/big>>} -> H;
        _ -> 0
    end.

%% Core CChainParams::PruneAfterHeight (kernel/chainparams.cpp): 100000 on
%% mainnet, 1000 on testnet3/testnet4/signet/regtest.
-spec prune_after_height() -> non_neg_integer().
prune_after_height() ->
    case catch beamchain_config:network() of
        mainnet -> 100000;
        _ -> 1000
    end.

step_reply(Count, Eff, Last, More) ->
    #{pruned_count => Count, effective_height => Eff,
      last_pruned => Last, more => More}.

-spec do_prune_step(auto | {manual, non_neg_integer()}, #state{}) ->
    {ok, map(), #state{}} | {error, term()}.
do_prune_step(auto, #state{prune_target = 0, prune_manual_mode = false,
                           prune_last_height = Last} = State) ->
    {ok, step_reply(0, 0, Last, false), State};
do_prune_step({manual, _}, #state{prune_target = 0, prune_manual_mode = false}) ->
    {error, prune_disabled};
do_prune_step(auto, #state{prune_manual_mode = true,
                           prune_last_height = Last} = State) ->
    %% -prune=1: only pruneblockchain prunes (Core: fAutoPrune off).
    {ok, step_reply(0, 0, Last, false), State};
do_prune_step(Mode, #state{db_handle = Db, cf_meta = MetaCF,
                           prune_last_height = Last} = State) ->
    case get_current_height(Db, MetaCF) of
        Flushed when is_integer(Flushed), Flushed > ?REORG_SAFETY_BLOCKS ->
            KeepFloor = Flushed - ?REORG_SAFETY_BLOCKS,
            case Mode of
                auto ->
                    case Flushed =< prune_after_height() of
                        true ->
                            {ok, step_reply(0, 0, Last, false), State};
                        false ->
                            Usage = prune_usage(State),
                            prune_walk(KeepFloor, KeepFloor, Usage,
                                       State#state.prune_target,
                                       ?PRUNE_COMPACT_MIN_BYTES, State)
                    end;
                {manual, Target} ->
                    Upto = erlang:min(Target, KeepFloor),
                    prune_walk(Upto, Upto, 0, manual, 0, State)
            end;
        _ ->
            {ok, step_reply(0, 0, Last, false), State}
    end.

prune_walk(Upto, Eff, Usage, Target, CompactMin,
           #state{db_handle = Db, cf_blocks = BlocksCF, cf_undo = UndoCF,
                  cf_block_idx = IdxCF, cf_meta = MetaCF,
                  prune_last_height = Last} = State) ->
    SizeFun = fun(H) -> held_bytes_at(Db, IdxCF, BlocksCF, UndoCF, H) end,
    {NewLast, Items, Freed0, Status} =
        plan_prune(Last + 1, Upto, Usage, Target, ?PRUNE_STEP_HEIGHTS, SizeFun),
    More = Status =:= more,
    case NewLast > Last of
        false ->
            {ok, step_reply(0, Eff, Last, false),
             maybe_start_prune_compaction(CompactMin, State)};
        true ->
            {SideItems, SideFreed} =
                side_branch_prune_items(Db, BlocksCF, UndoCF, MetaCF, NewLast),
            Pending = State#state.reclaim_pending + Freed0 + SideFreed,
            Ops = lists:append([[{delete, BlocksCF, Hash}, {delete, UndoCF, Hash}]
                                || {_H, Hash} <- Items ++ SideItems])
                  ++ [{put, MetaCF, ?PRUNE_LAST_KEY, <<NewLast:64/big>>},
                      {put, MetaCF, ?PRUNE_RECLAIM_KEY, <<Pending:64/big>>}],
            case rocksdb:write(Db, Ops, []) of
                ok ->
                    State1 = State#state{prune_last_height = NewLast,
                                         reclaim_pending = Pending},
                    State2 = case More of
                        true -> State1;
                        false -> maybe_start_prune_compaction(CompactMin, State1)
                    end,
                    {ok, step_reply(length(Items), Eff, NewLast, More), State2};
                {error, _} = Err ->
                    Err
            end
    end.

%% @doc Pure prune planner. Walks heights From..Upto, at most Steps of
%% them and about ?PRUNE_STEP_BYTES of data, and stops early once Target
%% is met (Core: stop when
%% usage + buffer < target). Target `manual` never stops early.
%% SizeFun(H) -> {ok, Hash, Bytes} for a height whose body or undo is held,
%% `none` for one that holds neither (a snapshot hole: nothing to delete,
%% but it still counts as pruned).
%% Returns {LastHeightCovered, [{H, Hash}], BytesFreed, done | more}.
-spec plan_prune(non_neg_integer(), integer(), non_neg_integer(),
                 non_neg_integer() | manual, non_neg_integer(),
                 fun((non_neg_integer()) ->
                         {ok, binary(), non_neg_integer()} | none)) ->
    {non_neg_integer(), [{non_neg_integer(), binary()}], non_neg_integer(),
     done | more}.
plan_prune(From0, Upto, Usage, Target, Steps, SizeFun) ->
    From = erlang:max(From0, 1),                 %% genesis is never pruned
    plan_prune(From, Upto, Usage, Target, Steps, SizeFun, From - 1, [], 0).

plan_prune(H, Upto, _U, _T, _S, _F, LastH, Acc, Freed) when H > Upto ->
    {LastH, lists:reverse(Acc), Freed, done};
plan_prune(_H, _Upto, U, T, _S, _F, LastH, Acc, Freed)
  when is_integer(T), U + ?PRUNE_BUFFER_BYTES < T ->
    {LastH, lists:reverse(Acc), Freed, done};
plan_prune(_H, _Upto, _U, _T, 0, _F, LastH, Acc, Freed) ->
    {LastH, lists:reverse(Acc), Freed, more};
plan_prune(_H, _Upto, _U, _T, _S, _F, LastH, Acc, Freed)
  when Freed >= ?PRUNE_STEP_BYTES ->
    {LastH, lists:reverse(Acc), Freed, more};
plan_prune(H, Upto, U, T, S, F, _LastH, Acc, Freed) ->
    case F(H) of
        {ok, Hash, Bytes} ->
            plan_prune(H + 1, Upto, erlang:max(0, U - Bytes), T, S - 1, F,
                       H, [{H, Hash} | Acc], Freed + Bytes);
        none ->
            plan_prune(H + 1, Upto, U, T, S - 1, F, H, Acc, Freed)
    end.

held_bytes_at(Db, IdxCF, BlocksCF, UndoCF, H) ->
    case rocksdb:get(Db, IdxCF, encode_height(H), []) of
        {ok, <<Hash:32/binary, _/binary>>} ->
            held_bytes_of(Db, BlocksCF, UndoCF, Hash);
        _ ->
            none
    end.

held_bytes_of(Db, BlocksCF, UndoCF, Hash) ->
    B = value_size(rocksdb:get(Db, BlocksCF, Hash, [])),
    U = value_size(rocksdb:get(Db, UndoCF, Hash, [])),
    case {B, U} of
        {none, none} -> none;
        _ -> {ok, Hash, size_or_zero(B) + size_or_zero(U)}
    end.

value_size({ok, Bin}) -> byte_size(Bin);
value_size(_) -> none.

size_or_zero(none) -> 0;
size_or_zero(N) -> N.

%% Side-branch bodies at or below the new prune height go too: Core's
%% file-level prune drops every block in a pruned file, active or not.
side_branch_prune_items(Db, BlocksCF, UndoCF, MetaCF, NewLast) ->
    {ok, Iter} = rocksdb:iterator(Db, MetaCF, []),
    Entries = try
        collect_side_branch_indexes(
          rocksdb:iterator_move(Iter, {seek, <<"sbidx:">>}), Iter, [])
    after
        rocksdb:iterator_close(Iter)
    end,
    lists:foldl(
      fun(#{hash := Hash, height := H}, {Acc, Freed}) when H =< NewLast ->
              case held_bytes_of(Db, BlocksCF, UndoCF, Hash) of
                  {ok, _, Bytes} -> {[{H, Hash} | Acc], Freed + Bytes};
                  none -> {Acc, Freed}
              end;
         (_, AccFreed) ->
              AccFreed
      end, {[], 0}, Entries).

%% On-disk size of the block store: live SST files plus memtables of
%% CF_BLOCKS and CF_UNDO, less deletes not yet compacted away.
%% Core CalculateCurrentUsage sums blk+rev file sizes. The memtable term
%% moves in arena blocks (write_buffer_size / 8, 8 MiB by default), so
%% pruning has that granularity; Core's is a whole 128 MiB blk file.
prune_usage(#state{db_handle = Db, cf_blocks = BlocksCF, cf_undo = UndoCF,
                   reclaim_pending = Pending}) ->
    Raw = lists:sum([cf_int_property(Db, CF, P)
                     || CF <- [BlocksCF, UndoCF],
                        P <- [<<"rocksdb.live-sst-files-size">>,
                              <<"rocksdb.cur-size-all-mem-tables">>]]),
    erlang:max(0, Raw - Pending).

cf_int_property(Db, CF, Prop) ->
    case catch rocksdb:get_property(Db, CF, Prop) of
        {ok, Bin} when is_binary(Bin) ->
            case catch binary_to_integer(Bin) of
                N when is_integer(N) -> N;
                _ -> 0
            end;
        _ ->
            0
    end.

%% Start a compaction of CF_BLOCKS and CF_UNDO in its own process when at
%% least MinBytes of deletes are waiting and none is running. It works in
%% ?PRUNE_COMPACT_CHUNKS key ranges (keys are uniform hashes, so each range
%% is an equal slice) and checks for `stop` between them: a RocksDB manual
%% compaction cannot be cancelled, and while one runs the NIF holds the DB
%% open, so terminate/2 must be able to end it within one slice.
maybe_start_prune_compaction(MinBytes,
                             #state{compactor = undefined,
                                    reclaim_pending = Pending,
                                    db_handle = Db, cf_blocks = BlocksCF,
                                    cf_undo = UndoCF} = State)
  when Pending > 0, Pending >= MinBytes ->
    {Pid, Ref} = spawn_monitor(
                   fun() ->
                           %% The tombstones are still in the memtable; a
                           %% manual compaction only rewrites SST files,
                           %% so without the flush it drops nothing.
                           ok = rocksdb:flush(Db, BlocksCF, [{wait, true}]),
                           ok = rocksdb:flush(Db, UndoCF, [{wait, true}]),
                           compact_slices(Db, [BlocksCF, UndoCF], 0)
                   end),
    State#state{compactor = {Pid, Ref, Pending}};
maybe_start_prune_compaction(_MinBytes, State) ->
    State.

compact_slices(_Db, _CFs, N) when N >= ?PRUNE_COMPACT_CHUNKS ->
    ok;
compact_slices(Db, CFs, N) ->
    receive
        stop -> exit(stopped)
    after 0 ->
        ok
    end,
    Bits = ?PRUNE_COMPACT_CHUNK_BITS,
    Begin = case N of
        0 -> undefined;
        _ -> <<N:Bits, 0:(16 - Bits)>>
    end,
    End = case N + 1 of
        ?PRUNE_COMPACT_CHUNKS -> undefined;
        M -> <<M:Bits, 0:(16 - Bits)>>
    end,
    [ok = rocksdb:compact_range(Db, CF, Begin, End,
                                [{exclusive_manual_compaction, false}])
     || CF <- CFs],
    compact_slices(Db, CFs, N + 1).

%% Stop an in-flight compaction and wait for it (at most one slice).
stop_prune_compaction(#state{compactor = undefined}) ->
    ok;
stop_prune_compaction(#state{compactor = {Pid, Ref, _}}) ->
    Pid ! stop,
    receive
        {'DOWN', Ref, process, Pid, _} -> ok
    after 120000 ->
        logger:warning("beamchain_db: prune compaction did not stop in 120 s"),
        ok
    end.

load_reclaim_pending(Db, MetaCF) ->
    case rocksdb:get(Db, MetaCF, ?PRUNE_RECLAIM_KEY, []) of
        {ok, <<P:64/big>>} -> P;
        _ -> 0
    end.

%% @doc A block whose body was deleted by pruning: it is known (active
%% height index or side-branch index), its height is at or below the last
%% pruned height, and CF_BLOCKS no longer holds it.
check_body_pruned(_Hash, #state{prune_last_height = 0}) ->
    false;
check_body_pruned(Hash, #state{db_handle = Db, cf_blocks = BlocksCF,
                               cf_meta = MetaCF,
                               prune_last_height = Last}) ->
    case rocksdb:get(Db, BlocksCF, Hash, []) of
        {ok, _} ->
            false;
        _ ->
            Height = case rocksdb:get(Db, MetaCF, <<"blkidx:", Hash/binary>>, []) of
                {ok, <<H:64/big>>} ->
                    H;
                _ ->
                    case rocksdb:get(Db, MetaCF, <<"sbidx:", Hash/binary>>, []) of
                        {ok, SB} ->
                            maps:get(height, decode_side_branch_index_entry(SB));
                        _ ->
                            undefined
                    end
            end,
            is_integer(Height) andalso Height =< Last
    end.

%% @doc Find the maximum block height stored in a given file.
%%
%% Pre-fix this function always returned 0 for any non-empty file because
%% the ETS entry layout is `{Hash, {FileNum, Offset, Size}}' (no height
%% stored), and the previous implementation set `MaxHeight' to 0 on every
%% match without using the height information available elsewhere. With
%% that bug, every non-current file looked like it had max_height = 0 so
%% every prune sweep treated all files as eligible regardless of whether
%% they were inside the 288-block keep window — would corrupt the keep
%% window the day pruning went live.
%%
%% The correct join is `HEIGHT_TO_HASH_ETS' (Height -> Hash) cross-checked
%% against `BLOCK_INDEX_ETS' (Hash -> {FileNum, Offset, Size [, pruned]}).
%% We fold over the height index, look up each hash's FileNum, and track
%% the max height that lands in the requested FileNum. Returns
%% `undefined' if no live (un-pruned) blocks belong to the file.
%%
%% Reference: bitcoin-core/src/node/blockstorage.cpp `BlockManager::
%% FindFilesToPrune' uses the per-file `BlockFileInfo::nHeightLast' for
%% the same purpose. We compute it on demand (slower, fine because prune
%% runs are infrequent) rather than tracking it per-write — the on-write
%% tracker is a follow-up.
%%
%% Audit: CORE-PARITY-AUDIT/_pruning-cross-impl-audit-2026-05-05.md
%% (Bug 1; "beamchain `find_max_height_in_file` always returns 0").
-spec find_max_height_in_file(non_neg_integer()) -> non_neg_integer() | undefined.
find_max_height_in_file(FileNum) ->
    ets:foldl(fun({Height, Hash}, MaxHeight) ->
        case ets:lookup(?BLOCK_INDEX_ETS, Hash) of
            [{Hash, {FN, _Offset, _Size}}] when FN =:= FileNum ->
                update_max_height(Height, MaxHeight);
            [{Hash, {FN, _Offset, _Size, pruned}}] when FN =:= FileNum ->
                %% Pruned entries are kept as tombstones in BLOCK_INDEX_ETS
                %% (see mark_blocks_pruned/1). Their original FileNum is
                %% still preserved, so they still count toward the
                %% per-file max height — pruning the same file twice
                %% must remain a no-op rather than reporting "file is
                %% empty".
                update_max_height(Height, MaxHeight);
            _ ->
                MaxHeight
        end
    end, undefined, ?HEIGHT_TO_HASH_ETS).

%% @doc Helper: bump MaxHeight if Height is greater (or set it on first hit).
-spec update_max_height(non_neg_integer(),
                        non_neg_integer() | undefined) ->
    non_neg_integer().
update_max_height(Height, undefined) -> Height;
update_max_height(Height, Current) when Height > Current -> Height;
update_max_height(_Height, Current) -> Current.

%% @doc First height in 1..Tip whose block BODY is stored, if height 1
%% has no body. See history_floor/1.
-spec compute_history_floor(non_neg_integer(), #state{}) ->
    undefined | pos_integer().
compute_history_floor(Tip, _State) when Tip =:= 0 ->
    undefined;
compute_history_floor(Tip, State) ->
    case has_body_at(1, State) of
        true ->
            undefined;
        false ->
            history_floor_search(1, Tip, State)
    end.

history_floor_search(Lo, Hi, State) when Lo < Hi ->
    Mid = Lo + (Hi - Lo) div 2,
    case has_body_at(Mid, State) of
        true -> history_floor_search(Lo, Mid, State);
        false -> history_floor_search(Mid + 1, Hi, State)
    end;
history_floor_search(Lo, _Hi, _State) ->
    Lo.

%% True iff the height index has a hash AND CF_BLOCKS holds that body.
%% An index-only row (headers-first / assumeutxo hole) is not complete.
-spec has_body_at(non_neg_integer(), #state{}) -> boolean().
has_body_at(Height, #state{db_handle = Db, cf_blocks = BlocksCF,
                           cf_block_idx = IdxCF}) ->
    HeightKey = encode_height(Height),
    case rocksdb:get(Db, IdxCF, HeightKey, []) of
        {ok, <<Hash:32/binary, _/binary>>} ->
            case rocksdb:get(Db, BlocksCF, Hash, []) of
                {ok, _} -> true;
                _ -> false
            end;
        _ ->
            false
    end.

%%% ===================================================================
%%% Block height/time index functions
%%% ===================================================================

%% @doc Get block hash by height using ETS lookup.
%% Falls back to RocksDB if not in ETS.
-spec get_hash_by_height(non_neg_integer()) -> {ok, binary()} | not_found.
get_hash_by_height(Height) ->
    case ets:lookup(?HEIGHT_TO_HASH_ETS, Height) of
        [{Height, Hash}] ->
            {ok, Hash};
        [] ->
            %% Fall back to block_index in RocksDB
            case get_block_index(Height) of
                {ok, #{hash := Hash}} ->
                    %% Cache it for future lookups
                    ets:insert(?HEIGHT_TO_HASH_ETS, {Height, Hash}),
                    {ok, Hash};
                not_found ->
                    not_found
            end
    end.

%% @doc Get all block hashes within a time range (inclusive).
%% Returns list of {Timestamp, Height, Hash} tuples sorted by timestamp.
-spec get_blocks_in_time_range(non_neg_integer(), non_neg_integer()) ->
    [{non_neg_integer(), non_neg_integer(), binary()}].
get_blocks_in_time_range(FromTime, ToTime) ->
    %% Use ETS select on ordered_set for efficient range query
    MatchSpec = [{{{'$1', '$2'}, '$3'},
                  [{'>=', '$1', FromTime}, {'=<', '$1', ToTime}],
                  [{{'$1', '$2', '$3'}}]}],
    ets:select(?TIME_INDEX_ETS, MatchSpec).

%% @doc Store block statistics in ETS cache.
%% Stats is a map with keys like txcount, total_weight, total_fee, etc.
-spec store_block_stats(binary(), map()) -> ok.
store_block_stats(Hash, Stats) when byte_size(Hash) =:= 32 ->
    ets:insert(?BLOCK_STATS_ETS, {Hash, Stats}),
    ok.

%% @doc Get cached block statistics.
-spec get_block_stats(binary()) -> {ok, map()} | not_found.
get_block_stats(Hash) when byte_size(Hash) =:= 32 ->
    case ets:lookup(?BLOCK_STATS_ETS, Hash) of
        [{Hash, Stats}] -> {ok, Stats};
        [] -> not_found
    end.

%% @doc Get cumulative transaction count up to a given height.
%% Stored in meta CF for persistence.
-spec get_cumulative_tx_count(non_neg_integer()) -> {ok, non_neg_integer()} | not_found.
get_cumulative_tx_count(Height) ->
    Key = <<"cumtx:", (integer_to_binary(Height))/binary>>,
    case get_meta(Key) of
        {ok, <<Count:64/big>>} -> {ok, Count};
        not_found -> not_found
    end.

%% @doc Store cumulative transaction count for a height.
-spec store_cumulative_tx_count(non_neg_integer(), non_neg_integer()) -> ok.
store_cumulative_tx_count(Height, Count) ->
    Key = <<"cumtx:", (integer_to_binary(Height))/binary>>,
    Value = <<Count:64/big>>,
    put_meta(Key, Value).

%% @doc Update height and time indexes when connecting a block.
%% Called by chainstate during block connection.
-spec index_block(non_neg_integer(), binary(), non_neg_integer()) -> ok.
index_block(Height, Hash, Timestamp) ->
    %% Update height -> hash mapping
    ets:insert(?HEIGHT_TO_HASH_ETS, {Height, Hash}),
    %% Update time index: {Timestamp, Height} -> Hash
    ets:insert(?TIME_INDEX_ETS, {{Timestamp, Height}, Hash}),
    ok.

%% @doc Remove height and time indexes when disconnecting a block.
%% Called by chainstate during block disconnection.
-spec unindex_block(non_neg_integer(), non_neg_integer()) -> ok.
unindex_block(Height, Timestamp) ->
    ets:delete(?HEIGHT_TO_HASH_ETS, Height),
    ets:delete(?TIME_INDEX_ETS, {Timestamp, Height}),
    ok.
