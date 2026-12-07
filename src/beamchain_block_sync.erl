-module(beamchain_block_sync).
-behaviour(gen_server).

%% Parallel block download for Initial Block Download (IBD).
%%
%% After headers are synced, downloads blocks out-of-order from
%% multiple peers but validates them strictly in-order.
%%
%% Architecture:
%%   - download_queue: heights remaining to fetch
%%   - in_flight: height -> {peer, requested_at, hash}
%%   - downloaded: height -> block (awaiting sequential validation)
%%   - next_to_validate: counter for in-order processing

-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

%% Dialyzer suppressions for false positives:
%% validate_sequential/2: recursive decrement from 50 reaches 0 but dialyzer
%%   infers the type from the entry point call-site (literal 50) and flags the
%%   base-case clause matching 0.  refresh_in_flight_timestamps/1 is only
%%   reachable from that base case.  maybe_complete/1 catch-all clause is
%%   valid defensive code; dialyzer infers the exhaustive type from one path.
-dialyzer({nowarn_function, [validate_sequential/2,
                              refresh_in_flight_timestamps/1,
                              maybe_complete/1]}).

%% API
-export([start_link/0,
         start_sync/1,
         stop_sync/0,
         stale_tip_rearm/0,
         chain_invalidated/0,
         handle_block/2,
         handle_notfound/2,
         handle_peer_connected/2,
         handle_peer_disconnected/1,
         note_peer_height/2,
         handle_cmpctblock/2,
         handle_blocktxn/2,
         get_status/0,
         peer_has_blocks_in_flight/1,
         is_too_far_ahead/2,
         is_cmpctblock_too_deep/2,
         max_downloaded_ahead/0,
         max_downloaded_bytes/0]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

%% The verdict allow-list is also what the chainstate's failed-reorg
%% rollback uses to decide whether to mark the failing block.
-export([is_consensus_verdict/1, is_block_mutated/1]).

-ifdef(TEST).
%% Test-only: expose the internal cmpctblock handler + a default #state{}
%% so the BIP152 reconstruction-failure behaviour (collision -> full-block
%% request, no ban) can be exercised without standing up the gen_server.
%% test_new_state/0 is defined after the #state{} record below.
%% test_state/1 + test_get/2 build/inspect a #state{} from a map of field
%% overrides so the frontier-lifecycle tests (issue #34) can drive the
%% gen_server callbacks directly with a scripted state.
-export([do_handle_cmpctblock/5, unsolicited_connect_penalty/1, test_new_state/0,
         test_state/1, test_get/2,
         admit_downloaded/3,
         get_available_peers/1,
         get_available_peers/2,
         validate_and_connect/3,
         find_start_height/0]).
-endif.

-define(SERVER, ?MODULE).

%% Download limits. Core keeps MAX_BLOCKS_IN_TRANSIT_PER_PEER=16
%% (net_processing.cpp), which over its 8 outbound peers is ~128 blocks
%% in transit. The old global cap of 32 (with 32 blocks / 64 MB of
%% DECODED terms ahead of validation) was set after 256 decoded mainnet
%% blocks at ~10x term overhead blew the 8G MemoryMax (live 2026-09-17).
%% The buffer now holds the raw wire bytes, so the byte cap below bounds
%% what is really held, and the in-flight total can be Core-sized.
-define(MAX_IN_FLIGHT, 128).
-define(MAX_PER_PEER, 16).

%% Stall detection
-define(INITIAL_TIMEOUT_MS, 30000).
-define(MAX_TIMEOUT_MS, 120000).
-define(STALL_CHECK_INTERVAL, 15000).

%% UTXO batch flush every N blocks during IBD
-define(UTXO_FLUSH_INTERVAL, 1000).

%% Memory cap: blocks downloaded ahead of validation (plus in flight).
%% The count is a safety net, Core's BLOCK_DOWNLOAD_WINDOW (1024). The
%% byte cap is the real bound: buffered blocks are kept as the raw wire
%% payload (byte_size), and requests stop once buffered bytes plus the
%% estimated size of the blocks in flight reach it. Default 256 MiB;
%% app env `block_download_buffer_mb` overrides (e.g. lower on a small
%% laptop: ERL_FLAGS="-beamchain block_download_buffer_mb 64").
-define(MAX_DOWNLOADED_AHEAD, 1024).
-define(DEFAULT_DOWNLOAD_BUFFER_MB, 256).
-define(DEADLOCK_HEADROOM, 8).
%% Starting estimate of a block's wire size, before any has arrived; the
%% running average (1/8 weight per block) replaces it quickly.
-define(INITIAL_BLOCK_SIZE_ESTIMATE, (1024 * 1024)).

%% Max blocks to validate per gen_server iteration (yield to process messages)
-define(MAX_VALIDATE_BATCH, 50).

%% Max times to retry validation for the same block height before giving up.
%% Prevents infinite retry loops (e.g. BIP30 false positive from stale UTXOs).
-define(MAX_VALIDATION_RETRIES, 3).

%% Progress reporting interval
-define(PROGRESS_INTERVAL, 1000).

%% BIP152 compact block depth limits (Core net_processing.cpp:138-140).
%% Cmpctblocks for blocks more than MAX_CMPCTBLOCK_DEPTH below the tip
%% are rejected — the peer's mempool is unlikely to help reconstruct old
%% blocks, and accepting them would allow unbounded pending_compact state.
-define(MAX_CMPCTBLOCK_DEPTH, 5).
%% Parallel constant for getblocktxn: blocks deeper than MAX_BLOCKTXN_DEPTH
%% below the tip are served as full blocks to bound expensive disk reads.
-define(MAX_BLOCKTXN_DEPTH, 10).

%% Per-peer tracking
-record(peer_stats, {
    in_flight_count = 0  :: non_neg_integer(),
    stall_count = 0      :: non_neg_integer(),
    avg_response_ms = 0  :: non_neg_integer(),
    total_blocks = 0     :: non_neg_integer(),
    total_time_ms = 0    :: non_neg_integer()
}).

-record(state, {
    %% Current sync status
    status = idle          :: idle | syncing | complete,

    %% Heights remaining to fetch (list used as queue, front = next to dequeue)
    download_queue = []    :: [non_neg_integer()],

    %% Height -> {Peer, RequestedAtMs, Hash}
    in_flight = #{}        :: #{non_neg_integer() =>
                                {pid(), integer(), binary()}},

    %% Reverse index: Hash -> Height (for fast block arrival lookup)
    hash_to_height = #{}   :: #{binary() => non_neg_integer()},

    %% Height -> raw block payload (wire bytes, as received) or, for a
    %% block that only exists decoded (a reconstructed compact block), a
    %% #block{} -- downloaded but not yet validated. Raw payloads are
    %% decoded just before connect, in the validation worker.
    downloaded = #{}       :: #{non_neg_integer() => binary() | #block{}},
    %% Running size of downloaded values: byte_size of a raw payload,
    %% erlang:external_size of a decoded #block{} (RSS bound).
    downloaded_bytes = 0   :: non_neg_integer(),
    %% Running average wire size of received blocks; estimates the bytes
    %% still in flight so requests stop before the byte cap is reached.
    avg_block_bytes = ?INITIAL_BLOCK_SIZE_ESTIMATE :: pos_integer(),

    %% Validation off the download process. When async_validate is true
    %% (init/1 sets it from app env block_sync_async_validate, default
    %% true) each block is connected by a short-lived worker process, so
    %% this process keeps receiving blocks and sending getdata while a
    %% block connects. Blocks still connect strictly in height order: at
    %% most one worker is `connecting` (always the block at
    %% next_to_validate), and at most one more is `prepared` (decodes and
    %% runs the context-free check of the next block, then waits for a go
    %% before it may touch the chain). With async_validate false (the
    %% record default, used by the callback-driven unit tests) the block
    %% is validated inline, as before.
    async_validate = false :: boolean(),
    connecting = undefined :: undefined | map(),
    prepared = undefined   :: undefined | map(),
    %% Control casts that arrived while a block was connecting; replayed,
    %% in order, after that connect's result is applied, so they see the
    %% same state they would have seen with inline validation.
    deferred = []          :: [term()],

    %% Next height that needs sequential validation
    next_to_validate = 0   :: non_neg_integer(),

    %% Target height (from header sync tip)
    target_height = 0      :: non_neg_integer(),

    %% Per-peer stats: Pid -> #peer_stats{}
    peer_stats = #{}       :: #{pid() => #peer_stats{}},

    %% Known connected peers: Pid -> Info map
    peers = #{}            :: #{pid() => map()},

    %% Chain params
    params = #{}           :: map(),

    %% Stall check timer
    stall_timer            :: reference() | undefined,

    %% Progress report timer
    progress_timer         :: reference() | undefined,

    %% Progress callback
    progress_cb            :: function() | undefined,

    %% Rolling stats for progress
    blocks_validated = 0   :: non_neg_integer(),
    last_progress_time = 0 :: integer(),
    last_progress_height = 0 :: non_neg_integer(),

    %% Assumevalid: block hash below which we skip scripts
    assume_valid = <<0:256>> :: binary(),
    %% Cached height of the assumevalid block (avoids repeated DB lookups)
    assume_valid_height = -1 :: integer(),

    %% BIP152 compact block state
    %% Hash -> {CompactState, RequestedAt, Peer} for partial compact blocks
    pending_compact = #{}    :: #{binary() => {term(), integer(), pid()}},
    %% Recently seen transactions for compact block reconstruction
    recent_txns = []         :: [#transaction{}],
    %% Max recent txns to keep
    max_recent_txns = 100    :: non_neg_integer(),

    %% Height -> retry count — tracks how many times validation failed
    %% for a given height. After MAX_VALIDATION_RETRIES, skip the block
    %% and halt sync to avoid infinite retry loops.
    validation_failures = #{} :: #{non_neg_integer() => non_neg_integer()},

    %% Consecutive stall_check ticks where next_to_validate did not advance.
    %% Used to escalate the watchdog to force_unstick/2 when a single peer
    %% silently dropped a block request (no notfound, no block, no timeout).
    stuck_ticks = 0        :: non_neg_integer(),

    %% Height at which the watchdog last observed the stuck condition.
    %% stuck_ticks accumulates ONLY while this height is unchanged: a
    %% stuck tick observed at one height must never escalate at another.
    %% Under validation backlog, ticks are processed minutes apart; two
    %% ticks that each catch a transient empty-buffer moment at DIFFERENT
    %% heights used to sum to ticks>=2 and force_unstick a healthy peer
    %% (issue #34: the from-genesis rig killed its only peer every 287
    %% blocks this way). Core analogue: m_stalling_since is cleared on
    %% every completed block request (net_processing.cpp:1199-1230), so
    %% stalling escalation never survives download progress.
    stuck_height = -1      :: integer(),

    %% Height -> peer that delivered the downloaded block. A consensus-
    %% invalid block is attributed to THIS peer (Core mapBlockSource ->
    %% BlockChecked -> MaybePunishNodeForBlock), never to whichever peer
    %% the height was last requested from.
    block_source = #{}     :: #{non_neg_integer() => pid()},

    %% Hash -> peers that answered `notfound` for it. Such a peer is not
    %% asked for that block again (Core only requests a block from a peer
    %% whose announced chain contains it, FindNextBlocksToDownload). Without
    %% this the notfound handler re-queued the height at the front and the
    %% very next fill_pipeline re-asked the SAME peer: ~232k getdata in
    %% 2 min for a block only the other peer had (observed 2026-10-03).
    notfound_from = #{}    :: #{binary() => [pid()]},

    %% BlockHash -> monotonic_time(ms) when a compact-block reconstruction
    %% fell back to getblocktxn or full-block getdata, suppressing 50-peer
    %% duplicate reconstructions while the active request is still live.
    cmpct_attempted = #{}  :: #{binary() => integer()}
}).

-ifdef(TEST).
test_new_state() -> #state{}.

%% Build a #state{} from a map of overrides. Only the fields the
%% frontier-lifecycle tests need are supported; peer_stats takes a map of
%% Pid => InFlightCount and is expanded to #peer_stats{} records.
test_state(Overrides) ->
    maps:fold(fun
        (status, V, S)           -> S#state{status = V};
        (download_queue, V, S)   -> S#state{download_queue = V};
        (in_flight, V, S)        -> S#state{in_flight = V};
        (hash_to_height, V, S)   -> S#state{hash_to_height = V};
        (downloaded, V, S) ->
            Bytes = maps:fold(fun(_H, B, Acc) ->
                                      Acc + block_mem_bytes(B)
                              end, 0, V),
            S#state{downloaded = V, downloaded_bytes = Bytes};
        (next_to_validate, V, S) -> S#state{next_to_validate = V};
        (target_height, V, S)    -> S#state{target_height = V};
        (peers, V, S)            -> S#state{peers = V};
        (stuck_ticks, V, S)      -> S#state{stuck_ticks = V};
        (block_source, V, S)     -> S#state{block_source = V};
        (params, V, S)           -> S#state{params = V};
        (async_validate, V, S)   -> S#state{async_validate = V};
        (peer_stats, V, S) ->
            S#state{peer_stats = maps:map(
                fun(_Pid, Count) ->
                    #peer_stats{in_flight_count = Count}
                end, V)}
    end, #state{}, Overrides).

test_get(status, S)           -> S#state.status;
test_get(download_queue, S)   -> S#state.download_queue;
test_get(in_flight, S)        -> S#state.in_flight;
test_get(hash_to_height, S)   -> S#state.hash_to_height;
test_get(downloaded, S)       -> S#state.downloaded;
test_get(downloaded_bytes, S) -> S#state.downloaded_bytes;
test_get(next_to_validate, S) -> S#state.next_to_validate;
test_get(target_height, S)    -> S#state.target_height;
test_get(peers, S)            -> S#state.peers;
test_get(stuck_ticks, S)      -> S#state.stuck_ticks;
test_get(validation_failures, S) -> S#state.validation_failures;
test_get(block_source, S)     -> S#state.block_source;
test_get(notfound_from, S)    -> S#state.notfound_from;
test_get(connecting, S)       -> S#state.connecting;
test_get(prepared, S)         -> S#state.prepared;
test_get(deferred, S)         -> S#state.deferred.
-endif.

%%% ===================================================================
%%% API
%%% ===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [],
                          [{spawn_opt, [{fullsweep_after, 64}]}]).

%% @doc Start block download. Called after header sync completes.
%% Opts: #{target_height => N, progress_cb => fun(Map)}
-spec start_sync(map()) -> ok.
start_sync(Opts) ->
    gen_server:cast(?SERVER, {start_sync, Opts}).

%% @doc Stop block sync.
-spec stop_sync() -> ok.
stop_sync() ->
    gen_server:cast(?SERVER, stop_sync).

%% @doc Stale-tip self-heal (peer_manager's 30-min stale-tip check). If our
%% header chain is ahead of the connected tip, throw away ALL download
%% bookkeeping (queue, in-flight assignments, buffered blocks) and start
%% over from chainstate tip + 1 to the header tip. After 30 min without a
%% new tip nothing in that bookkeeping is worth keeping, and whatever slip
%% left a block un-requested cannot survive a rebuild from chain state.
%% Core: a stalled download never outlives the block download timeout --
%% the peer is dropped and every block it held becomes eligible for
%% FindNextBlocksToDownload again (net_processing.cpp, m_downloading_since /
%% BLOCK_DOWNLOAD_TIMEOUT_BASE, FinalizeNode). No-op when there is no gap.
-spec stale_tip_rearm() -> ok.
stale_tip_rearm() ->
    gen_server:cast(?SERVER, stale_tip_rearm).

%% @doc invalidateblock failed a branch.  Everything queued, in flight or
%% buffered above the (lowered) tip was planned off the old best header,
%% i.e. on the failed branch: drop it and go idle.  Core
%% FindNextBlocksToDownload recomputes from the best VALID header each pass;
%% header sync re-arms block download (headers_complete) from the
%% recomputed best header.
-spec chain_invalidated() -> ok.
chain_invalidated() ->
    gen_server:cast(?SERVER, chain_invalidated).

%% @doc Handle a received block from a peer.
%% Block is the raw `block` payload (wire bytes) or a decoded #block{}.
-spec handle_block(pid(), binary() | #block{}) -> ok.
handle_block(Peer, Block) ->
    gen_server:cast(?SERVER, {block, Peer, Block}).

%% @doc Handle a notfound response from a peer.
%% Re-queues the requested blocks for download from another peer.
-spec handle_notfound(pid(), [{integer(), binary()}]) -> ok.
handle_notfound(Peer, Items) ->
    gen_server:cast(?SERVER, {notfound, Peer, Items}).

%% @doc Peer completed handshake.
-spec handle_peer_connected(pid(), map()) -> ok.
handle_peer_connected(Peer, Info) ->
    gen_server:cast(?SERVER, {peer_connected, Peer, Info}).

%% @doc Peer disconnected.
-spec handle_peer_disconnected(pid()) -> ok.
handle_peer_disconnected(Peer) ->
    gen_server:cast(?SERVER, {peer_disconnected, Peer}).

%% @doc Refresh a peer's known best height from header/block announcements.
-spec note_peer_height(pid(), non_neg_integer()) -> ok.
note_peer_height(Peer, Height) ->
    gen_server:cast(?SERVER, {peer_height, Peer, Height}).

%% @doc Handle a BIP152 compact block message.
-spec handle_cmpctblock(pid(), map()) -> ok.
handle_cmpctblock(Peer, CmpctBlock) ->
    gen_server:cast(?SERVER, {cmpctblock, Peer, CmpctBlock}).

%% @doc Handle a BIP152 blocktxn response.
-spec handle_blocktxn(pid(), map()) -> ok.
handle_blocktxn(Peer, BlockTxn) ->
    gen_server:cast(?SERVER, {blocktxn, Peer, BlockTxn}).

%% @doc Get current block sync status.
-spec get_status() -> map().
get_status() ->
    gen_server:call(?SERVER, get_status).

%% @doc Whether Peer owns any block request in flight (Core
%% CNodeState::vBlocksInFlight non-empty). Used by the peer manager's
%% EvictExtraOutboundPeers so it never drops a peer we are downloading from.
-spec peer_has_blocks_in_flight(pid()) -> boolean().
peer_has_blocks_in_flight(Peer) ->
    gen_server:call(?SERVER, {peer_has_blocks_in_flight, Peer}, 2000).

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

init([]) ->
    Network = beamchain_config:network(),
    Params = beamchain_chain_params:params(Network),
    AssumeValidDisplay = maps:get(assume_valid, Params, <<0:256>>),
    %% Convert from display byte order to internal byte order
    AssumeValid = case AssumeValidDisplay of
        <<0:256>> -> <<0:256>>;
        _ -> beamchain_serialize:reverse_bytes(AssumeValidDisplay)
    end,
    %% Cache the height of the assumevalid block
    AVHeight = lookup_assume_valid_height(AssumeValid),
    Async = application:get_env(beamchain, block_sync_async_validate, true)
            =/= false,
    {ok, #state{params = Params, assume_valid = AssumeValid,
                assume_valid_height = AVHeight,
                async_validate = Async}}.

handle_call({peer_has_blocks_in_flight, Peer}, _From,
            #state{in_flight = InFlight} = State) ->
    {reply, lists:any(fun({P, _, _}) -> P =:= Peer end,
                      maps:values(InFlight)), State};
handle_call(get_status, _From, State) ->
    Status = #{
        status => State#state.status,
        next_to_validate => State#state.next_to_validate,
        target_height => State#state.target_height,
        in_flight_count => maps:size(State#state.in_flight),
        downloaded_count => maps:size(State#state.downloaded),
        queue_length => length(State#state.download_queue),
        peer_count => maps:size(State#state.peers),
        blocks_validated => State#state.blocks_validated
    },
    {reply, Status, State};

handle_call(_Request, _From, State) ->
    {reply, {error, not_implemented}, State}.

%% A block is connecting in a worker: hold every cast that would reset or
%% re-plan the download (or connect a block itself) until that connect's
%% result is applied. With inline validation these could only be handled
%% between two connects; deferring them keeps exactly that order.
handle_cast(Msg, #state{connecting = C, deferred = D} = State)
  when C =/= undefined ->
    case is_deferrable(Msg) of
        true -> {noreply, State#state{deferred = D ++ [Msg]}};
        false -> handle_cast_now(Msg, State)
    end;
handle_cast(Msg, State) ->
    handle_cast_now(Msg, State).

is_deferrable({start_sync, _}) -> true;
is_deferrable(stale_tip_rearm) -> true;
is_deferrable(chain_invalidated) -> true;
is_deferrable(stop_sync) -> true;
is_deferrable({cmpctblock, _, _}) -> true;
is_deferrable({blocktxn, _, _}) -> true;
is_deferrable(_) -> false.

%% Raw block payload from beamchain_sync (the wire bytes, not decoded).
handle_cast_now({block, Peer, Bin}, State) when is_binary(Bin) ->
    {noreply, handle_raw_block(Peer, Bin, State)};
handle_cast_now(Msg, State) ->
    handle_cast_1(Msg, State).

handle_cast_1({start_sync, Opts}, #state{status = idle,
                                         assume_valid = AV} = State0) ->
    %% Every re-plan (re-arm from complete, stale-tip rebuild) comes through
    %% here: no prepared worker or non-syncing stall timer may survive into
    %% the new plan.
    State = cancel_timers(cancel_prepared(State0)),
    TargetHeight = clamp_to_header_tip(maps:get(target_height, Opts, 0)),
    ProgressCb = maps:get(progress_cb, Opts, undefined),

    %% Determine where to start: after last fully validated block
    StartHeight = find_start_height(),

    logger:info("block_sync: starting IBD from ~B to ~B",
                [StartHeight, TargetHeight]),

    %% Build the download queue. Inclusive of both ends: StartHeight is the
    %% first block we still need (chainstate tip + 1, or fork+1 on a reorg) and
    %% TargetHeight is the header tip we are catching up to. A single-block
    %% extension (StartHeight == TargetHeight, e.g. connecting the one block
    %% that advances the tip by 1) MUST still enqueue that block, so the gate is
    %% `>=`, not `>`. With `>` a +1 advance silently downloaded nothing — the
    %% post-reorg follow-up block (tip 107 -> 108) never connected.
    Queue = case TargetHeight >= StartHeight of
        true -> lists:seq(StartHeight, TargetHeight);
        false -> []
    end,

    %% Re-lookup assumevalid height now that headers are synced
    AVHeight = lookup_assume_valid_height(AV),
    case AVHeight > 0 of
        true ->
            logger:info("block_sync: assumevalid active, skipping scripts "
                        "below height ~B", [AVHeight]);
        false -> ok
    end,

    %% Gather currently connected peers, preserving advertised heights learned
    %% from recent tip announcements on this gen_server before start_sync.
    Peers = merge_preserved_peer_heights(gather_connected_peers(),
                                         State#state.peers),

    %% Preserve any live in-flight fallback requests in StartHeight..TargetHeight
    %% (e.g. an unsolicited partial cmpctblock that requested the full tip block
    %% just before header_sync notified headers_complete).
    {PreservedIF, PreservedH2H, PreservedCounts} =
        preserve_in_flight_for_range(StartHeight, TargetHeight, Peers, State),
    PreservedCmpct = maps:with(maps:keys(PreservedH2H),
                               State#state.cmpct_attempted),
    FilteredQueue = [H || H <- Queue, not maps:is_key(H, PreservedIF)],

    Now = erlang:monotonic_time(millisecond),
    State2 = State#state{
        status = syncing,
        download_queue = FilteredQueue,
        in_flight = PreservedIF,
        hash_to_height = PreservedH2H,
        cmpct_attempted = PreservedCmpct,
        downloaded = #{},
        downloaded_bytes = 0,
        next_to_validate = StartHeight,
        target_height = TargetHeight,
        block_source = #{},
        notfound_from = #{},
        validation_failures = #{},
        peers = Peers,
        peer_stats = maps:from_list(
            [{Pid, #peer_stats{in_flight_count =
                                   maps:get(Pid, PreservedCounts, 0)}}
             || Pid <- maps:keys(Peers)]),
        progress_cb = ProgressCb,
        blocks_validated = 0,
        last_progress_time = Now,
        last_progress_height = StartHeight,
        assume_valid_height = AVHeight
    },

    %% Start timers
    StallTimer = erlang:send_after(?STALL_CHECK_INTERVAL, self(),
                                    stall_check),
    ProgressTimer = erlang:send_after(?PROGRESS_INTERVAL, self(),
                                       progress_tick),
    State3 = State2#state{stall_timer = StallTimer,
                           progress_timer = ProgressTimer},

    %% Fill the pipeline
    State4 = fill_pipeline(State3),
    {noreply, State4};

%% start_sync arriving while in `complete` state: the previous IBD reached its
%% target but headers have since advanced (peer announced higher tip). Re-arm
%% the downloader against the new target. This fixes the latched-IBD-complete
%% liveness bug (W18: post-IBD sync was a one-shot terminal transition; new
%% peer-announced heights never re-opened the download cursor).
%% Reference: bitcoin-core/src/net_processing.cpp — FindNextBlocksToDownload
%% is invoked unconditionally per peer-message tick; IBD is a dynamic predicate.
handle_cast_1({start_sync, Opts}, #state{status = complete} = State) ->
    StartHeight = find_start_height(),
    TargetHeight = clamp_to_header_tip(
                     maps:get(target_height, Opts, State#state.target_height)),
    %% `>=`, not `>`: re-arm even for a single-block advance (StartHeight ==
    %% TargetHeight), otherwise the block that extends the tip by exactly one
    %% (the common post-reorg follow-up case, tip 107 -> announced 108) is
    %% never downloaded and the node latches one block behind the header tip.
    case TargetHeight >= StartHeight of
        true ->
            logger:info("block_sync: re-arming from complete — "
                        "new target ~B (was ~B), tip ~B",
                        [TargetHeight, State#state.target_height,
                         StartHeight - 1]),
            %% Reset to idle so the canonical idle-clause handles
            %% all the bookkeeping (queue rebuild, timers, peer gather).
            %% cancel_timers is safe even if timers are already undefined.
            State2 = cancel_timers(State),
            handle_cast_1({start_sync, Opts},
                        State2#state{status = idle,
                                     download_queue = [],
                                     downloaded = #{},
                                     downloaded_bytes = 0,
                                     stall_timer = undefined,
                                     progress_timer = undefined});
        false ->
            %% Nothing to do — we are already at or past the announced target.
            {noreply, State}
    end;
%% start_sync arriving mid-syncing: extend the download queue to a higher
%% target if the new target exceeds the current one. Common path: header_sync
%% ticks while block_sync is still draining the previous range.
handle_cast_1({start_sync, Opts}, #state{status = syncing,
                                       target_height = OldTarget,
                                       download_queue = Queue} = State) ->
    NewTarget = clamp_to_header_tip(maps:get(target_height, Opts, OldTarget)),
    case NewTarget > OldTarget of
        true ->
            Extra = [H || H <- lists:seq(OldTarget + 1, NewTarget),
                          not maps:is_key(H, State#state.in_flight),
                          not maps:is_key(H, State#state.downloaded)],
            logger:info("block_sync: extending target ~B -> ~B "
                        "(+~B blocks queued)",
                        [OldTarget, NewTarget, length(Extra)]),
            State2 = State#state{target_height = NewTarget,
                                 download_queue = Queue ++ Extra},
            State3 = fill_pipeline(State2),
            {noreply, State3};
        false ->
            {noreply, State}
    end;

handle_cast_1(stale_tip_rearm, State) ->
    ChainTip = case beamchain_chainstate:get_tip() of
        {ok, {_, H}} -> H;
        _ -> undefined
    end,
    case header_tip_height() of
        HT when is_integer(HT), is_integer(ChainTip), HT > ChainTip ->
            logger:warning("block_sync: stale tip ~B, header tip ~B -- "
                           "rebuilding block download from chain state "
                           "(was status=~p queue=~B in_flight=~B "
                           "downloaded=~B)",
                           [ChainTip, HT, State#state.status,
                            length(State#state.download_queue),
                            maps:size(State#state.in_flight),
                            maps:size(State#state.downloaded)]),
            State2 = cancel_timers(State),
            handle_cast_1({start_sync, #{target_height => HT}},
                        State2#state{status = idle,
                                     download_queue = [],
                                     in_flight = #{},
                                     hash_to_height = #{},
                                     pending_compact = #{},
                                     cmpct_attempted = #{},
                                     downloaded = #{},
                                     downloaded_bytes = 0,
                                     stall_timer = undefined,
                                     progress_timer = undefined});
        _ ->
            {noreply, State}
    end;

handle_cast_1(chain_invalidated, State) ->
    State2 = cancel_timers(cancel_prepared(State)),
    {noreply, State2#state{status = idle,
                           download_queue = [],
                           in_flight = #{},
                           hash_to_height = #{},
                           pending_compact = #{},
                           cmpct_attempted = #{},
                           downloaded = #{},
                           downloaded_bytes = 0,
                           block_source = #{}}};

handle_cast_1(stop_sync, State) ->
    State2 = cancel_timers(cancel_prepared(State)),
    {noreply, State2#state{status = idle, in_flight = #{},
                            hash_to_height = #{},
                            pending_compact = #{},
                            cmpct_attempted = #{},
                            downloaded = #{}, downloaded_bytes = 0,
                            download_queue = []}};

handle_cast_1({block, Peer, Block}, #state{status = syncing} = State) ->
    State2 = handle_block_received(Peer, Block, State),
    {noreply, State2};
handle_cast_1({block, Peer, Block}, State) ->
    %% Unsolicited block (not in syncing state) — validate and connect
    %% directly. This handles blocks fetched via getdata from inv
    %% announcements when we're idle or complete.
    State2 = handle_unsolicited_block(Peer, Block, State),
    {noreply, State2};

handle_cast_1({notfound, Peer, Items}, State) ->
    {State2, DroppedPairs} = handle_notfound_items(Peer, Items, State),
    State3 = case State2#state.status of
        syncing ->
            fill_pipeline(State2);
        _ ->
            SReassigned = lists:foldl(
                fun({Height, Hash}, Acc) ->
                    reassign_unsolicited_block(Height, Hash, Acc)
                end,
                State2,
                lists:keysort(1, DroppedPairs)),
            sync_unsolicited_stall_timer(SReassigned)
    end,
    {noreply, State3};

handle_cast_1({peer_connected, Peer, Info}, State) ->
    Peers = maps:put(Peer, Info, State#state.peers),
    PeerStats = case maps:is_key(Peer, State#state.peer_stats) of
        true -> State#state.peer_stats;
        false -> maps:put(Peer, #peer_stats{}, State#state.peer_stats)
    end,
    State2 = State#state{peers = Peers, peer_stats = PeerStats},
    %% If syncing, try to use the new peer
    State3 = case State2#state.status of
        syncing -> fill_pipeline(State2);
        _ -> State2
    end,
    {noreply, State3};

handle_cast_1({peer_disconnected, Peer}, State) ->
    State2 = handle_peer_disconnect(Peer, State),
    {noreply, State2};

handle_cast_1({peer_height, Peer, Height}, State)
  when is_integer(Height), Height >= 0 ->
    Peers2 = bump_peer_height(Peer, Height, State#state.peers),
    State2 = State#state{peers = Peers2},
    State3 = case State2#state.status of
        syncing -> fill_pipeline(State2);
        _ -> State2
    end,
    {noreply, State3};

%% BIP152 compact block received. Accepted regardless of sync status:
%% during IBD it's a solicited reply to a getdata; after IBD (status =
%% complete) it's a high-bandwidth tip-follow announcement from a peer
%% that honored our sendcmpct announce=true. Both must be processed —
%% dropping the post-IBD case re-introduces the 1-2 block tip lag the
%% sendcmpct-announce fix was meant to close.
handle_cast_1({cmpctblock, Peer, CmpctBlock}, State) ->
    State2 = handle_cmpctblock_received(Peer, CmpctBlock, State),
    {noreply, State2};

%% BIP152 blocktxn response (accepted in all states so a post-IBD tip
%% reconstruction still pending when status transitions to complete connects).
handle_cast_1({blocktxn, Peer, BlockTxn}, State) ->
    State2 = handle_blocktxn_received(Peer, BlockTxn, State),
    {noreply, State2};

handle_cast_1(_Msg, State) ->
    {noreply, State}.

handle_info(stall_check, #state{status = syncing,
                                next_to_validate = NextH} = State0) ->
    State0a = prune_stale_downloaded(State0),
    State = recover_orphaned_frontier(State0a),
    State2 = check_stalls(State),
    %% Also try to validate — the next block may have arrived since
    %% the last validate_sequential call but no event triggered it.
    State3 = validate_sequential(State2),
    %% Reschedule when still syncing; fill_pipeline/maybe_complete cancels
    %% timers on transition to complete.
    State3t = case State3#state.status of
        syncing ->
            Timer = erlang:send_after(?STALL_CHECK_INTERVAL, self(), stall_check),
            State3#state{stall_timer = Timer};
        _ ->
            State3
    end,
    State4 = fill_pipeline(State3t),
    %% Log stall detection and escalate if wedged at same height.
    %% A block connecting in a worker is validation in progress, not a
    %% download stall (inline validation held this process for the whole
    %% connect, so a tick could never observe one).
    Stuck = State4#state.next_to_validate =:= NextH
            andalso State4#state.connecting =:= undefined
            andalso (maps:size(State4#state.downloaded) > 0
                     orelse maps:size(State4#state.in_flight) > 0),
    State5 = case Stuck of
        true ->
            %% stuck_ticks is per-height: escalate only when the SAME
            %% height failed to advance on consecutive observations. A
            %% count carried over from a previous height is stale — the
            %% pipeline made progress in between, so this observation is
            %% the FIRST at the current height (Core: m_stalling_since is
            %% reset by every completed request, net_processing.cpp:1230,
            %% so stalling never escalates across download progress).
            NewCount = case State4#state.stuck_height =:= NextH of
                true -> State4#state.stuck_ticks + 1;
                false -> 1
            end,
            logger:info("block_sync: watchdog — stuck at ~B, "
                        "downloaded=~B in_flight=~B ticks=~B",
                        [NextH, maps:size(State4#state.downloaded),
                         maps:size(State4#state.in_flight), NewCount]),
            %% Escalation: after 2 ticks (~30s) stuck, force-evict the
            %% in_flight entry for NextH and blast-request it from all peers.
            %% This routes around a peer that silently dropped the request
            %% (no notfound, no block, just dead) — the existing check_stalls
            %% would need its 30s-per-entry timeout to fire, but that relies on
            %% RequestedAt not being refreshed by validation cycles.
            case NewCount >= 2 of
                true ->
                    force_unstick(NextH, State4#state{stuck_ticks = 0,
                                                      stuck_height = NextH});
                false ->
                    State4#state{stuck_ticks = NewCount,
                                 stuck_height = NextH}
            end;
        false ->
            State4#state{stuck_ticks = 0, stuck_height = -1}
    end,
    {noreply, State5};
handle_info(stall_check, State0) ->
    State1 = State0#state{stall_timer = undefined},
    State2 = check_unsolicited_stalls(State1),
    {noreply, sync_unsolicited_stall_timer(State2)};

handle_info(progress_tick, #state{status = syncing} = State) ->
    report_progress(State),
    Now = erlang:monotonic_time(millisecond),
    Timer = erlang:send_after(?PROGRESS_INTERVAL, self(), progress_tick),
    {noreply, State#state{
        progress_timer = Timer,
        last_progress_time = Now,
        last_progress_height = State#state.next_to_validate
    }};
handle_info(progress_tick, State) ->
    {noreply, State#state{progress_timer = undefined}};

handle_info(continue_validation, #state{status = syncing} = State) ->
    %% Continue validating downloaded blocks after yielding
    State2 = validate_sequential(State),
    State3 = fill_pipeline(State2),
    {noreply, State3};

%% The connecting worker's result. Applied exactly as an inline connect's
%% result would be, then the deferred casts are replayed and the next
%% block (if any) starts connecting.
handle_info({bs_validated, Ref, Height, Result},
            #state{connecting = #{ref := Ref, mref := MRef}} = State) ->
    erlang:demonitor(MRef, [flush]),
    {noreply, finish_connect(Height, Result, State)};
%% The connecting worker died without a result (it was killed, or crashed
%% outside the connect's own try): a local fault, never a verdict.
handle_info({'DOWN', MRef, process, _Pid, Reason},
            #state{connecting = #{mref := MRef, height := Height}} = State) ->
    {noreply, finish_connect(Height,
                             {error, {exit_during_connect, Reason}}, State)};
handle_info({'DOWN', MRef, process, _Pid, _Reason},
            #state{prepared = #{mref := MRef}} = State) ->
    {noreply, State#state{prepared = undefined}};

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    cancel_timers(State),
    ok.

%%% ===================================================================
%%% Internal: sync lifecycle
%%% ===================================================================

%% Never aim block download past the best header we have. Core downloads
%% toward pindexBestKnownBlock -- a header it holds -- never toward a
%% peer's advertised height (net_processing.cpp FindNextBlocksToDownload).
%% The peer_manager stale-tip path passes the best PEER's height; before
%% this clamp that armed heights with no header, which request_batch then
%% dropped for good (2026-10-07 mainnet wedges). If the header tip cannot
%% be read the target is used as given (request_batch keeps unindexed
%% heights queued, so that is still safe).
clamp_to_header_tip(Target) when is_integer(Target) ->
    case header_tip_height() of
        H when is_integer(H), H >= 0, Target > H ->
            logger:info("block_sync: target ~B is past our header tip ~B "
                        "-- clamped (blocks above it are requested once "
                        "their headers arrive)", [Target, H]),
            H;
        _ ->
            Target
    end;
clamp_to_header_tip(Target) ->
    Target.

header_tip_height() ->
    try beamchain_db:get_header_tip() of
        {ok, #{height := H}} when is_integer(H) -> H;
        _ -> undefined
    catch _:_ -> undefined
    end.

%% Liveness backstop for the request frontier (Core: the download window is
%% re-derived from chain state on every pass, so no bookkeeping slip can
%% hide a block forever). If we are `syncing` with nothing queued, nothing
%% in flight and nothing buffered, yet next_to_validate has not passed the
%% target, some path lost the heights in between: re-queue them. Without
%% this the state is terminal -- maybe_complete/1 never fires and a
%% start_sync with the same target is a no-op.
recover_orphaned_frontier(#state{download_queue = [], next_to_validate = NextH,
                                 target_height = Target} = State)
  when is_integer(NextH), is_integer(Target), NextH =< Target ->
    case maps:size(State#state.in_flight) =:= 0
         andalso maps:size(State#state.downloaded) =:= 0 of
        true ->
            logger:warning("block_sync: frontier lost -- heights ~B..~B "
                           "neither queued, in flight nor downloaded; "
                           "re-queueing", [NextH, Target]),
            State#state{download_queue = lists:seq(NextH, Target)};
        false ->
            State
    end;
recover_orphaned_frontier(State) ->
    State.

%% Find the height to start downloading from.
%%
%% Normally this is the connected chainstate tip + 1 (linear IBD: the
%% active header chain extends the connected tip). But when the active
%% header chain has reorganised to a heavier fork that diverges from the
%% connected chainstate BELOW the tip (Core: ActivateBestChain must
%% disconnect to the fork point and connect the heavier branch), the
%% connected tip is no longer an ancestor of the header tip. Downloading
%% from connected-tip+1 then fetches header-chain blocks whose prev_hash
%% is the fork's block, not the connected tip → bad_prevblk halt.
%%
%% In that case start from fork_point + 1 so the queue re-downloads the
%% header-chain blocks across the fork; submit_block/1 (the side-branch +
%% reorg dispatcher) flips the tip via reorganize/1 once the heavier
%% branch is connected.
find_start_height() ->
    case beamchain_chainstate:get_tip() of
        {ok, {TipHash, TipHeight}} when TipHeight >= 0 ->
            ForkHeight = find_download_fork_height(TipHash, TipHeight),
            case ForkHeight < TipHeight of
                true ->
                    logger:info("block_sync: active header chain diverges "
                                "from connected tip ~B at fork ~B — "
                                "starting fork-aware download from ~B",
                                [TipHeight, ForkHeight, ForkHeight + 1]),
                    ForkHeight + 1;
                false ->
                    %% Linear IBD: header chain extends the connected tip.
                    TipHeight + 1
            end;
        _ ->
            0
    end.

%% Compute the fork point between the CONNECTED chainstate (TipHash at
%% TipHeight) and the ACTIVE HEADER chain. Walk the connected chain
%% backward by block-body prev_hash, decrementing the height counter; the
%% highest height whose connected-chain hash is also the active-header-
%% chain hash at that height is the fork point.
%%
%% In linear IBD the connected tip IS the active-header hash at TipHeight,
%% so this returns TipHeight immediately (no walk) → callers treat it as
%% "no fork" and behaviour is byte-identical to the old tip+1 path.
%%
%% NOTE: the walk MUST use get_block/1 (hash-keyed block bodies, never
%% overwritten) and an explicit decrementing height — NOT
%% get_block_index_by_hash/1. After a header reorg the hash→height reverse
%% index still maps a stale chain's hash to its old height, but that
%% height-keyed slot now holds the NEW active chain's block, so a
%% by-hash lookup of a disconnected-chain block returns the wrong header.
find_download_fork_height(TipHash, TipHeight) ->
    case is_on_active_header_chain(TipHash, TipHeight) of
        true ->
            %% Connected tip is on the active header chain — no divergence.
            TipHeight;
        false ->
            walk_connected_to_fork(TipHash, TipHeight)
    end.

%% Walk back along the connected chain (by block-body prev_hash) until we
%% reach a block that is on the active header chain at its height. That
%% height is the fork point. Returns -1 if the chain cannot be resolved
%% (defensive; the caller then floors StartHeight at 0).
walk_connected_to_fork(_Hash, H) when H < 0 ->
    %% Walked below genesis without finding common ground (shouldn't
    %% happen — genesis is shared by every chain). Fork at genesis.
    0;
walk_connected_to_fork(Hash, H) ->
    case is_on_active_header_chain(Hash, H) of
        true ->
            H;
        false ->
            case beamchain_db:get_block(Hash) of
                {ok, #block{header = #block_header{prev_hash = Prev}}} ->
                    walk_connected_to_fork(Prev, H - 1);
                not_found ->
                    %% Connected-chain block body missing — cannot resolve
                    %% the fork; signal "no usable fork point" so the
                    %% caller floors StartHeight at 0.
                    -1
            end
    end.

%% True iff Hash is the best HEADER chain's hash at Height. Header sync
%% keeps a fork's headers at or below the connected tip off the active
%% height slots, so this follows the header chain by hash there
%% (beamchain_header_chain:hash_at/1); above the connected tip it is the
%% height slot, as before.
is_on_active_header_chain(Hash, Height) when Height >= 0 ->
    header_chain_hash(Height) =:= {ok, Hash};
is_on_active_header_chain(_Hash, _Height) ->
    false.

%% The block to download at Height: the header chain's block there.
header_chain_hash(Height) ->
    beamchain_header_chain:hash_at(Height).

%% Gather currently connected peers from peer_manager, merging live
%% direction/conn_type/best_height/announcement metadata into Info.
gather_connected_peers() ->
    AllPeers = beamchain_peer_manager:get_peers(),
    lists:foldl(fun(PeerMap, Acc) ->
        case maps:get(connected, PeerMap, false) of
            true ->
                Pid = maps:get(pid, PeerMap),
                Info = merge_peer_entry_map(PeerMap),
                maps:put(Pid, Info, Acc);
            false ->
                Acc
        end
    end, #{}, AllPeers).

merge_peer_entry_map(PeerMap) ->
    Info0 = maps:get(info, PeerMap, #{}),
    Info1 = case maps:find(direction, PeerMap) of
        {ok, Dir} -> maps:put(direction, Dir, Info0);
        error -> Info0
    end,
    Info2 = case maps:find(conn_type, PeerMap) of
        {ok, CT} -> maps:put(conn_type, CT, Info1);
        error -> Info1
    end,
    AnnouncedHash = maps:get(announced_hash, PeerMap, undefined),
    AnnouncedH = case is_binary(AnnouncedHash)
                      andalso byte_size(AnnouncedHash) =:= 32 of
        true ->
            case catch beamchain_db:get_block_index_by_hash(AnnouncedHash) of
                {ok, #{height := AH}} when is_integer(AH), AH >= 0 -> AH;
                _ -> 0
            end;
        false ->
            0
    end,
    BestH = max(maps:get(best_height, PeerMap, 0), AnnouncedH),
    Info3 = case BestH > 0 of
        true ->
            PrevBest = maps:get(best_height, Info2, 0),
            Info2#{best_height => max(BestH, PrevBest), announced_tip => true};
        false ->
            Info2
    end,
    case maps:get(last_block_time, PeerMap, 0) > 0
         orelse is_binary(AnnouncedHash) of
        true -> Info3#{announced_tip => true};
        false -> Info3
    end.

bump_peer_height(Peer, Height, Peers) when is_integer(Height), Height >= 0 ->
    case maps:find(Peer, Peers) of
        {ok, Info} ->
            Updated = case peer_advertised_height(Info) of
                {known, Prev} ->
                    Info#{best_height => max(Prev, Height),
                          announced_tip => true};
                unknown ->
                    Info#{announced_tip => true}
            end,
            maps:put(Peer, Updated, Peers);
        error ->
            Peers
    end;
bump_peer_height(_Peer, _Height, Peers) ->
    Peers.

merge_preserved_peer_heights(Peers, OldPeers) ->
    maps:map(
        fun(Pid, Info) ->
            case maps:find(Pid, OldPeers) of
                {ok, OldInfo} ->
                    Info1 = case peer_advertised_height(OldInfo) of
                        {known, OldH} ->
                            PrevH = case peer_advertised_height(Info) of
                                {known, H} -> H;
                                unknown -> 0
                            end,
                            Info#{best_height => max(PrevH, OldH)};
                        unknown ->
                            Info
                    end,
                    case maps:get(announced_tip, OldInfo, false) of
                        true -> Info1#{announced_tip => true};
                        false -> Info1
                    end;
                error ->
                    Info
            end
        end,
        Peers).

preserve_in_flight_for_range(StartHeight, TargetHeight, Peers,
                             #state{in_flight = OldIF}) ->
    maps:fold(
        fun(H, {P, _At, Hash} = Entry, {IFAcc, H2HAcc, CountAcc})
              when H >= StartHeight, H =< TargetHeight ->
                PeerAlive = maps:is_key(P, Peers),
                HashMatches = case catch header_chain_hash(H) of
                    {ok, ChainHash} when ChainHash =/= Hash -> false;
                    _ -> true
                end,
                case PeerAlive andalso HashMatches of
                    true ->
                        {maps:put(H, Entry, IFAcc),
                         maps:put(Hash, H, H2HAcc),
                         maps:put(P, maps:get(P, CountAcc, 0) + 1, CountAcc)};
                    false ->
                        {IFAcc, H2HAcc, CountAcc}
                end;
           (_, _, Acc) ->
                Acc
        end,
        {#{}, #{}, #{}},
        OldIF).

%%% ===================================================================
%%% Internal: download-buffer budget (count + decoded term bytes)
%%% ===================================================================

max_downloaded_ahead() -> ?MAX_DOWNLOADED_AHEAD.

%% Byte cap of the ahead-of-validation buffer. Never below 8 MiB, so the
%% largest possible block (4 MB serialized) always fits.
max_downloaded_bytes() ->
    MB = case application:get_env(beamchain, block_download_buffer_mb,
                                  ?DEFAULT_DOWNLOAD_BUFFER_MB) of
        N when is_integer(N) -> N;
        _ -> ?DEFAULT_DOWNLOAD_BUFFER_MB
    end,
    max(8, MB) * 1024 * 1024.

%% A raw payload is held as its own bytes; a decoded block costs about its
%% external term size.
block_mem_bytes(Bin) when is_binary(Bin) ->
    byte_size(Bin);
block_mem_bytes(Block) ->
    erlang:external_size(Block).

%% Bytes the blocks now in flight are expected to add when they arrive.
in_flight_bytes(#state{in_flight = IF, avg_block_bytes = Avg}) ->
    maps:size(IF) * Avg.

pipeline_full(#state{downloaded = D, in_flight = IF,
                     downloaded_bytes = B} = State) ->
    maps:size(D) + maps:size(IF) >= ?MAX_DOWNLOADED_AHEAD
        orelse B + in_flight_bytes(State) >= max_downloaded_bytes().

%% How many more blocks may be requested before the count or byte budget
%% is used up (bytes estimated from the running average block size).
request_capacity(#state{downloaded = D, in_flight = IF,
                        downloaded_bytes = B,
                        avg_block_bytes = Avg} = State) ->
    ByCount = ?MAX_DOWNLOADED_AHEAD - maps:size(D) - maps:size(IF),
    ByBytes = (max_downloaded_bytes() - B - in_flight_bytes(State))
              div max(1, Avg),
    max(0, min(ByCount, ByBytes)).

%% Insert a downloaded block (raw payload or decoded) into the
%% ahead-of-validation buffer, or re-queue it when the count/byte budget
%% is full. next_to_validate is always kept so sequential connect can make
%% progress; to keep the buffer within its byte cap the highest buffered
%% blocks are given back to the queue to make room for it.
admit_downloaded(#state{downloaded = D, downloaded_bytes = Bytes,
                        next_to_validate = Next,
                        download_queue = Queue} = State,
                 Height, Block) ->
    case Height < Next orelse maps:is_key(Height, D) of
        true ->
            State;
        false ->
            BlockBytes = block_mem_bytes(Block),
            Cap = max_downloaded_bytes(),
            case Height =:= Next of
                true ->
                    State1 = make_room(BlockBytes, Cap, State),
                    put_downloaded(Height, Block, BlockBytes, State1);
                false ->
                    Over = maps:size(D) >= ?MAX_DOWNLOADED_AHEAD
                           orelse Bytes + BlockBytes > Cap,
                    case Over of
                        false ->
                            put_downloaded(Height, Block, BlockBytes, State);
                        true ->
                            Queue1 = [Height | lists:delete(Height, Queue)],
                            State#state{download_queue = Queue1}
                    end
            end
    end.

put_downloaded(Height, Block, BlockBytes,
               #state{downloaded = D, downloaded_bytes = Bytes} = State) ->
    State#state{downloaded = maps:put(Height, Block, D),
                downloaded_bytes = Bytes + BlockBytes}.

%% Give the highest buffered blocks back to the queue until BlockBytes
%% more fit under Cap. Only called for next_to_validate, which is not
%% buffered, so no validation worker holds any of these heights.
make_room(BlockBytes, Cap, #state{downloaded = D,
                                  downloaded_bytes = Bytes} = State) ->
    case Bytes + BlockBytes > Cap andalso maps:size(D) > 0 of
        true ->
            Top = lists:max(maps:keys(D)),
            State1 = remove_downloaded(Top, State),
            Queue1 = [Top | lists:delete(Top, State1#state.download_queue)],
            make_room(BlockBytes, Cap,
                      State1#state{download_queue = Queue1});
        false ->
            State
    end.

remove_downloaded(Height, #state{downloaded = D,
                                 downloaded_bytes = Bytes,
                                 block_source = Src} = State) ->
    case maps:take(Height, D) of
        {Block, D2} ->
            State#state{
                downloaded = D2,
                downloaded_bytes = max(0, Bytes - block_mem_bytes(Block)),
                block_source = maps:remove(Height, Src)
            };
        error ->
            State
    end.

%% Drop any buffered blocks at heights already below next_to_validate so stale
%% arrivals cannot keep downloaded > 0, block maybe_complete, or wedge the
%% stall watchdog at tip.
prune_stale_downloaded(#state{downloaded = D,
                              next_to_validate = NextH} = State) ->
    case [K || K <- maps:keys(D), K < NextH] of
        [] -> State;
        StaleKeys -> lists:foldl(fun remove_downloaded/2, State, StaleKeys)
    end.

%%% ===================================================================
%%% Internal: pipeline fill — request blocks from peers
%%% ===================================================================

fill_pipeline(#state{status = syncing} = State0) ->
    fill_pipeline_clean(prune_stale_downloaded(State0));
fill_pipeline(State) ->
    State.

fill_pipeline_clean(#state{status = syncing, download_queue = []} = State) ->
    %% Queue is empty. Check if we're done.
    maybe_complete(State);

fill_pipeline_clean(#state{status = syncing,
                           next_to_validate = NextH,
                           downloaded = Downloaded} = State) ->
    TotalInFlight = maps:size(State#state.in_flight),
    DownloadedAhead = maps:size(Downloaded),
    NeedNext = not maps:is_key(NextH, Downloaded),
    NextInFlight = maps:is_key(NextH, State#state.in_flight),
    BufferFull = pipeline_full(State),
    Headroom = max(1, ?MAX_DOWNLOADED_AHEAD - ?DEADLOCK_HEADROOM),

    %% Deadlock detection — two cases:
    %% 1) Hard deadlock: in_flight=0, buffer full, needed block missing
    %% 2) Soft deadlock: needed block not in buffer AND not in flight,
    %%    but buffer is full so no new requests can be made
    IsHardDeadlock = NeedNext
                     andalso TotalInFlight =:= 0
                     andalso DownloadedAhead >= Headroom,
    IsSoftDeadlock = NeedNext
                     andalso (not NextInFlight)
                     andalso BufferFull,

    State1 = case IsHardDeadlock orelse IsSoftDeadlock of
        true ->
            %% Evict enough of the highest buffered blocks to get below
            %% MAX_DOWNLOADED_AHEAD so the normal pipeline can resume.
            Keep = max(0, ?MAX_DOWNLOADED_AHEAD - 2 * ?DEADLOCK_HEADROOM),
            EvictTarget = max(0, DownloadedAhead - Keep),
            EvictCount = max(EvictTarget, ?DEADLOCK_HEADROOM),
            AllHeights = lists:sort(fun(A, B) -> A >= B end,
                                    maps:keys(Downloaded)),
            {ToEvict, _Keep} = take_from_queue(EvictCount, AllHeights),
            StateEv = lists:foldl(fun remove_downloaded/2, State, ToEvict),
            OldQueue = StateEv#state.download_queue,
            %% Remove NextH from queue if already there (avoid duplicates)
            CleanQueue = lists:delete(NextH, OldQueue),
            %% Put NextH at front, then re-queue evicted heights
            NewQueue = [NextH | ToEvict ++ CleanQueue],
            logger:info("block_sync: deadlock — need height ~B, "
                        "evicted ~B blocks (in_flight=~B), "
                        "blast-requesting gap from all peers",
                        [NextH, length(ToEvict), TotalInFlight]),
            %% Blast-request NextH from ALL connected peers for redundancy
            State_tmp = StateEv#state{download_queue = NewQueue},
            blast_request_height(NextH, State_tmp);
        false ->
            State
    end,
    %% Get available peers with capacity
    AvailablePeers = get_available_peers(State1),
    case AvailablePeers of
        [] ->
            State1;
        _ ->
            case pipeline_full(State1) of
                true ->
                    %% Buffer full — but if next_to_validate is
                    %% missing and not in flight, force-request it
                    %% to prevent starvation.
                    NextH1 = State1#state.next_to_validate,
                    NextMissing = not maps:is_key(NextH1,
                                    State1#state.downloaded),
                    NextNotInFlight = not maps:is_key(NextH1,
                                        State1#state.in_flight),
                    case NextMissing andalso NextNotInFlight of
                        true ->
                            blast_request_height(NextH1, State1);
                        false ->
                            State1
                    end;
                false ->
                    assign_blocks_to_peers(AvailablePeers, State1)
            end
    end.

%% Get peers that have capacity and advertised height >= the next requested
%% height, preferring outbound / tip-announcing peers over inbound crawlers.
get_available_peers(#state{download_queue = [ _ | _ ] = Queue} = State) ->
    get_available_peers(lists:min(Queue), State);
get_available_peers(#state{next_to_validate = NextH} = State) ->
    get_available_peers(NextH, State).

get_available_peers(ReqHeight, #state{peer_stats = PeerStats, peers = Peers}) ->
    Ranked = lists:filtermap(fun({Pid, Info}) ->
        Stats = maps:get(Pid, PeerStats, #peer_stats{}),
        IsFeeler = maps:get(conn_type, Info, full_relay) =:= feeler,
        HasCap = Stats#peer_stats.in_flight_count < ?MAX_PER_PEER,
        HasHeight = peer_has_height(Info, ReqHeight),
        case (not IsFeeler) andalso HasCap andalso HasHeight of
            true ->
                {true, {peer_sort_key(Pid, Info, Stats), Pid}};
            false ->
                false
        end
    end, maps:to_list(Peers)),
    [Pid || {_Key, Pid} <- lists:sort(Ranked)].

peer_advertised_height(Info) when is_map(Info) ->
    Heights = [V || K <- [best_height, start_height, height, peer_height],
                    {ok, V} <- [maps:find(K, Info)],
                    is_integer(V)],
    case Heights of
        [] -> unknown;
        _ -> {known, lists:max(Heights)}
    end;
peer_advertised_height(_) ->
    unknown.

peer_has_height(Info, ReqHeight) ->
    case peer_advertised_height(Info) of
        unknown -> true;
        {known, H} -> H >= ReqHeight
    end.

peer_sort_key(Pid, Info, Stats) ->
    DirRank = case maps:get(direction, Info, undefined) of
        outbound -> 0;
        undefined -> 1;
        inbound -> 2;
        _ -> 2
    end,
    TipRank = case maps:get(announced_tip, Info, false) =:= true
                   orelse maps:get(best_height, Info, 0) > 0 of
        true -> 0;
        false -> 1
    end,
    HeightScore = case peer_advertised_height(Info) of
        {known, H} -> H;
        unknown -> 0
    end,
    InFlight = case Stats of
        #peer_stats{in_flight_count = C} -> C;
        _ -> 0
    end,
    {DirRank, TipRank, -HeightScore, InFlight, Pid}.

%% Blast-request a specific height from ALL connected peers simultaneously.
%% Used during deadlock recovery to maximise the chance of getting the
%% needed block quickly.  Only the first arrival is kept (duplicates are
%% ignored in handle_block_received via hash_to_height lookup).
blast_request_height(Height, #state{peers = Peers,
                                     in_flight = InFlight,
                                     hash_to_height = H2H,
                                     peer_stats = AllStats} = State) ->
    case header_chain_hash(Height) of
        {ok, Hash} ->
          case failed_block(Hash) of
            failed ->
                State;
            false ->
            Item = #{type => ?MSG_WITNESS_BLOCK, hash => Hash},
            Now = erlang:monotonic_time(millisecond),
            RankedPeers = [
                {peer_sort_key(P, Info, maps:get(P, AllStats, #peer_stats{})), P}
                || {P, Info} <- maps:to_list(Peers),
                   maps:get(conn_type, Info, full_relay) =/= feeler,
                   not said_notfound(P, Hash, State),
                   peer_has_height(Info, Height)
            ],
            PeerList = [P || {_K, P} <- lists:sort(RankedPeers)],
            %% Pick the first peer as the "official" in_flight owner
            case PeerList of
                [] ->
                    %% No connected peers right now — e.g. force_unstick
                    %% just killed the only peer and its replacement is
                    %% still handshaking. Do NOT drop the height from the
                    %% request frontier: the caller already removed it
                    %% from in_flight, so returning the state unchanged
                    %% loses it entirely (not queued, not in flight, not
                    %% downloaded) and validation can never pass it —
                    %% issue #34's frontier hole, which forced the buffer
                    %% to fill to MAX_DOWNLOADED_AHEAD and evict 64 good
                    %% blocks every cycle. Re-queue it at the FRONT so
                    %% the next fill_pipeline (peer_connected) requests
                    %% it first. Core never drops a window block: every
                    %% in-flight removal leaves the block eligible for
                    %% FindNextBlocksToDownload's next walk
                    %% (net_processing.cpp:1199, 1394).
                    logger:warning("block_sync: blast_request — no "
                                   "connected peers, re-queueing height "
                                   "~B at front", [Height]),
                    Queue1 = [Height |
                              lists:delete(Height,
                                           State#state.download_queue)],
                    State#state{download_queue = Queue1};
                [Primary | _Others] ->
                    InFlight2 = maps:put(Height, {Primary, Now, Hash}, InFlight),
                    H2H2 = maps:put(Hash, Height, H2H),
                    %% Send getdata to ALL peers
                    lists:foreach(fun(P) ->
                        beamchain_peer:send_message(P,
                            {getdata, #{items => [Item]}})
                    end, PeerList),
                    %% Only count the primary peer's in_flight
                    PStats = maps:get(Primary, AllStats, #peer_stats{}),
                    PStats2 = PStats#peer_stats{
                        in_flight_count = PStats#peer_stats.in_flight_count + 1
                    },
                    AllStats2 = maps:put(Primary, PStats2, AllStats),
                    %% Remove Height from download_queue since it's now in_flight
                    Queue2 = lists:delete(Height, State#state.download_queue),
                    State#state{in_flight = InFlight2,
                                hash_to_height = H2H2,
                                peer_stats = AllStats2,
                                download_queue = Queue2}
            end
          end;
        not_found ->
            %% Same frontier invariant as request_batch: the caller already
            %% took Height out of in_flight, so put it back in the queue.
            logger:warning("block_sync: blast_request — no block index "
                           "for height ~B, kept queued", [Height]),
            Queue0 = State#state.download_queue,
            State#state{download_queue =
                            [Height | lists:delete(Height, Queue0)]}
    end.

%% Assign blocks from the queue to available peers.
%% Batches multiple block requests per peer in a single getdata message
%% for more efficient downloading.
assign_blocks_to_peers(Peers, State) ->
    assign_blocks_round_robin(Peers, Peers, State).

assign_blocks_round_robin([], _AllPeers, State) ->
    State;
assign_blocks_round_robin(_Peers, _AllPeers,
                           #state{download_queue = []} = State) ->
    State;
assign_blocks_round_robin([Peer | RestPeers], AllPeers, State) ->
    TotalInFlight = maps:size(State#state.in_flight),
    case pipeline_full(State) of
        true ->
            State;
        false ->
            %% How many blocks can this peer take?
            PeerStats = maps:get(Peer, State#state.peer_stats,
                                  #peer_stats{}),
            PeerCapacity = ?MAX_PER_PEER -
                           PeerStats#peer_stats.in_flight_count,
            GlobalCapacity = ?MAX_IN_FLIGHT - TotalInFlight,
            MemCapacity = request_capacity(State),
            BatchSize = min(PeerCapacity,
                            min(GlobalCapacity, MemCapacity)),
            case BatchSize > 0 of
                true ->
                    State2 = request_batch(Peer, BatchSize, State),
                    assign_blocks_round_robin(RestPeers, AllPeers, State2);
                false ->
                    assign_blocks_round_robin(RestPeers, AllPeers, State)
            end
    end.

%% Take up to BatchSize heights from the queue and send a batched
%% getdata message to the peer.
request_batch(Peer, BatchSize,
              #state{download_queue = Queue,
                     in_flight = InFlight,
                     hash_to_height = H2H,
                     peer_stats = AllStats} = State) ->
    {Heights, RestQueue0} = take_from_queue(BatchSize, Queue),
    case Heights of
        [] ->
            State;
        _ ->
            Now = erlang:monotonic_time(millisecond),
            PeerInfo = maps:get(Peer, State#state.peers, #{}),
            %% Look up hashes and build getdata items
            {Items, InFlight2, H2H2, _Skipped, NotHere} = lists:foldl(
                fun(Height, {ItemsAcc, IFAcc, H2HAcc, SkipAcc, NHAcc}) ->
                    case peer_has_height(PeerInfo, Height) of
                        false ->
                            %% Peer's advertised height is below Height:
                            %% leave queued for a peer at >= Height.
                            {ItemsAcc, IFAcc, H2HAcc, SkipAcc,
                             [Height | NHAcc]};
                        true ->
                    case header_chain_hash(Height) of
                        {ok, Hash} ->
                            case said_notfound(Peer, Hash, State) orelse
                                 failed_block(Hash) of
                                failed ->
                                    %% Core: a BLOCK_FAILED block is never
                                    %% requested.  The height is dropped
                                    %% from this plan; header sync has
                                    %% moved the best header off it.
                                    {ItemsAcc, IFAcc, H2HAcc, SkipAcc + 1,
                                     NHAcc};
                                true ->
                                    %% This peer told us it does not have
                                    %% the block: leave the height queued
                                    %% for another peer.
                                    {ItemsAcc, IFAcc, H2HAcc, SkipAcc,
                                     [Height | NHAcc]};
                                false ->
                                    Item = #{type => ?MSG_WITNESS_BLOCK,
                                             hash => Hash},
                                    IF = maps:put(Height, {Peer, Now, Hash},
                                                  IFAcc),
                                    H2HNew = maps:put(Hash, Height, H2HAcc),
                                    {[Item | ItemsAcc], IF, H2HNew, SkipAcc,
                                     NHAcc}
                            end;
                        not_found ->
                            %% No header for this height YET. Keep it in
                            %% the frontier: dropping it here (the old
                            %% code) left it neither queued, in flight
                            %% nor downloaded, so validation could never
                            %% pass it and every later start_sync with the
                            %% same target was a no-op -- the permanent
                            %% half of the 2026-10-07 mainnet wedges
                            %% (970298-970301 and 970315-970320 dropped
                            %% here, node stuck until restart). Core's
                            %% FindNextBlocksToDownload simply re-walks to
                            %% the best known header on the next pass.
                            logger:debug("block_sync: no block index for "
                                         "height ~B yet -- kept queued",
                                         [Height]),
                            {ItemsAcc, IFAcc, H2HAcc, SkipAcc + 1,
                             [Height | NHAcc]}
                    end
                    end
                end, {[], InFlight, H2H, 0, []}, Heights),
            RestQueue = lists:sort(NotHere) ++ RestQueue0,

            %% Send getdata with all items at once
            case Items of
                [] ->
                    State#state{download_queue = RestQueue,
                                hash_to_height = H2H2};
                _ ->
                    beamchain_peer:send_message(Peer,
                        {getdata, #{items => lists:reverse(Items)}}),
                    %% Update peer stats
                    NumRequested = length(Items),
                    Stats = maps:get(Peer, AllStats, #peer_stats{}),
                    Stats2 = Stats#peer_stats{
                        in_flight_count =
                            Stats#peer_stats.in_flight_count + NumRequested
                    },
                    AllStats2 = maps:put(Peer, Stats2, AllStats),
                    State#state{
                        download_queue = RestQueue,
                        in_flight = InFlight2,
                        hash_to_height = H2H2,
                        peer_stats = AllStats2
                    }
            end
    end.

%% Take up to N items from the front of a list.
take_from_queue(N, List) ->
    take_from_queue(N, List, []).

take_from_queue(0, Rest, Acc) ->
    {lists:reverse(Acc), Rest};
take_from_queue(_N, [], Acc) ->
    {lists:reverse(Acc), []};
take_from_queue(N, [H | T], Acc) ->
    take_from_queue(N - 1, T, [H | Acc]).

%%% ===================================================================
%%% Internal: block arrival and validation
%%% ===================================================================

%% A raw block payload (the wire bytes of a `block` message). beamchain_sync
%% forwards it undecoded so the decode happens once, in the validation
%% worker, and the buffer holds the compact wire form. Its hash is the
%% hash of the 80-byte header that starts it. A payload we did not ask for
%% (or that arrives outside block download) is decoded here and goes the
%% old decoded-block way; a payload that does not decode costs its sender
%% the same 20 points beamchain_sync used to give.
handle_raw_block(Peer, <<HeaderBin:80/binary, _/binary>> = Bin,
                 #state{status = syncing, hash_to_height = H2H} = State) ->
    Hash = beamchain_crypto:hash256(HeaderBin),
    case maps:is_key(Hash, H2H) of
        true -> handle_block_received(Peer, own_binary(Bin), Hash, State);
        false -> decode_and_handle(Peer, Bin, State)
    end;
handle_raw_block(Peer, Bin, State) ->
    decode_and_handle(Peer, Bin, State).

decode_and_handle(Peer, Bin, State) ->
    case beamchain_p2p_msg:decode_payload(block, Bin) of
        {ok, #block{} = Block} ->
            {noreply, State2} = handle_cast_1({block, Peer, Block}, State),
            State2;
        _Error ->
            beamchain_peer:add_misbehavior(Peer, 20),
            State
    end.

%% A payload can be a sub-binary of a larger receive buffer; holding it
%% would keep the whole buffer alive and the byte count would understate
%% it. Copy in that case so byte_size is what is really held.
own_binary(Bin) ->
    case binary:referenced_byte_size(Bin) > byte_size(Bin) of
        true -> binary:copy(Bin);
        false -> Bin
    end.

%% Hash of a buffered block: raw payload or decoded #block{}.
buffered_hash(<<HeaderBin:80/binary, _/binary>>) ->
    beamchain_crypto:hash256(HeaderBin);
buffered_hash(#block{header = Header}) ->
    beamchain_serialize:block_hash(Header).

handle_block_received(Peer, Block, State) ->
    BlockHash = beamchain_serialize:block_hash(Block#block.header),
    handle_block_received(Peer, Block, BlockHash, State).

handle_block_received(Peer, Block, BlockHash, State) ->
    %% Use hash_to_height reverse index for O(1) lookup
    case maps:find(BlockHash, State#state.hash_to_height) of
        {ok, Height} ->
            %% Remove from reverse index
            H2H2 = maps:remove(BlockHash, State#state.hash_to_height),

            case maps:find(Height, State#state.in_flight) of
                {ok, {RequestPeer, RequestedAt, _Hash}} ->
                    Now = erlang:monotonic_time(millisecond),
                    ResponseMs = Now - RequestedAt,

                    %% Remove from in_flight
                    InFlight2 = maps:remove(Height, State#state.in_flight),

                    %% Update requesting peer's stats
                    AllStats = update_peer_block_received(
                        RequestPeer, ResponseMs, State#state.peer_stats),

                    BlockSource2 = case Height >= State#state.next_to_validate of
                        true -> maps:put(Height, Peer, State#state.block_source);
                        false -> State#state.block_source
                    end,
                    State1 = State#state{
                        in_flight = InFlight2,
                        hash_to_height = H2H2,
                        pending_compact = maps:remove(BlockHash,
                                                      State#state.pending_compact),
                        cmpct_attempted = maps:remove(BlockHash,
                                                      State#state.cmpct_attempted),
                        peer_stats = AllStats,
                        peers = bump_peer_height(Peer, Height, State#state.peers),
                        block_source = BlockSource2,
                        avg_block_bytes = update_avg_block_bytes(
                                            Block,
                                            State#state.avg_block_bytes)
                    },
                    %% Store in downloaded map, or re-queue if over budget
                    State2 = admit_downloaded(State1, Height, Block),

                    %% Try to validate as many sequential blocks as possible
                    State3 = validate_sequential(State2),

                    %% Fill pipeline with freed capacity
                    fill_pipeline(State3);

                error ->
                    %% Height was in hash index but not in_flight (race)
                    State#state{
                        hash_to_height = H2H2,
                        cmpct_attempted = maps:remove(BlockHash,
                                                      State#state.cmpct_attempted)
                    }
            end;

        error ->
            %% Unsolicited block, ignore
            logger:debug("block_sync: unsolicited block ~s from ~p",
                         [hash_hex(BlockHash), Peer]),
            State
    end.

%% Handle an unsolicited block (received outside of IBD syncing state).
%% Validates and connects the block directly to the chain tip.
%% chainstate:connect_block/1 handles full validation, storage, and tip update.
handle_unsolicited_block(Peer, Block, State0) ->
    BlockHash = beamchain_serialize:block_hash(Block#block.header),
    State = clear_registered_block_request(BlockHash, State0),
    case beamchain_db:has_block(BlockHash) of
        true ->
            %% Already have this block, ignore
            State;
        false ->
            Params = State#state.params,
            %% G19c (Core validation.cpp:4325): drop unrequested blocks that are
            %% more than MIN_BLOCKS_TO_KEEP heights ahead of the active tip.
            %% This protects the pruning window and prevents CPU-DoS via a
            %% large burst of valid-but-far-future blocks.
            %% Derive the candidate block height from its parent's index entry.
            %% If the parent is not yet in the index, BlockHeight is unknown and
            %% we skip the gate (connect_block will reject with bad_prevblk).
            PrevHash = (Block#block.header)#block_header.prev_hash,
            {TipHeight, BlockHeightKnown, BlockHeight} =
                case beamchain_chainstate:get_tip_height() of
                    {ok, TH} ->
                        case beamchain_db:get_block_index_by_hash(PrevHash) of
                            {ok, #{height := PH}} ->
                                {TH, true, PH + 1};
                            not_found ->
                                {TH, false, 0}
                        end;
                    not_found ->
                        {-1, false, 0}
                end,
            case BlockHeightKnown andalso is_too_far_ahead(BlockHeight, TipHeight) of
                true ->
                    logger:debug("block_sync: dropping unrequested block ~s — "
                                 "too far ahead (height ~B > tip ~B + ~B)",
                                 [hash_hex(BlockHash), BlockHeight,
                                  TipHeight, ?MIN_BLOCKS_TO_KEEP]),
                    State;
                false ->
                    %% 1. Context-free validation
                    case beamchain_validation:check_block(Block, Params) of
                        ok ->
                            %% 2. Connect via chainstate — this does contextual
                            %%    validation, UTXO updates, block storage, block
                            %%    index, and tip update all in one call.
                            case unsolicited_connect(Block) of
                                ok ->
                                    {ok, {_, Height}} = beamchain_chainstate:get_tip(),
                                    %% Tx index entries are written atomically
                                    %% inside connect_block (via
                                    %% direct_atomic_connect_writes), in the same
                                    %% WriteBatch as the block/index. No separate
                                    %% per-tx store_tx_index pass here — it is
                                    %% redundant and its N synchronous gen_server
                                    %% calls saturate beamchain_db (W-replay wedge
                                    %% at h491872: store_tx_index gen_server:call
                                    %% timeout).
                                    logger:info("block_sync: connected unsolicited "
                                                "block ~s at height ~B from ~p",
                                                [hash_hex(BlockHash), Height, Peer]),
                                    Peers2 = bump_peer_height(Peer, Height,
                                                              State#state.peers),
                                    case State#state.status of
                                        syncing ->
                                            State#state{peers = Peers2};
                                        _ ->
                                            State#state{
                                                peers = Peers2,
                                                next_to_validate =
                                                    max(State#state.next_to_validate,
                                                        Height + 1),
                                                target_height =
                                                    max(State#state.target_height,
                                                        Height)
                                            }
                                    end;
                                {error, Reason} ->
                                    case unsolicited_connect_penalty(Reason) of
                                        0 when Reason =/= bad_prevblk ->
                                            %% Gate 6: a local fault (or an
                                            %% unknown reason) is not the
                                            %% peer's doing. No penalty, no
                                            %% mark; the block is fetched
                                            %% again by normal sync.
                                            logger:warning("block_sync: unsolicited block ~s "
                                                           "not connected (~p) -- local / "
                                                           "non-verdict failure, peer ~p "
                                                           "not penalised",
                                                           [hash_hex(BlockHash), Reason, Peer]),
                                            State;
                                        0 ->
                                            %% The block does not extend our
                                            %% tip (parent unknown yet, or a
                                            %% competing branch).  Core's
                                            %% CMPCTBLOCK/HEADERS handling
                                            %% (net_processing.cpp:4485) asks
                                            %% for headers instead of DoSing:
                                            %% the peer did nothing wrong.
                                            %% Banning here dropped the ONLY
                                            %% upstream peer mid-sync (regtest
                                            %% relay test 2026-09-26).
                                            logger:info("block_sync: unsolicited block ~s "
                                                        "does not connect (~p) — requesting "
                                                        "headers from ~p, not penalising",
                                                        [hash_hex(BlockHash), Reason, Peer]),
                                            _ = (catch beamchain_header_sync:probe_peer(Peer)),
                                            State;
                                        Score ->
                                            %% G16/G17 fix: connect_block failures include
                                            %% BLOCK_MUTATED (defense-in-depth re-check at
                                            %% connect time) and BLOCK_INVALID_HEADER
                                            %% (contextual header check).  Bitcoin Core
                                            %% calls Misbehaving(pfrom, 100, …) for both
                                            %% (validation.cpp ProcessNewBlock).  Log at
                                            %% warning so the event is visible, then penalise.
                                            logger:warning("block_sync: unsolicited block ~s "
                                                           "failed connect: ~p — penalising peer ~p",
                                                           [hash_hex(BlockHash), Reason, Peer]),
                                            beamchain_peer:add_misbehavior(Peer, Score),
                                            State
                                    end
                            end;
                        {error, Reason} ->
                            logger:warning("block_sync: unsolicited block ~s "
                                           "failed validation: ~p",
                                           [hash_hex(BlockHash), Reason]),
                            beamchain_peer:add_misbehavior(Peer, 20),
                            State
                    end
            end
    end.

%% Running average wire size (weight 1/8 per block). Only raw payloads
%% carry their wire size; a decoded block leaves the estimate alone.
update_avg_block_bytes(Bin, Avg) when is_binary(Bin) ->
    max(1, (Avg * 7 + byte_size(Bin)) div 8);
update_avg_block_bytes(_Block, Avg) ->
    Avg.

%% Update peer stats after receiving a block.
update_peer_block_received(Peer, ResponseMs, AllStats) ->
    Stats = maps:get(Peer, AllStats, #peer_stats{}),
    NewTotal = Stats#peer_stats.total_blocks + 1,
    NewTotalTime = Stats#peer_stats.total_time_ms + ResponseMs,
    AvgMs = NewTotalTime div max(1, NewTotal),
    Stats2 = Stats#peer_stats{
        in_flight_count = max(0, Stats#peer_stats.in_flight_count - 1),
        total_blocks = NewTotal,
        total_time_ms = NewTotalTime,
        avg_response_ms = AvgMs
    },
    maps:put(Peer, Stats2, AllStats).

%% Validate blocks sequentially starting from next_to_validate.
%%
%% Async (production): hand the block at next_to_validate to a validation
%% worker and return at once; the worker's result comes back as
%% {bs_validated, ...} (finish_connect/3), which applies it and starts the
%% next block. Inline (async_validate = false): connect every consecutive
%% buffered block here, as before.
validate_sequential(#state{async_validate = true} = State) ->
    validate_async(State);
validate_sequential(State) ->
    validate_sequential(State, ?MAX_VALIDATE_BATCH).

validate_sequential(State, 0) ->
    %% Batch limit reached — schedule continuation to yield to gen_server.
    %% Refresh in-flight timestamps so validation time isn't counted as stall.
    self() ! continue_validation,
    refresh_in_flight_timestamps(State);
validate_sequential(State, Remaining) ->
    case beamchain_chainstate:is_chain_paused() of
        true ->
            %% dumptxoutset rollback in progress (Core NetworkDisable): the
            %% chainstate is rewound below the tip and refuses connects. Park
            %% the downloaded blocks and look again shortly; nothing is
            %% counted as a validation failure.
            park_for_chain_pause(State);
        false ->
            validate_sequential_inner(fast_forward(State), Remaining)
    end.

park_for_chain_pause(State0) ->
    %% A prepared worker exists only beside a connecting one; parking leaves
    %% nothing connecting, so drop it (the block stays buffered and is
    %% prepared again when connecting resumes).
    State = cancel_prepared(State0),
    %% One pending re-check at a time (block arrivals during the pause would
    %% otherwise each start their own 250 ms chain of timers).
    case get(chain_pause_timer) of
        T when is_reference(T) ->
            case erlang:read_timer(T) of
                false -> put(chain_pause_timer,
                             erlang:send_after(250, self(), continue_validation));
                _ -> ok
            end;
        _ ->
            put(chain_pause_timer,
                erlang:send_after(250, self(), continue_validation))
    end,
    refresh_in_flight_timestamps(State).

%% Fast-forward: if next_to_validate is behind the chainstate tip,
%% skip directly to tip+1 (avoids re-downloading already-connected
%% blocks). But only over heights where the connected chainstate
%% AGREES with the active header chain — when the header chain has
%% reorganised to a heavier fork below the connected tip, the blocks
%% from fork_point+1 must be re-downloaded and reconnected via the
%% reorg path, so we must not fast-forward past the fork point.
fast_forward(State0) ->
    #state{next_to_validate = NextH,
           downloaded = Downloaded} = State = prune_stale_downloaded(State0),
    case beamchain_chainstate:get_tip() of
        {ok, {TipHash, TipH}} when TipH >= NextH ->
            %% Highest height the connected chain still agrees with the
            %% active header chain. == TipH in linear IBD (byte-identical
            %% to the old behaviour); < TipH only on a divergent reorg.
            ForkH = find_download_fork_height(TipHash, TipH),
            FFTarget = min(TipH, ForkH),
            case FFTarget >= NextH of
                true ->
                    logger:info("block_sync: fast-forward next_to_validate "
                                "from ~B to ~B (chainstate tip ahead)",
                                [NextH, FFTarget + 1]),
                    StaleKeys = [K || K <- maps:keys(Downloaded),
                                      K =< FFTarget],
                    StateFF = lists:foldl(fun remove_downloaded/2,
                                          State, StaleKeys),
                    Queue2 = [H || H <- StateFF#state.download_queue,
                                   H > FFTarget],
                    StateFF#state{
                        next_to_validate = FFTarget + 1,
                        download_queue = Queue2
                    };
                false ->
                    %% next_to_validate is already at or past the fork
                    %% point (fork-aware re-download in progress) — do
                    %% not fast-forward over the divergent region.
                    State
            end;
        _ ->
            State
    end.

validate_sequential_inner(#state{next_to_validate = NextH,
                            downloaded = Downloaded} = State, Remaining) ->
    case maps:find(NextH, Downloaded) of
        {ok, Entry} ->
            Result = validate_inline(NextH, Entry, State),
            case apply_validation_result(NextH, buffered_hash(Entry),
                                         Result, State) of
                {continue, State3} ->
                    %% Continue validating the next one
                    validate_sequential_inner(State3, Remaining - 1);
                {stop, State3} ->
                    State3
            end;
        error ->
            %% Not yet downloaded, nothing to do
            State
    end.

validate_inline(Height, Entry, State) ->
    case decode_buffered(Entry) of
        {ok, Block} -> connect_result(validate_and_connect(Height, Block, State));
        {error, Reason} -> {decode_error, Reason}
    end.

connect_result({ok, Outcome, _State}) -> {ok, Outcome};
connect_result({skip_to, SkipH, _State}) -> {skip_to, SkipH};
connect_result({error, _} = Error) -> Error.

%% A buffered raw payload is decoded with the very function beamchain_sync
%% used before it forwarded payloads raw, so what decodes (and what does
%% not) is unchanged.
decode_buffered(#block{} = Block) ->
    {ok, Block};
decode_buffered(Bin) when is_binary(Bin) ->
    case beamchain_p2p_msg:decode_payload(block, Bin) of
        {ok, #block{} = Block} -> {ok, Block};
        {error, Reason} -> {error, Reason};
        Other -> {error, Other}
    end.

%% Apply the result of connecting the block at NextH (hash Hash) to the
%% download state. Shared by inline and async validation, so both make the
%% same decisions. {continue, _} when the cursor advanced (the caller may
%% connect the next block), {stop, _} otherwise.
apply_validation_result(NextH, Hash, {ok, Outcome}, State) ->
    %% All three success outcomes advance the sequential cursor (the
    %% block was durably accepted at NextH); Outcome only controls
    %% logging + whether the active-chain post-steps ran inside
    %% validate_and_connect:
    %%   active      — extended the active tip (linear IBD or a direct
    %%                 extension accepted by submit).
    %%   reorg       — this block's branch overtook the active chain; the
    %%                 tip flipped to the heavier fork (Core
    %%                 ActivateBestChain). Advance and continue connecting
    %%                 its descendants.
    %%   side_branch — the fork is still building up BELOW the active tip
    %%                 (not yet heavier). The block is stored on the
    %%                 side-branch index; we advance WITHOUT requiring it
    %%                 to connect to the active tip, so the next fork block
    %%                 can be fetched and submitted until one tips the work
    %%                 balance and triggers the reorg above.
    case Outcome of
        active ->
            ok;
        reorg ->
            logger:info("block_sync: reorg at height ~B — "
                        "active tip flipped to the heavier "
                        "branch", [NextH]);
        side_branch ->
            logger:info("block_sync: height ~B accepted on a "
                        "side branch below the active tip "
                        "(fork still building)", [NextH])
    end,
    %% Remove from downloaded, advance counter
    State3a = remove_downloaded(NextH, State),
    {continue, State3a#state{
                 next_to_validate = NextH + 1,
                 blocks_validated = State#state.blocks_validated + 1,
                 notfound_from = maps:remove(Hash, State3a#state.notfound_from)
               }};
apply_validation_result(NextH, _Hash, {skip_to, SkipH}, State) ->
    %% Block was already connected — jump next_to_validate to TipH+1 and
    %% discard any stale buffered blocks below that height to avoid
    %% re-downloading them.
    logger:info("block_sync: skipping next_to_validate "
                "from ~B to ~B (tip already ahead)",
                [NextH, SkipH]),
    StaleKeys = [K || K <- maps:keys(State#state.downloaded), K < SkipH],
    State2a = lists:foldl(fun remove_downloaded/2, State, StaleKeys),
    %% Also clear any stale entries from download_queue
    Queue2 = [H || H <- State2a#state.download_queue, H >= SkipH],
    {continue, State2a#state{
                 next_to_validate = SkipH,
                 download_queue = Queue2
               }};
apply_validation_result(_NextH, _Hash, {error, chain_paused}, State) ->
    %% The pause began between the check above and the connect: keep the
    %% block buffered, retry after it.
    {stop, park_for_chain_pause(State)};
apply_validation_result(NextH, Hash, {decode_error, Reason}, State) ->
    %% The payload under a requested header does not decode as a block.
    %% Not a verdict about the header (another copy may be fine): score the
    %% peer that delivered it as beamchain_sync did for an undecodable
    %% block, drop it and request the height again.
    Source = maps:get(NextH, State#state.block_source, undefined),
    logger:warning("block_sync: block ~s at height ~B from ~p does not "
                   "decode (~p) -- re-requesting",
                   [hash_hex(Hash), NextH, Source, Reason]),
    case is_pid(Source) of
        true -> beamchain_peer:add_misbehavior(Source, 20);
        false -> ok
    end,
    StateR = remove_downloaded(NextH, State),
    Queue = [NextH | lists:delete(NextH, StateR#state.download_queue)],
    {stop, StateR#state{download_queue = Queue}};
apply_validation_result(NextH, Hash, {error, Reason}, State) ->
    State2 = case {beamchain_fatal:is_aborted(),
                   is_consensus_verdict(Reason)} of
        {true, _} ->
            %% Gate 6: the node is latched (AbortNode). Whatever this
            %% connect returned, it is not a verdict; stop, mark nothing,
            %% punish nobody.
            halt_sync_aborted(NextH, Reason, State);
        {false, true} ->
            invalid_block_found(NextH, Hash, Reason, State);
        {false, false} when Reason =:= duplicate_invalid ->
            cached_invalid_block(NextH, Hash, State);
        {false, false} ->
            case is_block_mutated(Reason) of
                true ->
                    mutated_block_received(NextH, Hash, Reason, State);
                false ->
                    validation_retry_or_halt(NextH, Reason, State)
            end
    end,
    {stop, State2}.

%%% -------------------------------------------------------------------
%%% Async validation: one worker connects the block at next_to_validate
%%% while this process keeps downloading; one more may decode and
%%% pre-check the next block meanwhile.
%%% -------------------------------------------------------------------

validate_async(#state{connecting = undefined} = State) ->
    case beamchain_chainstate:is_chain_paused() of
        true -> park_for_chain_pause(State);
        false -> start_connect(fast_forward(State))
    end;
validate_async(State) ->
    maybe_prepare_next(State).

%% Start connecting the block at next_to_validate, if it is buffered:
%% promote the prepared worker when it holds that block, else spawn one.
%% A prepared worker is promoted only if it holds the very block now
%% buffered at next_to_validate (same height AND same hash): the block at a
%% height can change under it (a re-plan onto another branch).
start_connect(#state{next_to_validate = NextH, downloaded = D,
                     prepared = Prepared} = State) ->
    case maps:find(NextH, D) of
        {ok, Entry} ->
            Hash = buffered_hash(Entry),
            {Worker, State1} =
                case Prepared of
                    #{height := NextH, hash := Hash} ->
                        {Prepared, State#state{prepared = undefined}};
                    _ ->
                        S1 = cancel_prepared(State),
                        {spawn_validation(NextH, Entry, S1), S1}
                end,
            #{pid := Pid, ref := Ref} = Worker,
            Pid ! {bs_go, Ref},
            maybe_prepare_next(State1#state{connecting = Worker});
        error ->
            cancel_prepared(State)
    end.

%% While a block connects, let one more worker decode and pre-check the
%% next buffered block (context-free work only; it waits for a go before
%% it reads or changes the chain).
maybe_prepare_next(#state{connecting = #{height := H}, prepared = undefined,
                          downloaded = D} = State) ->
    case maps:find(H + 1, D) of
        {ok, Entry} ->
            State#state{prepared = spawn_validation(H + 1, Entry, State)};
        error ->
            State
    end;
maybe_prepare_next(State) ->
    State.

cancel_prepared(#state{prepared = #{pid := Pid, mref := MRef}} = State) ->
    erlang:demonitor(MRef, [flush]),
    exit(Pid, kill),
    State#state{prepared = undefined};
cancel_prepared(State) ->
    State.

spawn_validation(Height, Entry, #state{params = Params, assume_valid = AV,
                                       assume_valid_height = AVH}) ->
    Parent = self(),
    Ref = make_ref(),
    %% Only what validate_and_connect reads; the buffers stay here.
    Ctx = #state{params = Params, assume_valid = AV,
                 assume_valid_height = AVH},
    Hash = buffered_hash(Entry),
    {Pid, MRef} = spawn_monitor(
                    fun() ->
                        validation_worker(Parent, Ref, Height, Entry, Ctx)
                    end),
    #{ref => Ref, pid => Pid, mref => MRef, height => Height, hash => Hash}.

%% Decode and run the context-free check first; then wait for the go, and
%% only then do what validate_and_connect does after its own check (tip
%% guard, connect or submit). The check's outcome -- a value, a throw, an
%% error -- is replayed at the same point the inline path runs it, so the
%% result is the same as validate_and_connect's on the same block.
validation_worker(Parent, Ref, Height, Entry, Ctx) ->
    PMon = erlang:monitor(process, Parent),
    Prepared = case decode_buffered(Entry) of
        {ok, Block} -> {ok, Block, precheck(Block, Height, Ctx)};
        {error, Reason} -> {decode_error, Reason}
    end,
    receive
        {bs_go, Ref} ->
            Result = case Prepared of
                {decode_error, R} ->
                    {decode_error, R};
                {ok, Block2, Pre} ->
                    connect_result(
                      connect_phase(Height, Block2,
                                    fun() -> replay_precheck(Pre) end, Ctx))
            end,
            Parent ! {bs_validated, Ref, Height, Result};
        {'DOWN', PMon, process, Parent, _} ->
            ok
    end.

precheck(Block, Height, #state{params = Params}) ->
    try {value, check_block_step(Block, Height, Params)}
    catch Class:Reason:Stack -> {raised, Class, Reason, Stack}
    end.

replay_precheck({value, V}) -> V;
replay_precheck({raised, Class, Reason, Stack}) ->
    erlang:raise(Class, Reason, Stack).

%% The connecting worker finished (Result) or died. Apply the result,
%% keep the prepared worker only if it holds the new next_to_validate and
%% nothing was deferred, replay deferred casts, then start the next
%% connect and refill the pipeline.
finish_connect(Height, Result,
               #state{connecting = #{hash := Hash}} = State0) ->
    State = State0#state{connecting = undefined},
    {Cont, State1} = apply_validation_result(Height, Hash, Result, State),
    NextH = State1#state.next_to_validate,
    State2 = case State1#state.prepared of
        #{height := NextH} when Cont =:= continue,
                                State1#state.deferred =:= [] ->
            case maps:is_key(NextH, State1#state.downloaded) of
                true -> State1;
                false -> cancel_prepared(State1)
            end;
        _ ->
            cancel_prepared(State1)
    end,
    State3 = replay_deferred(State2),
    State4 = case Cont =:= continue
                  andalso State3#state.status =:= syncing of
        true -> validate_sequential(State3);
        false -> State3
    end,
    fill_pipeline(State4).

%% Replay deferred casts in arrival order while no block is connecting; if
%% one of them starts a connect, the rest wait for that one too.
replay_deferred(#state{deferred = [Msg | Rest], connecting = undefined} = S) ->
    {noreply, S2} = handle_cast_now(Msg, S#state{deferred = Rest}),
    replay_deferred(S2);
replay_deferred(State) ->
    State.

%% The node latched (beamchain_fatal) during or before this connect: stop
%% block download for good -- the VM is shutting down with status 1.
halt_sync_aborted(NextH, Reason, State) ->
    logger:emergency("block_sync: node aborted (~p); connect at height ~B "
                     "returned ~p -- halting sync, block NOT marked, "
                     "nobody punished",
                     [beamchain_fatal:reason(), NextH, Reason]),
    State2 = cancel_timers(State),
    State2#state{status = idle,
                 download_queue = [],
                 in_flight = #{},
                 hash_to_height = #{},
                 downloaded = #{},
                 downloaded_bytes = 0,
                 block_source = #{}}.

%% A NON-verdict connect failure (local I/O / timeout, a killed script
%% worker, a missing parent): unchanged behaviour --
%% re-fetch and retry, halting after MAX_VALIDATION_RETRIES. The block is
%% NOT marked invalid and nobody is punished: the next copy may be fine.
validation_retry_or_halt(NextH, Reason, State) ->
    Failures = State#state.validation_failures,
    RetryCount = maps:get(NextH, Failures, 0) + 1,
    Failures2 = maps:put(NextH, RetryCount, Failures),
    case RetryCount >= ?MAX_VALIDATION_RETRIES of
        true ->
            logger:error("block_sync: validation failed at height ~B "
                         "after ~B retries (~p), halting sync",
                         [NextH, RetryCount, Reason]),
            %% Stop sync entirely — operator must investigate.
            %% Clear downloaded buffer for this height.
            StateF = remove_downloaded(NextH, State),
            StateF#state{status = idle,
                         download_queue = [],
                         validation_failures = Failures2};
        false ->
            logger:error("block_sync: validation failed at height ~B: ~p "
                         "(retry ~B/~B)",
                         [NextH, Reason, RetryCount,
                          ?MAX_VALIDATION_RETRIES]),
            %% Re-queue the failed block for retry.
            StateR = remove_downloaded(NextH, State),
            Queue = [NextH | StateR#state.download_queue],
            StateR#state{download_queue = Queue,
                         validation_failures = Failures2}
    end.

%% The block at NextH failed with a BLOCK_MUTATED reason (witness stripped
%% or corrupted, merkle root mismatch, mutated merkle tree, duplicate txid).
%% Core Chainstate::InvalidBlockFound skips BLOCK_MUTATED (validation.cpp:
%% another peer's body or witness for the same header hash may be valid),
%% while BlockChecked -> MaybePunishNodeForBlock punishes the sender
%% (net_processing.cpp:1919-1924).
%%
%% Synchronously evict Source's unvalidated pipeline state (in-flight
%% assignments, buffered blocks above NextH, and peers/peer_stats membership,
%% plus recording Source in notfound_from for Hash so exempt manual/noban
%% peers are never re-asked for Hash either) before fill_pipeline runs, keep
%% status = syncing with NextH at the head of download_queue, and do NOT
%% increment validation_failures.
mutated_block_received(NextH, Hash, Reason, State0) ->
    Source = maps:get(NextH, State0#state.block_source, undefined),
    logger:warning("block_sync: block ~s at height ~B from ~p is mutated (~p) "
                   "-- punishing sender, re-requesting without marking invalid",
                   [hash_hex(Hash), NextH, Source, Reason]),
    State1 = cancel_prepared(remove_downloaded(NextH, State0)),
    case is_pid(Source) of
        true ->
            beamchain_peer_manager:misbehaving(
              Source, 100,
              iolist_to_binary(io_lib:format("mutated block: ~p", [Reason]))),
            NF0 = State1#state.notfound_from,
            NF1 = maps:put(Hash,
                           lists:usort([Source | maps:get(Hash, NF0, [])]),
                           NF0),
            State2 = requeue_peer_blocks(Source,
                                         State1#state{notfound_from = NF1}),
            BufferedFromSource =
                [H || H <- maps:keys(State2#state.downloaded),
                      H > NextH,
                      maps:get(H, State2#state.block_source, undefined)
                          =:= Source],
            State3 = lists:foldl(fun remove_downloaded/2,
                                 State2, BufferedFromSource),
            BlockSource2 = maps:filter(
                             fun(_H, P) -> P =/= Source end,
                             State3#state.block_source),
            Peers2 = maps:remove(Source, State3#state.peers),
            PeerStats2 = maps:remove(Source, State3#state.peer_stats),
            RequeueFromBuf =
                [H || H <- BufferedFromSource,
                      not maps:is_key(H, State3#state.in_flight)],
            Queue2 = [NextH | lists:usort(
                                lists:delete(
                                  NextH,
                                  RequeueFromBuf ++
                                      State3#state.download_queue))],
            State3#state{block_source = BlockSource2,
                         peers = Peers2,
                         peer_stats = PeerStats2,
                         download_queue = Queue2};
        false ->
            Queue2 = [NextH | lists:usort(
                                lists:delete(NextH,
                                             State1#state.download_queue))],
            State1#state{download_queue = Queue2}
    end.

%% The block at NextH failed CONSENSUS validation. Core:
%%   Chainstate::InvalidBlockFound -> BLOCK_FAILED_VALID (+ descendants via
%%   InvalidChainFound / SetBlockFailureFlags), RecalculateBestHeader;
%%   BlockChecked -> MaybePunishNodeForBlock(mapBlockSource peer).
%% It is never re-requested (its header is refused from now on, see
%% beamchain_header_sync), the peer that DELIVERED it is punished (a local
%% peer is only disconnected -- beamchain_peer_manager:misbehaving/3 applies
%% Core's IsLocal exemption), and the header chain is rewound so the valid
%% competitor at this height is fetched. The old path re-requested the block
%% MAX_VALIDATION_RETRIES times and then halted block download for good.
invalid_block_found(NextH, Hash, Reason, State) ->
    Source = maps:get(NextH, State#state.block_source, undefined),
    logger:warning("block_sync: block ~s at height ~B is invalid (~p), "
                   "delivered by ~p -- marking failed, not re-requesting",
                   [hash_hex(Hash), NextH, Reason, Source]),
    _ = (catch beamchain_chainstate:invalid_block_found(Hash)),
    case is_pid(Source) of
        true ->
            beamchain_peer_manager:misbehaving(
              Source, 100,
              iolist_to_binary(io_lib:format("invalid block: ~p", [Reason])));
        false ->
            ok
    end,
    _ = (catch beamchain_header_sync:invalid_block_found(Hash, NextH, Source)),
    %% Everything queued / in flight / buffered at or above NextH was on the
    %% failed branch. Go idle; the next headers_complete re-arms from the
    %% (rewound) header chain.
    State2 = cancel_timers(State),
    State2#state{status = idle,
                 download_queue = [],
                 in_flight = #{},
                 hash_to_height = #{},
                 downloaded = #{},
                 downloaded_bytes = 0,
                 block_source = #{},
                 validation_failures =
                     maps:remove(NextH, State#state.validation_failures)}.

%% The block at NextH is already failed (invalidateblock or an earlier
%% verdict): Core BLOCK_CACHED_INVALID.  Nothing to mark and -- the block was
%% asked for by us, off a header chain that was still on the failed branch --
%% nobody to punish (Core discourages only an outbound peer that is ON an
%% invalid chain, and our request is the cause here).  Never retried: the
%% header chain is rewound off it and download goes idle until it re-arms
%% from the recomputed best header.
cached_invalid_block(NextH, Hash, State) ->
    logger:warning("block_sync: block ~s at height ~B is marked invalid "
                   "(duplicate-invalid) -- not connected, not re-requested",
                   [hash_hex(Hash), NextH]),
    _ = (catch beamchain_header_sync:invalid_block_found(Hash, NextH,
                                                         undefined)),
    State2 = cancel_timers(State),
    State2#state{status = idle,
                 download_queue = [],
                 in_flight = #{},
                 hash_to_height = #{},
                 downloaded = #{},
                 downloaded_bytes = 0,
                 block_source = #{},
                 validation_failures =
                     maps:remove(NextH, State#state.validation_failures)}.

%% Is a connect failure a VERDICT about the block itself (Core
%% BLOCK_CONSENSUS / BLOCK_INVALID_HEADER as returned by ConnectBlock /
%% ContextualCheckBlock(Header) / CheckBlock), as opposed to something that
%% must not mark it invalid? An explicit allow-list: an unknown or new
%% token stays a non-verdict (retry), never a false invalid mark.
%% NON-verdicts, deliberately absent:
%%   BLOCK_MUTATED (Core InvalidBlockFound skips these: another copy of
%%     the same header may be valid) -- bad_merkle_root, mutated_merkle,
%%     dup_txid, bad_witness_nonce_size, bad_witness_commitment,
%%     unexpected_witness, missing_witness_commitment;
%%   missing parent / ordering -- bad_prevblk, missing_prev_index;
%%   BLOCK_TIME_FUTURE -- time_too_new (may become valid later);
%%   local failures -- {exit_during_connect,_}, {internal_error,_},
%%     {post_validation_failure,_}, script_check_worker_crash,
%%     {script_verify_failed, NonInteger} (a killed/crashed worker, 30fdcfb),
%%     missing_undo_data, undo_data_inconsistent, timeouts.
-spec is_consensus_verdict(term()) -> boolean().
is_consensus_verdict({check_block_failed, R}) ->
    is_consensus_verdict(R);
is_consensus_verdict({script_verify_failed, Idx}) when is_integer(Idx) ->
    true;
is_consensus_verdict(R) when is_atom(R) ->
    lists:member(R, [bad_cb_amount, bad_cb_height, bad_coinbase_length,
                     bad_txns_nonfinal, sequence_lock_not_met,
                     bad_txns_bip30, missing_inputs, insufficient_input,
                     premature_spend_of_coinbase, input_values_outofrange,
                     fee_outofrange, accumulated_fee_outofrange,
                     total_output_overflow, negative_output,
                     output_too_large, duplicate_inputs, null_input,
                     no_inputs, no_outputs, no_transactions,
                     first_tx_not_coinbase, extra_coinbase,
                     bad_blk_sigops, bad_blk_weight, bad_blk_length,
                     bad_diffbits, time_too_old, time_timewarp_attack,
                     high_hash]);
is_consensus_verdict(_) ->
    false.

%% check_block's bad_blk_weight counts witness bytes, which the txid merkle
%% root does not commit to. Core checks CheckWitnessMalleation
%% (BLOCK_MUTATED, validation.cpp:4169) BEFORE bad-blk-weight (4180) in
%% ContextualCheckBlock, so junk witness data that pushes an honest block
%% over the weight limit is a mutation, never a verdict. Give the witness
%% check the first word here: its failure (a non-verdict) replaces the
%% weight verdict; a block whose witness IS committed and still too heavy
%% keeps bad_blk_weight and is marked.
-spec weight_failure_reason(#block{}, non_neg_integer(), map()) -> term().
weight_failure_reason(Block, Height, Params) ->
    case catch beamchain_validation:check_witness_malleation(Block, Height,
                                                             Params) of
        ok -> bad_blk_weight;
        {error, WitnessReason} -> WitnessReason;
        %% Could not establish that the witness is committed: not a
        %% verdict (marking needs certainty), retried like a local fault.
        Other -> {internal_error, {witness_check, Other}}
    end.

%% `failed` when Hash was failed (invalidateblock or a consensus verdict, or
%% a descendant of one), else false.
failed_block(Hash) ->
    case catch beamchain_chainstate:is_known_invalid(Hash) of
        true -> failed;
        _ -> false
    end.

said_notfound(Peer, Hash, #state{notfound_from = NF}) ->
    lists:member(Peer, maps:get(Hash, NF, [])).

%% Validate and connect a single block.
%% Delegates to beamchain_chainstate which manages the UTXO cache,
%% then stores block data and updates the block index.
validate_and_connect(Height, Block, #state{params = Params} = State) ->
    connect_phase(Height, Block,
                  fun() -> check_block_step(Block, Height, Params) end,
                  State).

%% Step 1 of validate_and_connect: the context-free block check. Returns
%% ok or throws the reason, exactly as the inline step did.
check_block_step(Block, Height, Params) ->
    case beamchain_validation:check_block(Block, Params) of
        ok -> ok;
        {error, bad_blk_weight} ->
            throw(weight_failure_reason(Block, Height, Params));
        {error, E1} -> throw(E1)
    end.

%% validate_and_connect with its context-free check supplied as CheckFun
%% (run at the same point, inside the same try): the async worker computes
%% the check before it is allowed to connect and replays its outcome here.
connect_phase(Height, Block, CheckFun,
              #state{assume_valid = AssumeValid,
                     assume_valid_height = AVHeight} = State) ->
    PrevHash = (Block#block.header)#block_header.prev_hash,
    try
        %% 0. Guard against replaying a block that was already connected
        %%    (e.g. after a gen_server call timeout where the chainstate
        %%    processed the block but the caller didn't see the reply).
        %%    Only fires when the connected tip is itself on the active
        %%    header chain — in a divergent reorg (the connected tip is a
        %%    stale fork below the active header tip) the height-based
        %%    "already connected" shortcut is wrong: the fork-chain blocks
        %%    being re-downloaded from fork_point+1 genuinely need to be
        %%    connected via the reorg path even though their heights are
        %%    <= the (stale) connected tip height.
        TipInfo = beamchain_chainstate:get_tip(),
        case TipInfo of
            {ok, {TipHash0, TipH}} when TipH >= Height ->
                case is_on_active_header_chain(TipHash0, TipH) of
                    true ->
                        logger:info("block_sync: height ~B already "
                                    "connected (tip=~B), skipping ahead",
                                    [Height, TipH]),
                        throw(already_connected);
                    false ->
                        ok
                end;
            _ -> ok
        end,

        %% 1. Context-free block check
        ok = CheckFun(),

        %% 2. Connect block. If it extends the connected tip (linear IBD,
        %%    the common case) use connect_block/1 — the fast path, exactly
        %%    as before. Otherwise the block is on a heavier fork that
        %%    diverges below the connected tip; route through submit_block/1,
        %%    the side-branch + reorg dispatcher (Core ActivateBestChain:
        %%    disconnect to the fork point, connect the heavier branch).
        %%
        %%    Outcome (an atom) records which active-chain post-processing is
        %%    required and is surfaced to validate_sequential_inner:
        %%      active      — block is now the active tip at this height
        %%                    (linear connect_block, or submit_block accepted
        %%                    it as a direct extension of the active tip)
        %%      reorg       — a side branch overtook the active chain and the
        %%                    tip flipped to it (Core ActivateBestChain)
        %%      side_branch — stored on a (not-yet-heavier) side branch; the
        %%                    body + side-branch index are durably persisted
        %%                    by submit_block, but the block is NOT on the
        %%                    active chain at this height, so the active-chain
        %%                    post-steps (3-5 below) must be SKIPPED — running
        %%                    them would index this fork block's txs and rewrite
        %%                    the height-keyed status of the *active* chain's
        %%                    block at this height, corrupting both.
        ConnectedTipHash = case TipInfo of
            {ok, {THash, _}} -> THash;
            _ -> undefined
        end,
        Outcome = case PrevHash =:= ConnectedTipHash of
            true ->
                case beamchain_chainstate:connect_block(Block) of
                    ok -> active;
                    {error, E2} -> throw(E2)
                end;
            false ->
                %% Non-extending block — dispatch to the reorg-aware path.
                case beamchain_chainstate:submit_block(Block) of
                    {ok, active}      -> active;
                    {ok, reorg}       -> reorg;
                    {ok, side_branch} -> side_branch;
                    %% Already stored, tip unchanged: same no-op as before
                    %% submit_block told the two apart.
                    {ok, duplicate}   -> side_branch;
                    {error, E2}       -> throw(E2)
                end
        end,

        %% 3-5. Active-chain post-processing. Only valid when the block is
        %% now on the active chain at Height (active / reorg). For a
        %% side_branch the block is durably stored by submit_block but lives
        %% below the active tip on a fork, so we must not touch the active
        %% height-keyed index / tx-index slots.
        case Outcome of
            side_branch ->
                ok;
            _ ->
                %% 3. Block body: ALREADY persisted — do not write it again.
                %%
                %% direct_atomic_connect_writes puts {BlocksCF, Hash, BlockBin}
                %% in the same WriteBatch as the block index and reverse index
                %% (beamchain_db.erl:645), and sets ?BLOCK_HAVE_DATA on the
                %% entry. store_block/2 does exactly one thing —
                %% rocksdb:put(cf_blocks, Hash, BlockBin) (beamchain_db.erl:889)
                %% — so calling it here re-serialised the WHOLE block via
                %% encode_block, recomputed block_hash, and pushed identical
                %% bytes to an identical key through a synchronous
                %% gen_server:call round-trip on the single beamchain_db
                %% process. Once per block, for nothing.
                %%
                %% Safe for every outcome reaching this branch: side_branch is
                %% handled above (submit_block persists it via
                %% persist_side_branch_block), and both `active` and `reorg`
                %% funnel through do_connect_block -> do_connect_block_inner,
                %% whose single direct_atomic_connect_writes call is the ONLY
                %% writer of block bodies on the active path. A block could not
                %% be active without it — find_best_valid_chain filters on
                %% ?BLOCK_HAVE_DATA, which that write is what sets.
                %%
                %% This is the same removal already made for the tx-index pass
                %% in step 4 below, for the same reason: that duplicate
                %% saturated the db mailbox and wedged block_sync at h491872.

                %% 4. Tx index entries are already persisted atomically by
                %% connect_block (direct_atomic_connect_writes) in the SAME
                %% WriteBatch as the block index and reverse index. The former
                %% separate per-tx store_tx_index/2 pass here re-wrote every
                %% entry via N synchronous gen_server:call round-trips through
                %% the single beamchain_db process; under the windowed-replay
                %% gap-fill flood that saturated the db mailbox and made one
                %% store_tx_index call exceed its 30s timeout, crashing and
                %% re-wedging block_sync at h491872 (zero forward progress).
                %% Removed: the atomic write already durably holds the index.

                %% 5. Block-index status: ALREADY final — do not write it.
                %%
                %% This step used to re-read the height-keyed entry and
                %% store it back with a plain status of 2 (BLOCK_VALID_TREE).
                %% direct_atomic_connect_writes had just stored
                %% VALID_SCRIPTS|HAVE_DATA|HAVE_UNDO (29) in the same
                %% WriteBatch as the body (beamchain_chainstate.erl, FIX-33),
                %% so the "update" was a DOWNGRADE that cleared HAVE_DATA,
                %% HAVE_UNDO and the scripts validity level on every block
                %% connected through this path — all of IBD and every block
                %% at the tip. find_best_valid_chain filters on HAVE_DATA, so
                %% reconsiderblock on a P2P-synced node left the tip stuck
                %% below the reconsidered block.
                %%
                %% Core raises nStatus with RaiseValidity / `|= BLOCK_HAVE_*`
                %% (chain.h, validation.cpp ConnectBlock / ReceivedBlock-
                %% Transactions) and never assigns over the have-bits. Both
                %% `active` and `reorg` funnel through do_connect_block_inner,
                %% whose atomic write is the single, correct writer here.
                ok
        end,

        %% 6. Log checkpoint every UTXO_FLUSH_INTERVAL blocks
        SkipScripts = AssumeValid =/= <<0:256>> andalso
                      AVHeight > 0 andalso Height =< AVHeight,
        case Height rem 1000 =:= 0 of
            true ->
                logger:info("block_sync: checkpoint at height ~B "
                            "(~s scripts)",
                            [Height,
                             case SkipScripts of
                                 true -> "skipping";
                                 false -> "verifying"
                             end]);
            false ->
                ok
        end,

        {ok, Outcome, State}
    catch
        throw:already_connected ->
            %% Re-query tip to find skip target (catch vars are unsafe)
            SkipTarget = case beamchain_chainstate:get_tip() of
                {ok, {_, CurTip}} -> CurTip + 1;
                _ -> Height + 1
            end,
            {skip_to, SkipTarget, State};
        throw:Reason -> {error, Reason};
        exit:Reason ->
            logger:error("block_sync: exit at height ~B: ~p",
                         [Height, Reason]),
            %% Wrapped so no exit reason can ever look like a verdict token.
            {error, {exit_during_connect, Reason}};
        error:Reason:Stack ->
            logger:error("block_sync: error at height ~B: ~p~n~p",
                         [Height, Reason, Stack]),
            {error, {internal_error, Reason}}
    end.

%% Pure predicate: true when an unrequested block is too far ahead of the
%% active tip to bother with. Mirrors Core validation.cpp:4325:
%%   fTooFarAhead = pindex->nHeight > ActiveHeight() + MIN_BLOCKS_TO_KEEP
%% BlockHeight is the candidate's height; TipHeight is the active chain tip.
%% Both are non-negative integers (genesis = 0).
-spec is_too_far_ahead(non_neg_integer(), integer()) -> boolean().
is_too_far_ahead(BlockHeight, TipHeight) ->
    BlockHeight > TipHeight + ?MIN_BLOCKS_TO_KEEP.

%% Pure predicate: true when a cmpctblock's height is more than
%% MAX_CMPCTBLOCK_DEPTH blocks below the active tip.
%% Mirrors Core net_processing.cpp:2466 depth guard:
%%   if (pindex->nHeight >= tip->nHeight - MAX_CMPCTBLOCK_DEPTH) → send cmpctblock
%%   else → send full block
%% On the receiving side we reject cmpctblocks that are too deep to avoid
%% storing unbounded pending_compact state for blocks whose mempool overlap
%% with the sender is negligible.
-spec is_cmpctblock_too_deep(non_neg_integer(), integer()) -> boolean().
is_cmpctblock_too_deep(BlockHeight, TipHeight) ->
    BlockHeight < TipHeight - ?MAX_CMPCTBLOCK_DEPTH.

%% Look up the height of the assumevalid block at startup.
lookup_assume_valid_height(<<0:256>>) ->
    -1;
lookup_assume_valid_height(Hash) ->
    case beamchain_db:get_block_index_by_hash(Hash) of
        {ok, #{height := H}} -> H;
        not_found -> -1  %% headers not yet synced, will update later
    end.

%% NOTE: the former store_tx_index/2 helper was removed. The tx index is now
%% written exclusively (and atomically) by beamchain_chainstate:connect_block
%% via beamchain_db:direct_atomic_connect_writes/5, which puts every tx-index
%% entry into the same rocksdb WriteBatch as the block and block index. The
%% old post-connect per-tx pass here issued one synchronous gen_server:call
%% per transaction to the single beamchain_db process; during the windowed
%% modern-replay gap-fill it saturated that mailbox and a single call exceeded
%% its 30s timeout, wedging block_sync at height 491872 with no forward
%% progress. Note direct_atomic_connect_writes writes the tx index
%% unconditionally, so getindexinfo/gettxlocation remain fully populated.

%% Reset in-flight request timestamps so validation time isn't counted
%% as network stall time. Called after a batch of validation completes.
refresh_in_flight_timestamps(#state{in_flight = InFlight} = State) ->
    Now = erlang:monotonic_time(millisecond),
    InFlight2 = maps:map(fun(_Height, {Peer, _OldTime, Hash}) ->
        {Peer, Now, Hash}
    end, InFlight),
    State#state{in_flight = InFlight2}.

%%% ===================================================================
%%% Internal: stall detection
%%% ===================================================================

check_stalls(#state{in_flight = InFlight} = State) ->
    Now = erlang:monotonic_time(millisecond),
    maps:fold(fun(Height, {Peer, RequestedAt, _Hash}, AccState) ->
        %% Adaptive timeout: base * 2^stall_count
        PeerStallCount = case maps:get(Peer, AccState#state.peer_stats, undefined) of
            undefined -> 0;
            PS -> PS#peer_stats.stall_count
        end,
        Timeout = min(?MAX_TIMEOUT_MS,
                      ?INITIAL_TIMEOUT_MS * (1 bsl PeerStallCount)),
        Elapsed = Now - RequestedAt,
        case Elapsed > Timeout of
            true ->
                logger:debug("block_sync: stall at height ~B from ~p "
                             "(~Bms > ~Bms)",
                             [Height, Peer, Elapsed, Timeout]),
                handle_stall(Height, Peer, AccState);
            false ->
                AccState
        end
    end, State, InFlight).

%% Watchdog escalation: called when next_to_validate has not advanced for
%% multiple stall_check ticks. Evict any in_flight entry at Height, force-
%% kill the stuck peer (the gentle disconnect cast may not have propagated),
%% then blast-request Height from ALL connected peers so the next arrival
%% unblocks us regardless of which peer is actually healthy.
force_unstick(Height, State) ->
    {State1, StuckPeer} = case maps:find(Height, State#state.in_flight) of
        {ok, {P, _, Hash}} ->
            logger:warning("block_sync: force_unstick — evicting in_flight "
                           "height ~B from peer ~p", [Height, P]),
            beamchain_peer:disconnect(P),
            catch exit(P, stall_unstick),
            InFlight2 = maps:remove(Height, State#state.in_flight),
            H2H2 = maps:remove(Hash, State#state.hash_to_height),
            Pending2 = maps:remove(Hash, State#state.pending_compact),
            Attempted2 = maps:remove(Hash, State#state.cmpct_attempted),
            AllStats2 = decrement_peer_in_flight(P, State#state.peer_stats),
            Peers2 = maps:remove(P, State#state.peers),
            PeerStats3 = maps:remove(P, AllStats2),
            {State#state{in_flight = InFlight2, hash_to_height = H2H2,
                         pending_compact = Pending2,
                         cmpct_attempted = Attempted2,
                         peers = Peers2, peer_stats = PeerStats3}, P};
        error ->
            {State, undefined}
    end,
    %% Re-gather peers in case peer_manager has new connections since start_sync.
    Fresh = gather_connected_peers(),
    Merged = maps:merge(Fresh, State1#state.peers),
    Merged2 = case StuckPeer of
        undefined -> Merged;
        _ -> maps:remove(StuckPeer, Merged)
    end,
    MergedStats = maps:merge(
        maps:from_list([{P, #peer_stats{}} || P <- maps:keys(Merged2),
                                              not maps:is_key(P, State1#state.peer_stats)]),
        State1#state.peer_stats),
    State2 = State1#state{peers = Merged2, peer_stats = MergedStats},
    blast_request_height(Height, State2).

handle_stall(Height, Peer, #state{in_flight = InFlight,
                                    hash_to_height = H2H,
                                    peer_stats = AllStats} = State) ->
    %% Remove from in_flight and reverse index, re-queue
    StallHash = case maps:get(Height, InFlight, undefined) of
        {_, _, H} -> H;
        _ -> undefined
    end,
    InFlight2 = maps:remove(Height, InFlight),
    {H2H2, Pending2, Attempted2} = case StallHash of
        undefined ->
            {H2H, State#state.pending_compact, State#state.cmpct_attempted};
        _ ->
            {maps:remove(StallHash, H2H),
             maps:remove(StallHash, State#state.pending_compact),
             maps:remove(StallHash, State#state.cmpct_attempted)}
    end,
    Queue = [Height | State#state.download_queue],

    %% Update peer stall count
    Stats = maps:get(Peer, AllStats, #peer_stats{}),
    Stats2 = Stats#peer_stats{
        stall_count = Stats#peer_stats.stall_count + 1,
        in_flight_count = max(0, Stats#peer_stats.in_flight_count - 1)
    },
    AllStats2 = maps:put(Peer, Stats2, AllStats),

    %% Score misbehavior for stalling block downloads (+50 per stall)
    beamchain_peer:add_misbehavior(Peer, 50),

    %% If peer has stalled too many times, disconnect
    case Stats2#peer_stats.stall_count >= 3 of
        true ->
            logger:info("block_sync: disconnecting stalling peer ~p", [Peer]),
            beamchain_peer:disconnect(Peer),
            %% Re-queue ALL blocks from this peer
            requeue_peer_blocks(Peer,
                State#state{in_flight = InFlight2,
                            hash_to_height = H2H2,
                            pending_compact = Pending2,
                            cmpct_attempted = Attempted2,
                            download_queue = Queue,
                            peer_stats = AllStats2});
        false ->
            State#state{in_flight = InFlight2,
                        hash_to_height = H2H2,
                        pending_compact = Pending2,
                        cmpct_attempted = Attempted2,
                        download_queue = Queue,
                        peer_stats = AllStats2}
    end.

%%% ===================================================================
%%% Internal: notfound handling
%%% ===================================================================

%% Handle notfound response — peer doesn't have the requested blocks.
%% Drops that peer's pending_compact entry, clears cmpct_attempted and the
%% matching in_flight row, records notfound_from, and returns any unsolicited
%% {Height, Hash} pairs that need immediate reassignment outside syncing.
handle_notfound_items(Peer, Items, State) ->
    lists:foldl(fun(Item, {AccState, DroppedAcc}) ->
        case notfound_item_hash(Item) of
            {ok, Hash} ->
                handle_notfound_hash(Peer, Hash, AccState, DroppedAcc);
            error ->
                {AccState, DroppedAcc}
        end
    end, {State, []}, Items).

notfound_item_hash({_Type, Hash}) when is_binary(Hash) -> {ok, Hash};
notfound_item_hash(#{hash := Hash}) when is_binary(Hash) -> {ok, Hash};
notfound_item_hash(_) -> error.

add_notfound_peer(Hash, Peer, NF) ->
    maps:put(Hash, lists:usort([Peer | maps:get(Hash, NF, [])]), NF).

drop_peer_pending_compact_hash(Peer, Hash, PC) ->
    case maps:find(Hash, PC) of
        {ok, {_PS, _At, P}} when P =:= Peer ->
            {maps:remove(Hash, PC), true};
        _ ->
            {PC, false}
    end.

resolve_known_block_height(Hash, #state{hash_to_height = H2H}) ->
    case maps:find(Hash, H2H) of
        {ok, H} ->
            {ok, H};
        error ->
            case catch beamchain_db:get_block_index_by_hash(Hash) of
                {ok, #{height := H}} when is_integer(H), H >= 0 -> {ok, H};
                _ -> unknown
            end
    end.

handle_notfound_hash(Peer, Hash, AccState, DroppedAcc) ->
    {PC2, DroppedPending} = drop_peer_pending_compact_hash(
                                Peer, Hash, AccState#state.pending_compact),
    case maps:find(Hash, AccState#state.hash_to_height) of
        {ok, Height} ->
            NF2 = add_notfound_peer(Hash, Peer, AccState#state.notfound_from),
            case maps:find(Height, AccState#state.in_flight) of
                {ok, {ReqPeer, _ReqAt, Hash}} when ReqPeer =:= Peer ->
                    InFlight2 = maps:remove(Height, AccState#state.in_flight),
                    H2H2 = maps:remove(Hash, AccState#state.hash_to_height),
                    AllStats = decrement_peer_in_flight(
                                   Peer, AccState#state.peer_stats),
                    CA2 = case maps:is_key(Hash, PC2) of
                        true -> AccState#state.cmpct_attempted;
                        false -> maps:remove(Hash, AccState#state.cmpct_attempted)
                    end,
                    case AccState#state.status of
                        syncing ->
                            Queue2 = [Height |
                                      lists:delete(Height,
                                                   AccState#state.download_queue)],
                            {AccState#state{in_flight = InFlight2,
                                            hash_to_height = H2H2,
                                            pending_compact = PC2,
                                            cmpct_attempted = CA2,
                                            download_queue = Queue2,
                                            peer_stats = AllStats,
                                            notfound_from = NF2},
                             DroppedAcc};
                        _ ->
                            {AccState#state{in_flight = InFlight2,
                                            hash_to_height = H2H2,
                                            pending_compact = PC2,
                                            cmpct_attempted = CA2,
                                            peer_stats = AllStats,
                                            notfound_from = NF2},
                             [{Height, Hash} | DroppedAcc]}
                    end;
                {ok, {_OtherPeer, _ReqAt, Hash}} ->
                    {AccState#state{pending_compact = PC2,
                                    notfound_from = NF2},
                     DroppedAcc};
                _ ->
                    H2H2 = maps:remove(Hash, AccState#state.hash_to_height),
                    CA2 = case maps:is_key(Hash, PC2) of
                        true -> AccState#state.cmpct_attempted;
                        false -> maps:remove(Hash, AccState#state.cmpct_attempted)
                    end,
                    {AccState#state{hash_to_height = H2H2,
                                    pending_compact = PC2,
                                    cmpct_attempted = CA2,
                                    notfound_from = NF2},
                     DroppedAcc}
            end;
        error when DroppedPending ->
            NF2 = add_notfound_peer(Hash, Peer, AccState#state.notfound_from),
            CA2 = maps:remove(Hash, AccState#state.cmpct_attempted),
            State1 = AccState#state{pending_compact = PC2,
                                    cmpct_attempted = CA2,
                                    notfound_from = NF2},
            case resolve_known_block_height(Hash, State1) of
                {ok, Height} ->
                    case maps:is_key(Height, State1#state.in_flight)
                         orelse maps:is_key(Height, State1#state.downloaded) of
                        true ->
                            {State1, DroppedAcc};
                        false when State1#state.status =:= syncing ->
                            Queue2 = [Height |
                                      lists:delete(Height,
                                                   State1#state.download_queue)],
                            {State1#state{download_queue = Queue2}, DroppedAcc};
                        false ->
                            {State1, [{Height, Hash} | DroppedAcc]}
                    end;
                unknown ->
                    {State1, DroppedAcc}
            end;
        error ->
            {AccState, DroppedAcc}
    end.

unsolicited_timeout_ms() ->
    case application:get_env(beamchain, unsolicited_block_timeout_ms,
                             ?INITIAL_TIMEOUT_MS) of
        Ms when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?INITIAL_TIMEOUT_MS
    end.

sync_unsolicited_stall_timer(#state{status = syncing} = State) ->
    State;
sync_unsolicited_stall_timer(#state{stall_timer = ST} = State) ->
    case earliest_unsolicited_request_at(State) of
        undefined ->
            case ST of
                undefined ->
                    State;
                _ ->
                    erlang:cancel_timer(ST),
                    receive stall_check -> ok after 0 -> ok end,
                    State#state{stall_timer = undefined}
            end;
        EarliestReqAt ->
            case ST of
                undefined ->
                    Now = erlang:monotonic_time(millisecond),
                    Delay = max(1,
                                (EarliestReqAt + unsolicited_timeout_ms())
                                - Now + 1),
                    Timer = erlang:send_after(Delay, self(), stall_check),
                    State#state{stall_timer = Timer};
                _ ->
                    State
            end
    end.

earliest_unsolicited_request_at(#state{in_flight = IF,
                                       pending_compact = PC}) ->
    IFT = [ReqAt || {_Peer, ReqAt, _Hash} <- maps:values(IF)],
    PCT = [ReqAt || {_PS, ReqAt, _Peer} <- maps:values(PC)],
    case IFT ++ PCT of
        [] -> undefined;
        Times -> lists:min(Times)
    end.

check_unsolicited_stalls(State0) ->
    Now = erlang:monotonic_time(millisecond),
    TimeoutMs = unsolicited_timeout_ms(),
    {State1, DroppedIF} = expire_unsolicited_in_flight(Now, TimeoutMs, State0),
    {State2, DroppedPC} = expire_unsolicited_pending_compact(Now, TimeoutMs,
                                                             State1),
    Dropped = lists:usort(DroppedIF ++ DroppedPC),
    lists:foldl(
        fun({Height, Hash}, Acc) ->
            reassign_unsolicited_block(Height, Hash, Acc)
        end,
        State2,
        Dropped).

expire_unsolicited_in_flight(Now, TimeoutMs, State0) ->
    Expired = lists:keysort(
        1,
        [{Height, Peer, Hash}
         || {Height, {Peer, ReqAt, Hash}}
                <- maps:to_list(State0#state.in_flight),
            Now - ReqAt >= TimeoutMs]),
    lists:foldl(
        fun({Height, Peer, Hash}, {Acc, DroppedAcc}) ->
            InFlight2 = maps:remove(Height, Acc#state.in_flight),
            H2H2 = maps:remove(Hash, Acc#state.hash_to_height),
            PC2 = maps:remove(Hash, Acc#state.pending_compact),
            CA2 = maps:remove(Hash, Acc#state.cmpct_attempted),
            NF2 = add_notfound_peer(Hash, Peer, Acc#state.notfound_from),
            Stats0 = maps:get(Peer, Acc#state.peer_stats, #peer_stats{}),
            Stats1 = Stats0#peer_stats{
                stall_count = Stats0#peer_stats.stall_count + 1,
                in_flight_count = max(0, Stats0#peer_stats.in_flight_count - 1)
            },
            AllStats2 = maps:put(Peer, Stats1, Acc#state.peer_stats),
            beamchain_peer:add_misbehavior(Peer, 50),
            case Stats1#peer_stats.stall_count >= 3 of
                true -> beamchain_peer:disconnect(Peer);
                false -> ok
            end,
            {Acc#state{in_flight = InFlight2,
                       hash_to_height = H2H2,
                       pending_compact = PC2,
                       cmpct_attempted = CA2,
                       peer_stats = AllStats2,
                       notfound_from = NF2},
             [{Height, Hash} | DroppedAcc]}
        end,
        {State0, []},
        Expired).

expire_unsolicited_pending_compact(Now, TimeoutMs, State0) ->
    Expired = [{Hash, Peer}
               || {Hash, {_PS, ReqAt, Peer}}
                      <- maps:to_list(State0#state.pending_compact),
                  Now - ReqAt >= TimeoutMs],
    lists:foldl(
        fun({Hash, Peer}, {Acc, DroppedAcc}) ->
            HeightRes = resolve_known_block_height(Hash, Acc),
            PC2 = maps:remove(Hash, Acc#state.pending_compact),
            CA2 = maps:remove(Hash, Acc#state.cmpct_attempted),
            H2H2 = maps:remove(Hash, Acc#state.hash_to_height),
            NF2 = add_notfound_peer(Hash, Peer, Acc#state.notfound_from),
            beamchain_peer:add_misbehavior(Peer, 50),
            Acc1 = Acc#state{pending_compact = PC2,
                             cmpct_attempted = CA2,
                             hash_to_height = H2H2,
                             notfound_from = NF2},
            case HeightRes of
                {ok, Height} ->
                    case maps:is_key(Height, Acc1#state.in_flight)
                         orelse maps:is_key(Height, Acc1#state.downloaded) of
                        true -> {Acc1, DroppedAcc};
                        false -> {Acc1, [{Height, Hash} | DroppedAcc]}
                    end;
                unknown ->
                    {Acc1, DroppedAcc}
            end
        end,
        {State0, []},
        Expired).

%%% ===================================================================
%%% Internal: BIP152 compact block handling
%%% ===================================================================

%% Handle a compact block message.
%% Try to reconstruct the full block using mempool transactions.
%% If successful, process it like a regular block.
%% If missing transactions, send getblocktxn request.
handle_cmpctblock_received(Peer, CmpctBlock, State) ->
    #{header := Header} = CmpctBlock,
    BlockHash = beamchain_serialize:block_hash(Header),
    case is_cmpct_already_have(BlockHash, State) of
        true ->
            State1 = note_cmpct_announcer_height(Peer, Header, BlockHash,
                                                 State),
            clear_cmpct_attempted(BlockHash, State1);
        false ->
            case is_cmpct_fallback_active(BlockHash, State) of
                true ->
                    note_cmpct_announcer_height(Peer, Header, BlockHash, State);
                false ->
                    dispatch_cmpctblock(Peer, CmpctBlock, BlockHash, State)
            end
    end.

dispatch_cmpctblock(Peer, CmpctBlock, BlockHash, State) ->
    %% Check if we requested this block in an active sync pass
    case State#state.status of
        syncing ->
            case maps:find(BlockHash, State#state.hash_to_height) of
                {ok, Height} ->
                    do_handle_cmpctblock(Peer, CmpctBlock, BlockHash, Height,
                                         State);
                error ->
                    do_handle_unsolicited_cmpctblock(Peer, CmpctBlock,
                                                     BlockHash, State)
            end;
        _ ->
            do_handle_unsolicited_cmpctblock(Peer, CmpctBlock, BlockHash, State)
    end.

is_cmpct_already_have(BlockHash, State) ->
    case (catch beamchain_db:has_block(BlockHash)) =:= true of
        true ->
            true;
        false ->
            case maps:find(BlockHash, State#state.hash_to_height) of
                {ok, Height} ->
                    maps:is_key(Height, State#state.downloaded)
                    orelse (State#state.status =:= syncing
                            andalso Height < State#state.next_to_validate);
                error ->
                    false
            end
    end.

is_cmpct_fallback_active(BlockHash, State) ->
    Now = erlang:monotonic_time(millisecond),
    TimeoutMs = unsolicited_timeout_ms(),
    case maps:find(BlockHash, State#state.cmpct_attempted) of
        {ok, AttemptAt} when Now - AttemptAt < TimeoutMs ->
            has_live_cmpct_owner(BlockHash, Now, TimeoutMs, State);
        _ ->
            false
    end.

has_live_cmpct_owner(BlockHash, Now, TimeoutMs, State) ->
    InPending = case maps:find(BlockHash, State#state.pending_compact) of
        {ok, {_PS, ReqAt, ReqPeer}} ->
            Now - ReqAt < TimeoutMs
            andalso is_cmpct_owner_alive(ReqPeer);
        error ->
            false
    end,
    InPending orelse case maps:find(BlockHash, State#state.hash_to_height) of
        {ok, Height} ->
            case maps:find(Height, State#state.in_flight) of
                {ok, {IFPeer, IFReqAt, BlockHash}} ->
                    Now - IFReqAt < TimeoutMs
                    andalso is_cmpct_owner_alive(IFPeer);
                _ ->
                    false
            end;
        error ->
            false
    end.

is_cmpct_owner_alive(Peer) when is_pid(Peer) ->
    node(Peer) =/= node() orelse is_process_alive(Peer);
is_cmpct_owner_alive(_) ->
    true.

note_cmpct_announcer_height(Peer, Header, BlockHash, State) ->
    case maps:find(BlockHash, State#state.hash_to_height) of
        {ok, H} ->
            State#state{peers = bump_peer_height(Peer, H, State#state.peers)};
        error ->
            PrevHash = Header#block_header.prev_hash,
            case resolve_unsolicited_cmpct_height(BlockHash, PrevHash) of
                {ok, H0} ->
                    Known = (catch header_chain_hash(H0)) =:= {ok, BlockHash}
                            orelse (catch beamchain_db:has_block(BlockHash)) =:= true
                            orelse maps:is_key(BlockHash, State#state.pending_compact),
                    case Known of
                        true ->
                            State#state{peers = bump_peer_height(Peer, H0,
                                                                 State#state.peers)};
                        false ->
                            State
                    end;
                unknown ->
                    State
            end
    end.

mark_cmpct_attempted(BlockHash, State) ->
    Now = erlang:monotonic_time(millisecond),
    State#state{cmpct_attempted =
                    maps:put(BlockHash, Now, State#state.cmpct_attempted)}.

clear_cmpct_attempted(BlockHash, State) ->
    State#state{
        pending_compact = maps:remove(BlockHash, State#state.pending_compact),
        cmpct_attempted = maps:remove(BlockHash, State#state.cmpct_attempted)
    }.

%% Process a cmpctblock we did NOT request (high-bandwidth tip-follow).
%%
%% We send sendcmpct(announce=true, v2) to every peer, so every Core peer
%% announces new blocks to us ONLY as a cmpctblock -- it marks the block as
%% announced and never follows up with headers or inv. Core's CMPCTBLOCK
%% handler therefore (1) runs the header through ProcessNewBlockHeaders
%% first, whatever happens to the body, and (2) on a partial reconstruction
%% asks for the missing txs / the full block -- it never drops the
%% announcement (net_processing.cpp ProcessMessage CMPCTBLOCK).
%%
%% beamchain dropped every partial reconstruction at debug level and never
%% stored the header, so a block whose txs were not all in our mempool (the
%% normal case) was simply never heard of: restart.log since 2026-10-05 has
%% 0 blocks connected this way and every new block was learned from a newly
%% connected peer's version height or the 5-minute random probe. That is
%% the "headers stop advancing" half of every 2026-10-07 wedge (970353:
%% 31 minutes, 3 blocks, no announcement reached header_sync).
do_handle_unsolicited_cmpctblock(Peer, CmpctBlock, BlockHash, State0) ->
    #{header := Header} = CmpctBlock,
    PrevHash = Header#block_header.prev_hash,
    %% (1) The header goes to header_sync first (Core ProcessNewBlockHeaders):
    %% if it extends our header chain it is stored and block download
    %% follows through the normal path, whatever the body does here.
    _ = (catch beamchain_header_sync:handle_headers(Peer, [Header])),
    ResolvedHeight = resolve_unsolicited_cmpct_height(BlockHash, PrevHash),
    State = case ResolvedHeight of
        {ok, H0} ->
            case (catch header_chain_hash(H0)) =:= {ok, BlockHash} of
                true ->
                    State0#state{peers = bump_peer_height(Peer, H0,
                                                          State0#state.peers)};
                false ->
                    State0
            end;
        unknown ->
            State0
    end,
    case beamchain_compact_block:init_compact_block(CmpctBlock) of
        {ok, CompactState} ->
            RecentTxns = State#state.recent_txns,
            case beamchain_compact_block:try_reconstruct(CompactState,
                                                         RecentTxns) of
                {ok, Block} ->
                    logger:info("block_sync: reconstructed unsolicited "
                                "cmpctblock ~s from ~p (BIP152 hb tip)",
                                [hash_hex(BlockHash), Peer]),
                    StateC = handle_unsolicited_block(Peer, Block, State),
                    case StateC#state.status =:= syncing
                         andalso StateC#state.connecting =:= undefined of
                        true -> fill_pipeline(validate_sequential(StateC));
                        false -> StateC
                    end;
                {partial, _PartialState} ->
                    %% (2) Never drop it when eligible: register BlockHash ->
                    %% Height in hash_to_height (and in_flight) before
                    %% requesting the full block from the announcer so a
                    %% syncing arrival is not ignored. Still deferred:
                    %% optimistic reconstruction of a block already in
                    %% flight from another peer (Core
                    %% net_processing.cpp:4641-4653, audit G11).
                    logger:info("block_sync: unsolicited cmpctblock ~s from "
                                "~p missing txs -- checking full-block "
                                "fallback",
                                [hash_hex(BlockHash), Peer]),
                    request_unsolicited_full_block(Peer, BlockHash, PrevHash,
                                                   ResolvedHeight, State);
                {error, Reason} ->
                    logger:info("block_sync: unsolicited cmpctblock ~s "
                                "reconstruct error ~p -- checking full-block "
                                "fallback", [hash_hex(BlockHash), Reason]),
                    request_unsolicited_full_block(Peer, BlockHash, PrevHash,
                                                   ResolvedHeight, State)
            end;
        {error, short_id_collision} ->
            logger:debug("block_sync: unsolicited cmpctblock short-id "
                         "collision; checking full-block fallback"),
            request_unsolicited_full_block(Peer, BlockHash, PrevHash,
                                           ResolvedHeight, State);
        {error, Reason} ->
            logger:debug("block_sync: unsolicited cmpctblock init error: ~p",
                         [Reason]),
            State
    end.

resolve_unsolicited_cmpct_height(BlockHash, PrevHash) ->
    case catch beamchain_db:get_block_index_by_hash(BlockHash) of
        {ok, #{height := H}} when is_integer(H), H >= 0 ->
            {ok, H};
        _ ->
            case catch beamchain_chainstate:get_tip() of
                {ok, {PrevHash, TipH}} when is_integer(TipH), TipH >= 0 ->
                    {ok, TipH + 1};
                _ ->
                    case catch beamchain_db:get_block_index_by_hash(PrevHash) of
                        {ok, #{height := PH}} when is_integer(PH), PH >= 0 ->
                            {ok, PH + 1};
                        _ ->
                            unknown
                    end
            end
    end.

%% Register an unsolicited cmpctblock fallback only when BlockHash matches the
%% best header chain at Height, or the header at Height is not yet stored and
%% PrevHash is the connected chain tip (the async tip-follow race).
can_register_unsolicited_block(Height, BlockHash, PrevHash) ->
    case catch header_chain_hash(Height) of
        {ok, BlockHash} ->
            true;
        not_found ->
            is_parent_chain_tip(Height, PrevHash);
        _ ->
            false
    end.

is_parent_chain_tip(Height, PrevHash) ->
    case catch beamchain_chainstate:get_tip() of
        {ok, {PrevHash, TipH}}
          when is_integer(TipH), TipH >= 0, TipH + 1 =:= Height ->
            true;
        _ ->
            false
    end.

request_unsolicited_full_block(_Peer, _BlockHash, _PrevHash, unknown, State) ->
    %% Unknown parent: header_sync:handle_headers will fetch ancestor headers
    %% first (Core net_processing.cpp:4485); never accept or register an
    %% unsolicited block without a known height.
    State;
request_unsolicited_full_block(Peer, BlockHash, PrevHash, {ok, Height}, State) ->
    case (catch beamchain_db:has_block(BlockHash)) =:= true
         orelse failed_block(BlockHash) =:= failed
         orelse not can_register_unsolicited_block(Height, BlockHash, PrevHash) of
        true ->
            State;
        false ->
            TipH = case catch beamchain_chainstate:get_tip_height() of
                {ok, TH} when is_integer(TH) -> TH;
                _ -> -1
            end,
            TooFar = TipH >= 0 andalso is_too_far_ahead(Height, TipH),
            AlreadyBuffered = maps:is_key(Height, State#state.downloaded),
            BelowCursor = State#state.status =:= syncing
                          andalso Height < State#state.next_to_validate,
            case TooFar orelse AlreadyBuffered orelse BelowCursor of
                true ->
                    State;
                false ->
                    Now = erlang:monotonic_time(millisecond),
                    TimeoutMs = unsolicited_timeout_ms(),
                    StateBumped = State#state{
                        peers = bump_peer_height(Peer, Height, State#state.peers)
                    },
                    case maps:find(Height, StateBumped#state.in_flight) of
                        {ok, {ReqPeer, ReqAt, BlockHash}} ->
                            case Now - ReqAt < TimeoutMs
                                 andalso is_cmpct_owner_alive(ReqPeer) of
                                true ->
                                    sync_unsolicited_stall_timer(
                                        mark_cmpct_attempted(BlockHash,
                                                             StateBumped));
                                false ->
                                    Stats1 = decrement_peer_in_flight(
                                                 ReqPeer,
                                                 StateBumped#state.peer_stats),
                                    PStats = maps:get(Peer, Stats1,
                                                      #peer_stats{}),
                                    PStats2 = PStats#peer_stats{
                                        in_flight_count =
                                            PStats#peer_stats.in_flight_count + 1
                                    },
                                    Stats2 = maps:put(Peer, PStats2, Stats1),
                                    IF2 = maps:put(Height,
                                                   {Peer, Now, BlockHash},
                                                   StateBumped#state.in_flight),
                                    StateR = mark_cmpct_attempted(
                                        BlockHash,
                                        StateBumped#state{in_flight = IF2,
                                                          peer_stats = Stats2}),
                                    sync_unsolicited_stall_timer(
                                        request_full_block(Peer, BlockHash,
                                                           StateR))
                            end;
                        {ok, _OtherInFlight} ->
                            StateBumped;
                        error ->
                            InFlight2 = maps:put(Height, {Peer, Now, BlockHash},
                                                 StateBumped#state.in_flight),
                            H2H2 = maps:put(BlockHash, Height,
                                            StateBumped#state.hash_to_height),
                            AllStats = StateBumped#state.peer_stats,
                            PStats = maps:get(Peer, AllStats, #peer_stats{}),
                            PStats2 = PStats#peer_stats{
                                in_flight_count =
                                    PStats#peer_stats.in_flight_count + 1
                            },
                            AllStats2 = maps:put(Peer, PStats2, AllStats),
                            Queue2 = lists:delete(Height,
                                                  StateBumped#state.download_queue),
                            Target2 = case StateBumped#state.status of
                                syncing -> max(StateBumped#state.target_height,
                                               Height);
                                _ -> StateBumped#state.target_height
                            end,
                            State2 = mark_cmpct_attempted(
                                BlockHash,
                                StateBumped#state{
                                    in_flight = InFlight2,
                                    hash_to_height = H2H2,
                                    peer_stats = AllStats2,
                                    download_queue = Queue2,
                                    target_height = Target2
                                }),
                            sync_unsolicited_stall_timer(
                                request_full_block(Peer, BlockHash, State2))
                    end
            end
    end.

clear_registered_block_request(BlockHash, State0) ->
    State1 = clear_cmpct_attempted(BlockHash, State0),
    State = State1#state{
        notfound_from = maps:remove(BlockHash, State1#state.notfound_from)
    },
    State2 = case maps:take(BlockHash, State#state.hash_to_height) of
        {Height, H2H2} ->
            case maps:find(Height, State#state.in_flight) of
                {ok, {ReqPeer, _ReqAt, BlockHash}} ->
                    InFlight2 = maps:remove(Height, State#state.in_flight),
                    Stats2 = decrement_peer_in_flight(ReqPeer,
                                                      State#state.peer_stats),
                    State#state{hash_to_height = H2H2,
                                in_flight = InFlight2,
                                peer_stats = Stats2};
                _ ->
                    State#state{hash_to_height = H2H2}
            end;
        error ->
            State
    end,
    sync_unsolicited_stall_timer(State2).

do_handle_cmpctblock(Peer, CmpctBlock, BlockHash, Height, State) ->
    %% MAX_CMPCTBLOCK_DEPTH guard (Core net_processing.cpp:2466).
    %% If the cmpctblock is more than MAX_CMPCTBLOCK_DEPTH blocks below the
    %% current tip the peer's mempool is unlikely to assist reconstruction,
    %% and we must not store unbounded pending_compact state for old blocks.
    %% Fall back to requesting the full block instead.
    TipHeight = case beamchain_chainstate:get_tip_height() of
        {ok, H} -> H;
        not_found -> 0
    end,
    case is_cmpctblock_too_deep(Height, TipHeight) of
        true ->
            logger:debug("block_sync: cmpctblock at height ~B is too deep "
                         "(tip=~B, max_depth=~B); requesting full block",
                         [Height, TipHeight, ?MAX_CMPCTBLOCK_DEPTH]),
            StateDeep = State#state{
                peers = bump_peer_height(Peer, Height, State#state.peers)
            },
            mark_cmpct_attempted(BlockHash,
                                 request_full_block(Peer, BlockHash, StateDeep));
        false ->
    case beamchain_compact_block:init_compact_block(CmpctBlock) of
        {ok, CompactState} ->
            StateB = State#state{
                peers = bump_peer_height(Peer, Height, State#state.peers)
            },
            %% Try to reconstruct using mempool + recent transactions
            RecentTxns = StateB#state.recent_txns,
            case beamchain_compact_block:try_reconstruct(CompactState,
                                                         RecentTxns) of
                {ok, Block} ->
                    %% Full reconstruction successful
                    logger:debug("block_sync: reconstructed compact block "
                                 "at height ~B from mempool", [Height]),
                    handle_block_received(Peer, Block,
                                          clear_cmpct_attempted(BlockHash,
                                                                StateB));

                {partial, _PartialState}
                  when is_map_key(BlockHash, StateB#state.pending_compact)
                       andalso element(3, map_get(BlockHash,
                                                  StateB#state.pending_compact))
                               =/= Peer ->
                    %% We are already waiting on another peer's blocktxn
                    %% for this block. Do not overwrite that entry: the
                    %% requester binding in handle_blocktxn_received would
                    %% otherwise move to whoever sent the latest cmpctblock,
                    %% and a stranger could then tear down the asked peer's
                    %% reconstruction with a bad blocktxn. Core keeps one
                    %% partial block per peer and never replaces another
                    %% peer's (mapBlocksInFlight). The block stays in flight,
                    %% so stall handling still covers a silent requester.
                    logger:debug("block_sync: cmpctblock ~s from ~p while a "
                                 "reconstruction from ~p is pending; "
                                 "keeping the pending one",
                                 [hash_hex(BlockHash), Peer,
                                  element(3, maps:get(BlockHash,
                                      StateB#state.pending_compact))]),
                    mark_cmpct_attempted(BlockHash, StateB);
                {partial, PartialState} ->
                    %% Need to request missing transactions
                    MissingIdxs = beamchain_compact_block:get_missing_indices(
                        PartialState),
                    logger:debug("block_sync: compact block at ~B missing ~B "
                                 "txns, requesting", [Height, length(MissingIdxs)]),
                    %% Send getblocktxn request
                    send_getblocktxn(Peer, BlockHash, MissingIdxs),
                    %% Store pending compact block state
                    Now = erlang:monotonic_time(millisecond),
                    PendingCompact = maps:put(BlockHash,
                                               {PartialState, Now, Peer},
                                               StateB#state.pending_compact),
                    Attempted = maps:put(BlockHash, Now,
                                         StateB#state.cmpct_attempted),
                    StateB#state{pending_compact = PendingCompact,
                                 cmpct_attempted = Attempted};

                {error, Reason} ->
                    logger:warning("block_sync: compact block init failed: ~p",
                                   [Reason]),
                    %% Fall back to full block request
                    mark_cmpct_attempted(BlockHash,
                                         request_full_block(Peer, BlockHash,
                                                            StateB))
            end;
        {error, short_id_collision} ->
            %% Core (blockencodings.cpp:115) returns READ_STATUS_FAILED, NOT
            %% READ_STATUS_INVALID, for a short-id collision — the cmpctblock is
            %% not invalid, reconstruction just cannot proceed. net_processing.cpp
            %% :4592-4596 bans (Misbehaving 100) only on READ_STATUS_INVALID;
            %% READ_STATUS_FAILED re-requests the full block with NO ban. Banning
            %% here (the prior BUG-9 behaviour) unfairly bans the announcing peer
            %% on an adversarially-inducible collision and drops the block with no
            %% fallback. Request the full witness block instead.
            logger:debug("block_sync: cmpctblock short-id collision; requesting "
                         "full block (Core READ_STATUS_FAILED, no ban)"),
            StateCol = State#state{
                peers = bump_peer_height(Peer, Height, State#state.peers)
            },
            mark_cmpct_attempted(BlockHash,
                                 request_full_block(Peer, BlockHash, StateCol));
        {error, Reason} ->
            logger:warning("block_sync: invalid compact block: ~p", [Reason]),
            %% BUG-9 fix: Core assigns 100 (ban) for READ_STATUS_INVALID
            %% (net_processing.cpp ProcessMessage/cmpctblock path). A malformed
            %% cmpctblock (null/empty header, too many txns, prefilled overflow /
            %% invalid index) fails init as READ_STATUS_INVALID -> ban. A short-id
            %% collision is handled above as READ_STATUS_FAILED (no ban).
            beamchain_peer:add_misbehavior(Peer, 100),
            State
    end
    end.

%% Handle blocktxn response (missing transactions for a compact block)
%%
%% Only the peer we sent getblocktxn to may answer it. Core keys the partial
%% block per peer and drops a BLOCKTXN unless mapBlocksInFlight holds this
%% hash for THIS node with a partialBlock (requested_block_from_this_peer,
%% net_processing.cpp ProcessMessage BLOCKTXN) -- no misbehavior score. A
%% blocktxn from anyone else must not reach fill_block: a bad one would score
%% the sender, drop the asked peer's pending reconstruction and re-request
%% the block from the stranger, so the asked peer's real answer is then
%% discarded as unexpected.
handle_blocktxn_received(Peer, BlockTxn, State) ->
    #{block_hash := BlockHash, transactions := Txns} = BlockTxn,

    case maps:find(BlockHash, State#state.pending_compact) of
        {ok, {_PartialState, _RequestedAt, RequestPeer}}
          when RequestPeer =/= Peer ->
            logger:debug("block_sync: blocktxn for ~s from ~p, which we did "
                         "not ask (asked ~p); ignoring",
                         [hash_hex(BlockHash), Peer, RequestPeer]),
            State;
        {ok, {PartialState, _RequestedAt, _RequestPeer}} ->
            %% Try to fill in the block
            case beamchain_compact_block:fill_block(PartialState, Txns) of
                {ok, Block} ->
                    %% Remove from pending
                    State2 = clear_cmpct_attempted(BlockHash, State),
                    %% Add received transactions to recent_txns cache
                    State3 = add_recent_txns(Txns, State2),
                    %% Process like a regular block in syncing, or connect
                    %% directly when status already transitioned to complete.
                    case State3#state.status of
                        syncing -> handle_block_received(Peer, Block, State3);
                        _ -> handle_unsolicited_block(Peer, Block, State3)
                    end;

                {error, Reason} ->
                    logger:warning("block_sync: blocktxn fill failed: ~p",
                                   [Reason]),
                    %% BUG-10 fix: score misbehavior for a bad blocktxn response.
                    %% Core net_processing.cpp ProcessMessage/blocktxn assigns 10
                    %% for READ_STATUS_FAILED (wrong tx count / merkle mismatch).
                    beamchain_peer:add_misbehavior(Peer, 10),
                    %% Request full block instead
                    PendingCompact = maps:remove(BlockHash,
                                                  State#state.pending_compact),
                    State2 = mark_cmpct_attempted(
                        BlockHash,
                        State#state{pending_compact = PendingCompact}),
                    request_full_block(Peer, BlockHash, State2)
            end;

        error ->
            %% No pending compact block for this hash
            logger:debug("block_sync: unexpected blocktxn for ~s",
                         [hash_hex(BlockHash)]),
            State
    end.

%% Send getblocktxn request for missing transactions
send_getblocktxn(Peer, BlockHash, MissingIdxs) ->
    Msg = {getblocktxn, #{block_hash => BlockHash, indexes => MissingIdxs}},
    beamchain_peer:send_message(Peer, Msg).

%% Request full block (fallback from compact block)
request_full_block(Peer, BlockHash, State) ->
    Item = #{type => ?MSG_WITNESS_BLOCK, hash => BlockHash},
    beamchain_peer:send_message(Peer, {getdata, #{items => [Item]}}),
    State.

%% Add transactions to the recent transactions cache
add_recent_txns(Txns, #state{recent_txns = Recent,
                              max_recent_txns = MaxRecent} = State) ->
    NewRecent = Txns ++ Recent,
    Trimmed = case length(NewRecent) > MaxRecent of
        true -> lists:sublist(NewRecent, MaxRecent);
        false -> NewRecent
    end,
    State#state{recent_txns = Trimmed}.

%%% ===================================================================
%%% Internal: peer disconnect handling
%%% ===================================================================

handle_peer_disconnect(Peer, State0) ->
    State1 = drop_peer_pending_compact(Peer, State0),
    DroppedPairs = [{Height, Hash}
                    || {Height, {P, _At, Hash}}
                           <- maps:to_list(State1#state.in_flight),
                       P =:= Peer],
    %% Re-queue all blocks that were in flight from this peer
    State2 = requeue_peer_blocks(Peer, State1),
    %% Remove peer from tracking
    Peers2 = maps:remove(Peer, State2#state.peers),
    PeerStats2 = maps:remove(Peer, State2#state.peer_stats),
    State3 = State2#state{peers = Peers2, peer_stats = PeerStats2},
    case State3#state.status of
        syncing ->
            fill_pipeline(State3);
        _ ->
            SReassigned = lists:foldl(
                fun({Height, Hash}, Acc) ->
                    reassign_unsolicited_block(Height, Hash, Acc)
                end,
                State3#state{download_queue = []},
                lists:keysort(1, DroppedPairs)),
            sync_unsolicited_stall_timer(SReassigned)
    end.

drop_peer_pending_compact(Peer, #state{pending_compact = PC,
                                       cmpct_attempted = CA} = State) ->
    {PC2, CA2} = maps:fold(
        fun(Hash, {_PS, _At, P}, {PCAcc, CAAcc}) when P =:= Peer ->
                {PCAcc, maps:remove(Hash, CAAcc)};
           (Hash, Entry, {PCAcc, CAAcc}) ->
                {maps:put(Hash, Entry, PCAcc), CAAcc}
        end,
        {#{}, CA},
        PC),
    State#state{pending_compact = PC2, cmpct_attempted = CA2}.

reassign_unsolicited_block(Height, Hash, State) ->
    Candidates = [P || P <- get_available_peers(Height, State),
                       not said_notfound(P, Hash, State)],
    case Candidates of
        [NextPeer | _] ->
            Now = erlang:monotonic_time(millisecond),
            IF2 = maps:put(Height, {NextPeer, Now, Hash},
                           State#state.in_flight),
            H2H2 = maps:put(Hash, Height, State#state.hash_to_height),
            AllStats = State#state.peer_stats,
            PStats = maps:get(NextPeer, AllStats, #peer_stats{}),
            PStats2 = PStats#peer_stats{
                in_flight_count = PStats#peer_stats.in_flight_count + 1
            },
            AllStats2 = maps:put(NextPeer, PStats2, AllStats),
            State2 = mark_cmpct_attempted(
                Hash,
                State#state{in_flight = IF2,
                            hash_to_height = H2H2,
                            peer_stats = AllStats2}),
            sync_unsolicited_stall_timer(
                request_full_block(NextPeer, Hash, State2));
        [] ->
            State
    end.

%% Re-queue all in-flight blocks from a given peer.
requeue_peer_blocks(Peer, #state{in_flight = InFlight,
                                   hash_to_height = H2H,
                                   cmpct_attempted = CA,
                                   download_queue = Queue} = State) ->
    {ReQueued, Remaining, H2H2, CA2} = maps:fold(
        fun(Height, {P, _At, Hash}, {RQ, Rem, H2HAcc, CAAcc}) when P =:= Peer ->
            {[Height | RQ], Rem,
             maps:remove(Hash, H2HAcc),
             maps:remove(Hash, CAAcc)};
           (Height, Entry, {RQ, Rem, H2HAcc, CAAcc}) ->
            {RQ, maps:put(Height, Entry, Rem), H2HAcc, CAAcc}
        end, {[], #{}, H2H, CA}, InFlight),

    %% Sort re-queued heights and prepend to queue for sequential fetch
    SortedRQ = lists:sort(ReQueued),
    State#state{in_flight = Remaining,
                hash_to_height = H2H2,
                cmpct_attempted = CA2,
                download_queue = SortedRQ ++ Queue}.

%%% ===================================================================
%%% Internal: completion check
%%% ===================================================================

maybe_complete(#state{in_flight = InFlight, downloaded = Downloaded,
                       download_queue = [], next_to_validate = NextH,
                       target_height = TargetH} = State) ->
    case maps:size(InFlight) =:= 0 andalso maps:size(Downloaded) =:= 0
         andalso NextH > TargetH of
        true ->
            logger:info("block_sync: IBD complete at height ~B",
                        [TargetH]),
            State2 = cancel_timers(State),
            report_progress(State2),
            %% Notify sync coordinator
            beamchain_sync:notify_blocks_complete(TargetH),
            sync_unsolicited_stall_timer(State2#state{status = complete});
        false ->
            %% Still have in-flight or downloaded blocks to process
            State
    end;
maybe_complete(State) ->
    State.

%%% ===================================================================
%%% Internal: progress reporting
%%% ===================================================================

report_progress(#state{progress_cb = undefined}) ->
    ok;
report_progress(#state{progress_cb = Cb,
                         next_to_validate = NextH,
                         target_height = TargetH,
                         blocks_validated = Validated,
                         last_progress_time = LastTime,
                         last_progress_height = LastHeight,
                         in_flight = InFlight,
                         peers = Peers} = _State) ->
    Now = erlang:monotonic_time(millisecond),
    Elapsed = max(1, Now - LastTime),
    BlocksSince = NextH - LastHeight,
    BlocksPerSec = (BlocksSince * 1000) / max(1, Elapsed),
    Remaining = max(0, TargetH - NextH + 1),
    Eta = case BlocksPerSec > 0.1 of
        true -> round(Remaining / BlocksPerSec);
        false -> 0
    end,
    Progress = case TargetH > 0 of
        true ->
            min(100.0, ((NextH - 1) * 100.0) / max(1, TargetH));
        false ->
            0.0
    end,
    Info = #{
        phase => block,
        current_height => NextH - 1,
        total_height => TargetH,
        progress_percent => Progress,
        blocks_per_second => BlocksPerSec,
        eta_seconds => Eta,
        peer_count => maps:size(Peers),
        in_flight_count => maps:size(InFlight),
        blocks_validated => Validated
    },
    try Cb(Info)
    catch _:_ -> ok
    end.

%%% ===================================================================
%%% Internal: helpers
%%% ===================================================================

cancel_timers(#state{stall_timer = ST, progress_timer = PT} = State) ->
    case ST of
        undefined -> ok;
        _ -> erlang:cancel_timer(ST)
    end,
    case PT of
        undefined -> ok;
        _ -> erlang:cancel_timer(PT)
    end,
    %% Flush timer messages
    receive stall_check -> ok after 0 -> ok end,
    receive progress_tick -> ok after 0 -> ok end,
    State#state{stall_timer = undefined, progress_timer = undefined}.

decrement_peer_in_flight(Peer, AllStats) ->
    case maps:get(Peer, AllStats, undefined) of
        undefined -> AllStats;
        Stats ->
            Stats2 = Stats#peer_stats{
                in_flight_count = max(0,
                    Stats#peer_stats.in_flight_count - 1)
            },
            maps:put(Peer, Stats2, AllStats)
    end.

%% Format a hash as hex for logging (first 8 chars).
hash_hex(<<H:4/binary, _/binary>>) ->
    lists:flatten(io_lib:format("~s...", [binary_to_hex_str(H)]));
hash_hex(_) ->
    "???".

binary_to_hex_str(Bin) ->
    lists:flatten([io_lib:format("~2.16.0b", [B]) || <<B:8>> <= Bin]).

%% @doc Misbehavior score for an unsolicited block whose connect failed.
%% `bad_prevblk` means the block does not extend our active tip -- its parent
%% is not yet known, or it builds a competing branch.  That is not a protocol
%% violation (Core requests headers for a non-connecting compact block,
%% net_processing.cpp:4485), so it scores 0.
%%
%% Gate 6 (audit F12): this path used to give 100 to EVERYTHING else --
%% {internal_error,_}, {exit_during_connect,{timeout,_}} (the 300 s connect
%% call), {post_validation_failure,_} (disk full) -- banning the peer that
%% delivered a valid block because OUR node failed. Core punishes only on a
%% BlockValidationResult (MaybePunishNodeForBlock). Now the score is 100
%% only for a consensus verdict (is_consensus_verdict/1, a strict
%% allow-list) or a BLOCK_MUTATED token (Core punishes those too); any
%% local fault or unknown reason scores 0.
-spec unsolicited_connect_penalty(term()) -> non_neg_integer().
unsolicited_connect_penalty(bad_prevblk) -> 0;
unsolicited_connect_penalty(Reason) ->
    case is_consensus_verdict(Reason) orelse is_mutation(Reason) of
        true -> 100;
        false -> 0
    end.

%% Solicited or unsolicited BLOCK_MUTATED tokens (Core ValidationState
%% BlockValidationResult::BLOCK_MUTATED): the header itself is not condemned
%% (another copy of its body or witness may be valid), while the delivering
%% peer is punished. Allow-list.
-spec is_block_mutated(term()) -> boolean().
is_block_mutated({check_block_failed, R}) ->
    is_block_mutated(R);
is_block_mutated({block_mutated, _}) ->
    true;
is_block_mutated(R) when is_atom(R) ->
    lists:member(R, [bad_merkle_root, mutated_merkle, dup_txid,
                     bad_witness_commitment, bad_witness_nonce,
                     bad_witness_nonce_size, unexpected_witness,
                     missing_witness_commitment]);
is_block_mutated(_) ->
    false.

%% Punishable without being a marking verdict here: BLOCK_MUTATED (Core:
%% punished, not marked invalid -- another copy of the header may be
%% valid) and BLOCK_INVALID_HEADER / BLOCK_CHECKPOINT tokens this path
%% sees (bad_version, checkpoint_mismatch). Allow-list.
is_mutation({check_block_failed, R}) -> is_mutation(R);
is_mutation({bad_version, _}) -> true;
is_mutation(checkpoint_mismatch) -> true;
is_mutation(R) -> is_block_mutated(R).

%% connect_block/1 for the unsolicited path: a gen_server:call exit (the
%% 300 s timeout, a dead chainstate) is a local fault, returned as a
%% non-verdict instead of crashing block_sync.
unsolicited_connect(Block) ->
    try beamchain_chainstate:connect_block(Block)
    catch
        exit:Why -> {error, {exit_during_connect, Why}}
    end.
