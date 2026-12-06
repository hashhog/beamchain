-module(beamchain_header_sync).
-behaviour(gen_server).

%% Header-first synchronization: download and validate the full
%% header chain from peers before downloading blocks.
%%
%% Algorithm:
%%  1. Build block locator from current tip
%%  2. Send getheaders to best peer
%%  3. Receive up to 2000 headers
%%  4. Validate each: prev_hash, PoW, difficulty, MTP, checkpoints
%%  5. Store in block_index with accumulated chainwork
%%  6. Repeat until peer has no more headers

-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

%% Dialyzer suppressions for false positives:
%% load_mtp_window/2: the Height < 0 guard is a safety net even though
%% dialyzer infers Height :: non_neg_integer() from all call sites.
-dialyzer({nowarn_function, load_mtp_window/2}).

%% API
-export([start_link/0,
         start_sync/1,
         stop_sync/0,
         handle_headers/2,
         handle_peer_connected/2,
         handle_peer_disconnected/1,
         probe_peer/1,
         send_chain_sync_getheaders/2,
         invalid_block_found/3,
         best_header_invalidated/2,
         best_header_reconsidered/2,
         get_status/0]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

%% Test-only exports: pure internal decision functions.
-ifdef(TEST).
-export([build_block_locator/2, test_state/1, test_get/2]).
-export([incoming_chain_wins/2,
         classify_deep_fork/4,
         select_next_probe_peer/2]).
-export([validate_one_header/2]).
-endif.

-define(SERVER, ?MODULE).

%% Timeout for a getheaders request before trying a different peer
-define(GETHEADERS_TIMEOUT, 20000).

%% Maximum future time for a block header (2 hours)
-define(MAX_FUTURE_DRIFT, 7200).

%% Number of timestamps to keep for MTP calculation
-define(MTP_WINDOW, 11).

%% Anti-DoS: Maximum unconnecting headers per peer before disconnect.
%% If a peer sends more than this many headers that don't connect to our
%% chain, we consider them misbehaving and disconnect.
-define(MAX_UNCONNECTING_HEADERS, 10).

%% Anti-DoS: Minimum reorg depth requiring more cumulative work.
%% Headers forking more than this many blocks deep must have more
%% cumulative work than our current tip to be accepted.
-define(MIN_FORK_DEPTH_FOR_WORK_CHECK, 288).

-record(state, {
    %% Current sync status: idle | syncing | complete
    status = idle           :: idle | syncing | complete,
    %% The peer we're syncing from
    sync_peer               :: pid() | undefined,
    %% Current best header tip (height, hash)
    tip_height = -1         :: integer(),
    tip_hash = <<0:256>>    :: binary(),
    %% Accumulated chainwork at the tip (big integer as binary)
    tip_chainwork = <<0:256>> :: binary(),
    %% Sliding window of last 11 timestamps for MTP
    mtp_window = []         :: [{non_neg_integer(), non_neg_integer()}],
    %% Chain params map
    params = #{}            :: map(),
    %% Timer reference for getheaders timeout
    timer_ref               :: reference() | undefined,
    %% Number of headers received in this sync session
    headers_received = 0    :: non_neg_integer(),
    %% Estimated total (from peer's start_height), 0 = unknown
    estimated_tip = 0       :: non_neg_integer(),
    %% Progress callback: fun(InfoMap) or undefined
    progress_cb             :: function() | undefined,
    %% Known connected peers with their heights: #{Pid => Height}
    peer_heights = #{}      :: #{pid() => non_neg_integer()},
    %% Anti-DoS: Per-peer state tracking
    %% #{Pid => #{unconnecting_count => N, last_header_hash => Hash}}
    peer_header_state = #{} :: #{pid() => map()},
    %% Anti-DoS two-phase presync/redownload state (beamchain_headerssync).
    %% Populated when the peer's chain has not yet demonstrated sufficient
    %% cumulative work (mirrors Bitcoin Core's HeadersSyncState per peer).
    %% undefined = either past min_chainwork (skip pipeline) or no active sync.
    hss_state = undefined   :: term() | undefined,
    %% Peers already probed in the current probe round (getheaders sent,
    %% no headers yielded). On getheaders_timeout we rotate to a peer NOT
    %% in this list instead of consulting the possibly-stale height map;
    %% only when every connected peer has been attempted do we fall back
    %% to pick_sync_peer_and_start (which may mark complete).
    probe_attempted = []    :: [pid()]
}).

-ifdef(TEST).
%% Build / inspect a #state{} for gen_server-callback tests.
test_state(Overrides) ->
    maps:fold(fun
        (status, V, S)        -> S#state{status = V};
        (sync_peer, V, S)     -> S#state{sync_peer = V};
        (tip_height, V, S)    -> S#state{tip_height = V};
        (tip_hash, V, S)      -> S#state{tip_hash = V};
        (tip_chainwork, V, S) -> S#state{tip_chainwork = V};
        (mtp_window, V, S)    -> S#state{mtp_window = V};
        (params, V, S)        -> S#state{params = V};
        (peer_heights, V, S)  -> S#state{peer_heights = V}
    end, #state{}, Overrides).

test_get(status, S)            -> S#state.status;
test_get(sync_peer, S)         -> S#state.sync_peer;
test_get(tip_height, S)        -> S#state.tip_height;
test_get(tip_hash, S)          -> S#state.tip_hash;
test_get(peer_heights, S)      -> S#state.peer_heights;
test_get(peer_header_state, S) -> S#state.peer_header_state.
-endif.

%%% ===================================================================
%%% API
%%% ===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%% @doc Start syncing headers from peers.
%% Options: #{progress_cb => fun(InfoMap)}
-spec start_sync(map()) -> ok | {error, term()}.
start_sync(Opts) ->
    gen_server:cast(?SERVER, {start_sync, Opts}).

%% @doc Stop the current sync.
-spec stop_sync() -> ok.
stop_sync() ->
    gen_server:cast(?SERVER, stop_sync).

%% @doc Called when a peer sends us a headers message.
-spec handle_headers(pid(), [#block_header{}]) -> ok.
handle_headers(Peer, Headers) ->
    gen_server:cast(?SERVER, {headers, Peer, Headers}).

%% @doc Notify that a peer completed handshake.
-spec handle_peer_connected(pid(), map()) -> ok.
handle_peer_connected(Peer, Info) ->
    gen_server:cast(?SERVER, {peer_connected, Peer, Info}).

%% @doc Notify that a peer disconnected.
-spec handle_peer_disconnected(pid()) -> ok.
handle_peer_disconnected(Peer) ->
    gen_server:cast(?SERVER, {peer_disconnected, Peer}).

%% @doc Unconditionally probe a peer for new headers. Used by the
%% peer_manager stale-tip watchdog to refresh peer chain state after IBD
%% completes: the cached peer_entry.best_height can leave every peer
%% looking equal-height-to-us, so neither start_sync nor handle_peer_connected
%% triggers a real GETHEADERS on the wire. probe_peer sends GETHEADERS
%% directly, regardless of what best_height says.
-spec probe_peer(pid()) -> ok.
probe_peer(Peer) ->
    gen_server:cast(?SERVER, {probe_peer, Peer}).

%% @doc Core ConsiderEviction's chain-sync challenge: send Peer ONE getheaders
%% whose locator starts at our block at Height (m_work_header->pprev). A peer
%% on our chain answers with at least m_work_header, which peer_manager
%% records as the peer's best known block. Does not touch the sync state:
%% the reply is processed like any other headers message.
-spec send_chain_sync_getheaders(pid(), non_neg_integer()) -> ok.
send_chain_sync_getheaders(Peer, Height) ->
    gen_server:cast(?SERVER, {chain_sync_getheaders, Peer, Height}).

%% @doc Block sync found the block at Height on our header chain consensus-
%% invalid (already marked via beamchain_chainstate:invalid_block_found/1).
%% Core InvalidChainFound -> RecalculateBestHeader: the best header can no
%% longer be on that branch. This header chain is height-indexed (one
%% branch), so rewind it to the failed block's parent and ask the other
%% peers for headers -- the valid competitor at the same height then
%% connects normally and is downloaded. Culprit (may be undefined) is the
%% delivering peer; it is not asked.
-spec invalid_block_found(binary(), non_neg_integer(), pid() | undefined) -> ok.
invalid_block_found(Hash, Height, Culprit) ->
    gen_server:cast(?SERVER, {invalid_block_found, Hash, Height, Culprit}).

%% @doc invalidateblock failed a branch (chainstate has already marked the
%% block and every known descendant failed and activated the best remaining
%% chain, whose tip is ChainTipHash/ChainTipHeight).  Core InvalidChainFound
%% -> RecalculateBestHeader: if our best header is on the failed branch, it
%% becomes the active tip.  Unlike invalid_block_found/3 no peer is blamed
%% and none is probed -- nobody sent us anything invalid.
-spec best_header_invalidated(binary(), integer()) -> ok.
best_header_invalidated(ChainTipHash, ChainTipHeight) ->
    gen_server:cast(?SERVER, {best_header_invalidated, ChainTipHash,
                              ChainTipHeight}).

%% @doc reconsiderblock lifted a failure (Core ResetBlockFailureFlags +
%% RecalculateBestHeader): Hash at Height is the most-work header among the
%% reconsidered blocks and the active tip; adopt it as the best header when
%% it has more work than the current one.
-spec best_header_reconsidered(binary(), integer()) -> ok.
best_header_reconsidered(Hash, Height) ->
    gen_server:cast(?SERVER, {best_header_reconsidered, Hash, Height}).

%% @doc Get current sync status.
-spec get_status() -> map().
get_status() ->
    gen_server:call(?SERVER, get_status).

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

init([]) ->
    Network = beamchain_config:network(),
    Params = beamchain_chain_params:params(Network),
    %% Load current chain tip from DB
    {TipHeight, TipHash, TipChainwork, MTPWindow} = load_chain_tip(Params),
    logger:info("header_sync: initialized at height ~B", [TipHeight]),
    {ok, #state{
        tip_height = TipHeight,
        tip_hash = TipHash,
        tip_chainwork = TipChainwork,
        mtp_window = MTPWindow,
        params = Params
    }}.

handle_call(get_status, _From, State) ->
    Status = #{
        status => State#state.status,
        tip_height => State#state.tip_height,
        tip_hash => State#state.tip_hash,
        headers_received => State#state.headers_received,
        estimated_tip => State#state.estimated_tip,
        sync_peer => State#state.sync_peer,
        peer_count => maps:size(State#state.peer_heights)
    },
    {reply, Status, State};

handle_call(_Request, _From, State) ->
    {reply, {error, unknown_request}, State}.

handle_cast({start_sync, Opts}, #state{status = Status} = State)
  when Status =:= idle; Status =:= complete ->
    ProgressCb = maps:get(progress_cb, Opts, undefined),
    State2 = State#state{progress_cb = ProgressCb, status = idle},
    State3 = pick_sync_peer_and_start(State2),
    {noreply, State3};
handle_cast({start_sync, _Opts}, State) ->
    %% Already syncing
    {noreply, State};

handle_cast(stop_sync, State) ->
    State2 = cancel_timer(State),
    {noreply, State2#state{status = idle, sync_peer = undefined,
                            hss_state = undefined}};

handle_cast({headers, Peer, Headers}, #state{status = syncing,
                                              sync_peer = Peer} = State) ->
    State2 = cancel_timer(State),
    %% Clear peer_manager's pending-getheaders tracking (2-min no-response
    %% eviction in check_peer_staleness) — this peer answered.
    catch beamchain_peer_manager:mark_headers_received(Peer),
    %% Any reply from the sync/probed peer ends the current probe round.
    State3 = State2#state{probe_attempted = []},
    %% Anti-DoS: Validate PoW and continuity before any processing
    case check_headers_pow_and_continuity(Headers, State3) of
        ok ->
            State4 = process_headers(Headers, Peer, State3),
            {noreply, State4};
        {error, invalid_pow} ->
            logger:warning("header_sync: peer ~p sent header with invalid PoW", [Peer]),
            {noreply, handle_misbehaving_peer(Peer, 100, State3)};
        {error, non_continuous} ->
            logger:warning("header_sync: peer ~p sent non-continuous headers", [Peer]),
            {noreply, handle_misbehaving_peer(Peer, 20, State3)}
    end;
handle_cast({headers, Peer, Headers}, #state{status = Status} = State)
  when Status =:= idle; Status =:= complete ->
    %% BIP-130 announcement ingestion. We send `sendheaders` to every peer,
    %% so post-IBD tip announcements arrive as UNSOLICITED headers messages.
    %% Core's ProcessHeadersMessage accepts announced headers from ANY peer
    %% at ANY time (net_processing.cpp) — the sync_peer guard above is for
    %% IBD batch sequencing only and must not gate announcement ingestion.
    %% Previously these were silently dropped, leaving the node deaf to new
    %% blocks after IBD (2026-07-20 wedge: 92 blocks behind, 14h, 10 peers).
    catch beamchain_peer_manager:mark_headers_received(Peer),
    handle_announced_headers(Peer, Headers, State);
handle_cast({headers, Peer, [First | _] = Headers},
            #state{status = syncing, hss_state = undefined,
                   tip_hash = TipHash} = State)
  when First#block_header.prev_hash =:= TipHash ->
    %% status = syncing, sender is NOT our sync peer, and the batch extends
    %% our header tip. Core's ProcessHeadersMessage accepts connecting
    %% headers from ANY peer at any time (net_processing.cpp); only the
    %% initial low-work sync is pinned to one peer (HSS, excluded above).
    %%
    %% Dropping these was half of the 2026-10-07 mainnet wedge: replies
    %% reached us >20 s after the getheaders, by which time the probe had
    %% timed out and rotated to another peer, so EVERY reply (and every
    %% BIP-130 announcement, since probing kept status = syncing) came
    %% from a "non-sync peer" and was deferred -- 31 minutes with no new
    %% header while 13 peers had them. Adopt the sender for this batch,
    %% exactly as handle_announced_headers/3 does when idle.
    catch beamchain_peer_manager:mark_headers_received(Peer),
    case check_headers_pow_and_continuity(Headers, State) of
        ok ->
            logger:info("header_sync: ~B connecting headers from non-sync "
                        "peer ~p (sync peer ~p) -- processing",
                        [length(Headers), Peer, State#state.sync_peer]),
            State2 = cancel_timer(State),
            State3 = State2#state{sync_peer = Peer, probe_attempted = [],
                                  headers_received = 0},
            {noreply, process_headers(Headers, Peer, State3)};
        {error, invalid_pow} ->
            logger:warning("header_sync: peer ~p sent header with invalid PoW",
                           [Peer]),
            beamchain_peer:add_misbehavior(Peer, 100),
            {noreply, remove_peer_state(Peer, State)};
        {error, non_continuous} ->
            logger:warning("header_sync: peer ~p sent non-continuous headers",
                           [Peer]),
            beamchain_peer:add_misbehavior(Peer, 20),
            {noreply, remove_peer_state(Peer, State)}
    end;
handle_cast({headers, Peer, Headers}, State) ->
    %% status = syncing but sender is not our sync peer and the batch does
    %% not extend our tip (or the HSS pipeline is active). Don't interleave
    %% a foreign batch with the active sequential sync — but don't lose the
    %% information either: refresh the peer's known height (so peer
    %% selection stops lying) and log instead of silently dropping.
    catch beamchain_peer_manager:mark_headers_received(Peer),
    State2 = note_announced_peer_height(Peer, Headers, State),
    logger:debug("header_sync: ~B headers from non-sync peer ~p during "
                 "active sync — height noted, batch deferred",
                 [length(Headers), Peer]),
    {noreply, State2};

handle_cast({peer_connected, Peer, Info}, State) ->
    PeerHeight = maps:get(start_height, Info, 0),
    PeerHeights = maps:put(Peer, PeerHeight, State#state.peer_heights),
    State2 = State#state{peer_heights = PeerHeights},
    %% If we're idle or complete and this peer is ahead, start syncing
    case State2#state.status of
        Status when (Status =:= idle orelse Status =:= complete),
                    PeerHeight > State2#state.tip_height ->
            State3 = State2#state{status = idle},
            State4 = pick_sync_peer_and_start(State3),
            {noreply, State4};
        _ ->
            {noreply, State2}
    end;

handle_cast({peer_disconnected, Peer}, State) ->
    %% Clean up all peer state
    State2 = remove_peer_state(Peer, State),
    case State2#state.sync_peer of
        Peer ->
            %% Our sync peer disconnected, try another.
            %% Discard HSS state — it is peer-specific and tied to the
            %% salted hasher created for this peer's sync session.
            logger:info("header_sync: sync peer disconnected, trying another"),
            State3 = cancel_timer(State2),
            State4 = State3#state{sync_peer = undefined, status = idle,
                                   hss_state = undefined},
            State5 = pick_sync_peer_and_start(State4),
            {noreply, State5};
        _ ->
            {noreply, State2}
    end;

%% Unconditional getheaders probe. Sends GETHEADERS directly using the
%% current locator regardless of what peer_heights says about this peer.
%% Only runs when we're not in the middle of an active sync — we don't
%% want to stomp on an in-progress handshake with a different sync_peer.
handle_cast({probe_peer, Peer}, #state{status = Status} = State)
  when Status =:= idle; Status =:= complete ->
    %% Fresh probe round: reset the attempted set so timeout rotation can
    %% walk the full peer set again.
    {noreply, start_probe(Peer, State#state{probe_attempted = []})};
handle_cast({probe_peer, Peer}, State) ->
    %% A probe arriving while a sync/probe is in flight. Log it — a silent
    %% drop here hid the stale-tip watchdog's no-op recovery (every probe
    %% landing inside another probe's 20s window vanished without trace).
    logger:info("header_sync: probe of ~p dropped — sync already in "
                "progress (status ~p, sync_peer ~p)",
                [Peer, State#state.status, State#state.sync_peer]),
    {noreply, State};

handle_cast({chain_sync_getheaders, Peer, Height}, State) ->
    case catch beamchain_db:get_block_index(Height) of
        {ok, #{hash := Hash}} ->
            Locator = build_block_locator(Height, Hash),
            beamchain_peer:send_message(Peer,
                {getheaders, #{version => ?PROTOCOL_VERSION,
                               locators => Locator,
                               stop_hash => <<0:256>>}}),
            logger:info("header_sync: chain-sync getheaders to ~p from "
                        "height ~B", [Peer, Height]);
        _ ->
            ok
    end,
    {noreply, State};
handle_cast({invalid_block_found, Hash, Height, Culprit}, State) ->
    {noreply, do_invalid_block_found(Hash, Height, Culprit, State)};
handle_cast({best_header_invalidated, ChainTipHash, ChainTipHeight}, State) ->
    {noreply, do_best_header_invalidated(ChainTipHash, ChainTipHeight, State)};
handle_cast({best_header_reconsidered, Hash, Height}, State) ->
    {noreply, do_best_header_reconsidered(Hash, Height, State)};

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(getheaders_timeout, #state{status = syncing,
                                        hss_state = undefined} = State) ->
    OldPeer = State#state.sync_peer,
    logger:info("header_sync: getheaders timed out from ~p", [OldPeer]),
    %% Rotate to a DIFFERENT peer round-robin instead of consulting the
    %% (possibly stale) height map. The old path went through
    %% pick_sync_peer_and_start, whose frozen peer_heights concluded
    %% "already at tip, marking complete" whenever the single probed peer
    %% was mute — turning one unresponsive peer into a wedged node.
    Attempted = case OldPeer =/= undefined andalso
                     not lists:member(OldPeer, State#state.probe_attempted) of
        true  -> [OldPeer | State#state.probe_attempted];
        false -> State#state.probe_attempted
    end,
    State2 = State#state{sync_peer = undefined, timer_ref = undefined,
                          probe_attempted = Attempted},
    case select_next_probe_peer(State2#state.peer_heights, Attempted) of
        {ok, NextPeer} ->
            {noreply, start_probe(NextPeer, State2)};
        none ->
            %% Every connected peer probed this round without yielding
            %% headers — only now consult the height map (which may
            %% legitimately mark us complete).
            {noreply, pick_sync_peer_and_start(
                        State2#state{probe_attempted = []})}
    end;
handle_info(getheaders_timeout, #state{status = syncing} = State) ->
    %% HSS presync/redownload pipeline active — it is peer-specific (salted
    %% hasher), so discard it and reselect via the height map, which lets
    %% maybe_init_hss re-initialise for the newly chosen peer.
    logger:debug("header_sync: getheaders timed out from ~p (hss active)",
                 [State#state.sync_peer]),
    State2 = State#state{sync_peer = undefined, timer_ref = undefined,
                          hss_state = undefined},
    {noreply, pick_sync_peer_and_start(State2)};
handle_info(getheaders_timeout, State) ->
    {noreply, State#state{timer_ref = undefined}};

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

%%% ===================================================================
%%% Internal: sync orchestration
%%% ===================================================================

%% Pick the best peer (highest start_height) and begin sync.
pick_sync_peer_and_start(#state{peer_heights = PeerHeights,
                                 tip_height = TipHeight} = State) ->
    case select_best_peer(PeerHeights, TipHeight) of
        {ok, Peer, PeerHeight} ->
            logger:info("header_sync: syncing from ~p (height ~B, we have ~B)",
                        [Peer, PeerHeight, TipHeight]),
            State2 = State#state{
                status = syncing,
                sync_peer = Peer,
                estimated_tip = PeerHeight,
                headers_received = 0
            },
            %% Initialise the PRESYNC/REDOWNLOAD anti-DoS pipeline when our
            %% tip chainwork is below the network minimum.  This mirrors Core's
            %% per-peer HeadersSyncState object (headerssync.cpp).
            State3 = maybe_init_hss(Peer, State2),
            send_getheaders(State3);
        none ->
            %% No peer ahead of us. If we have any peers, we're caught up.
            case maps:size(PeerHeights) > 0 andalso TipHeight > 0 of
                true ->
                    logger:info("header_sync: already at tip ~B, marking complete",
                                [TipHeight]),
                    beamchain_sync:notify_headers_complete(TipHeight),
                    State#state{status = complete, sync_peer = undefined};
                false ->
                    logger:debug("header_sync: no suitable peer to sync from"),
                    State#state{status = idle}
            end
    end.

%% Select the connected peer with the most work (highest announced height).
select_best_peer(PeerHeights, OurHeight) ->
    Candidates = maps:to_list(PeerHeights),
    Ahead = [{Pid, H} || {Pid, H} <- Candidates, H > OurHeight],
    case Ahead of
        [] -> none;
        _ ->
            {BestPid, BestHeight} = lists:foldl(
                fun({P, H}, {_BP, BH}) when H > BH -> {P, H};
                   (_, Best) -> Best
                end, hd(Ahead), tl(Ahead)),
            {ok, BestPid, BestHeight}
    end.

%% Pick the next peer to probe in the current round: any connected peer
%% not yet attempted, preferring the highest recorded height. Unlike
%% select_best_peer this does NOT require the peer to be ahead of us —
%% recorded heights are handshake-time values and may be stale.
-spec select_next_probe_peer(#{pid() => non_neg_integer()}, [pid()]) ->
    {ok, pid()} | none.
select_next_probe_peer(PeerHeights, Attempted) ->
    Candidates = [{P, H} || {P, H} <- maps:to_list(PeerHeights),
                            not lists:member(P, Attempted)],
    case Candidates of
        [] -> none;
        _ ->
            {Best, _H} = lists:foldl(
                fun({P, H}, {_BP, BH}) when H > BH -> {P, H};
                   (_, Acc) -> Acc
                end, hd(Candidates), tl(Candidates)),
            {ok, Best}
    end.

%% Send an unconditional GETHEADERS probe to Peer from our real tip and
%% arm the timeout. Adds the peer to the current round's attempted set.
start_probe(Peer, #state{tip_height = TipHeight, tip_hash = TipHash,
                          probe_attempted = Attempted} = State) ->
    Locator = build_block_locator(TipHeight, TipHash),
    Msg = #{version => ?PROTOCOL_VERSION,
            locators => Locator,
            stop_hash => <<0:256>>},
    beamchain_peer:send_message(Peer, {getheaders, Msg}),
    %% Arm peer_manager's 2-min no-headers-response eviction so a zombie
    %% peer (socket open, answers pings, never serves headers) is rotated
    %% out instead of winning the probe draw forever.
    catch beamchain_peer_manager:mark_getheaders_sent(Peer),
    logger:info("header_sync: probing peer ~p for new headers (tip ~B)",
                [Peer, TipHeight]),
    State2 = cancel_timer(State),
    TimerRef = erlang:send_after(?GETHEADERS_TIMEOUT, self(),
                                 getheaders_timeout),
    State2#state{status = syncing,
                 sync_peer = Peer,
                 timer_ref = TimerRef,
                 headers_received = 0,
                 hss_state = undefined,
                 probe_attempted = [Peer | lists:delete(Peer, Attempted)]}.

%% Build block locator and send getheaders to the sync peer.
%% When an HSS state is active (presync/redownload pipeline), use its locator
%% (which may resume from m_last_header_received or m_redownload_buffer_last_hash
%% respectively) rather than our persisted tip.
%% Core: NextHeadersRequestLocator(), headerssync.cpp:296-317
send_getheaders(#state{sync_peer = Peer, tip_height = TipHeight,
                        tip_hash = TipHash, hss_state = HssSt} = State) ->
    Locator = case HssSt of
        undefined ->
            build_block_locator(TipHeight, TipHash);
        _ ->
            Phase = beamchain_headerssync:get_state(HssSt),
            case Phase of
                final ->
                    build_block_locator(TipHeight, TipHash);
                _ ->
                    beamchain_headerssync:next_headers_request_locator(HssSt)
            end
    end,
    Msg = #{
        version => ?PROTOCOL_VERSION,
        locators => Locator,
        stop_hash => <<0:256>>
    },
    beamchain_peer:send_message(Peer, {getheaders, Msg}),
    %% Arm peer_manager's 2-min no-headers-response eviction (cleared by
    %% mark_headers_received when any headers message arrives).
    catch beamchain_peer_manager:mark_getheaders_sent(Peer),
    %% Set timeout
    TimerRef = erlang:send_after(?GETHEADERS_TIMEOUT, self(),
                                 getheaders_timeout),
    report_progress(State),
    State#state{timer_ref = TimerRef}.

%%% ===================================================================
%%% Internal: block locator construction
%%% ===================================================================

%% Build a block locator: exponentially spaced hashes going back
%% from the tip, ending with genesis.
%% [tip, tip-1, tip-2, tip-4, tip-8, ..., genesis]
-spec build_block_locator(integer(), binary()) -> [binary()].
build_block_locator(Height, _TipHash) when Height < 0 ->
    %% No headers at all, use genesis hash in internal byte order
    Network = beamchain_config:network(),
    Params = beamchain_chain_params:params(Network),
    Genesis = maps:get(genesis_block, Params),
    [beamchain_serialize:block_hash(Genesis#block.header)];
build_block_locator(Height, TipHash) ->
    build_locator_hashes(Height, TipHash, 1, []).

build_locator_hashes(Height, Hash, _Step, Acc) when Height =< 0 ->
    %% Always include genesis at the end
    case beamchain_db:get_block_index(0) of
        {ok, #{hash := GenesisHash}} ->
            Hashes = lists:reverse([Hash | Acc]),
            case lists:last(Hashes) =:= GenesisHash of
                true -> Hashes;
                false -> Hashes ++ [GenesisHash]
            end;
        not_found ->
            lists:reverse([Hash | Acc])
    end;
build_locator_hashes(Height, Hash, Step, Acc) ->
    %% Add current hash
    Acc2 = [Hash | Acc],
    %% Calculate next height to include
    NextHeight = max(0, Height - Step),
    %% After 10 entries, start doubling the step
    Step2 = case length(Acc2) >= 10 of
        true -> Step * 2;
        false -> 1
    end,
    %% Look up the hash at the next height
    case beamchain_db:get_block_index(NextHeight) of
        {ok, #{hash := NextHash}} ->
            build_locator_hashes(NextHeight, NextHash, Step2, Acc2);
        not_found ->
            %% Holey height index: do NOT truncate without genesis — a
            %% locator that loses its genesis anchor becomes unrecognizable
            %% to peers the moment the walked hashes are stale (#72 row 6,
            %% 2026-08-27). Same guarantee the Height =< 0 clause provides.
            append_genesis_terminator(lists:reverse(Acc2))
    end.

%% Ensure the locator's last entry is the genesis hash when the height
%% index can resolve it; leave unchanged otherwise.
append_genesis_terminator(Hashes) ->
    case beamchain_db:get_block_index(0) of
        {ok, #{hash := GenesisHash}} ->
            case lists:last(Hashes) =:= GenesisHash of
                true  -> Hashes;
                false -> Hashes ++ [GenesisHash]
            end;
        not_found -> Hashes
    end.

%%% ===================================================================
%%% Internal: header processing
%%% ===================================================================

process_headers([], _Peer, State) ->
    %% Empty response: peer has no new headers for us
    %% Check if we should try another peer or declare complete
    logger:info("header_sync: peer sent 0 headers, checking if in sync"),
    check_sync_complete(State);

process_headers(Headers, Peer, #state{hss_state = HssSt} = State)
  when HssSt =/= undefined ->
    %% Route through the PRESYNC/REDOWNLOAD anti-DoS pipeline.
    %% Core: ProcessNextHeaders(), headerssync.cpp:68-137
    FullMsg = length(Headers) >= ?MAX_HEADERS_RESULTS,
    case beamchain_headerssync:process_next_headers(Headers, FullMsg, HssSt) of
        {ok, ReadyHeaders, RequestMore, HssSt2} ->
            Phase = beamchain_headerssync:get_state(HssSt2),
            State2 = State#state{hss_state = HssSt2},
            %% Accept any headers released by the buffer into the block index.
            State3 = case ReadyHeaders of
                [] -> State2;
                _  ->
                    case validate_and_store_headers(ReadyHeaders, State2) of
                        {ok, S} ->
                            note_peer_height(Peer, S#state.tip_height, S);
                        {error, _Reason, S} ->
                            %% Already logged; treat as misbehaving
                            beamchain_peer:add_misbehavior(Peer, 20),
                            S
                    end
            end,
            case Phase of
                final ->
                    %% Pipeline completed — clear HSS state.
                    State4 = State3#state{hss_state = undefined},
                    case RequestMore of
                        true  -> send_getheaders(State4);
                        false -> check_sync_complete(State4)
                    end;
                _ ->
                    case RequestMore of
                        true  -> send_getheaders(State3);
                        false -> check_sync_complete(State3)
                    end
            end;
        {error, _Reason, _HssSt2} ->
            %% Bad peer — disconnect and try another
            logger:warning("header_sync: HSS pipeline error from peer ~p: ~p",
                           [Peer, _Reason]),
            State2 = State#state{hss_state = undefined},
            handle_misbehaving_peer(Peer, 100, State2)
    end;

process_headers(Headers0, Peer, State) ->
    case drop_known_headers(Headers0, State) of
        [] ->
            %% Everything in the batch is already on our header chain
            %% (an announcement that repeats the shared prefix).
            check_sync_complete(note_peer_height(Peer, State#state.tip_height,
                                                 State));
        Headers ->
            process_new_headers(Headers, Peer, State)
    end.

process_new_headers(Headers, Peer, State) ->
    %% Check if headers connect to our chain
    FirstHeader = hd(Headers),
    case headers_connect_to_chain(FirstHeader, State) of
        true ->
            %% Headers connect - reset unconnecting counter and process
            State2 = reset_unconnecting_count(Peer, State),
            process_connecting_headers(Headers, Peer, State2);
        false ->
            %% Headers don't connect to our tip. Check if this is a
            %% reorg: the headers may connect to an earlier known block
            %% in our chain (or a known fork block).
            case check_reorg(FirstHeader, Headers, State) of
                {reorg, ForkHeight, _ForkHash, _ForkCW, State2} ->
                    %% Reorg detected: headers connect to a known block
                    %% that is an ancestor of our tip. The header chain was
                    %% rewound to the fork point (the active chain was
                    %% not); store the new (more-work) headers on it.
                    logger:info("header_sync: heavier fork at height ~B, "
                                "header chain rewound from ~B (active "
                                "chain unchanged until bodies connect)",
                                [ForkHeight, State#state.tip_height]),
                    State3 = reset_unconnecting_count(Peer, State2),
                    process_connecting_headers(Headers, Peer, State3);
                cached_invalid ->
                    cached_invalid_headers(Peer, State);
                known_fork ->
                    %% A complete (< MAX_HEADERS_RESULTS) branch off a block
                    %% we know, with no more work than our tip. Core stores
                    %% such headers and simply does not switch to them; it is
                    %% NOT "unconnecting" and the peer did nothing wrong.
                    %% Treating it as unconnecting re-sent the same
                    %% getheaders, got the same branch back, and banned the
                    %% peer after 10 rounds. The peer's best is at most our
                    %% tip's work, so stop treating it as "ahead".
                    logger:info("header_sync: ~p offered a branch without "
                                "more work than our tip -- not switching",
                                [Peer]),
                    State2 = reset_unconnecting_count(Peer, State),
                    PH = maps:put(Peer, State2#state.tip_height,
                                  State2#state.peer_heights),
                    check_sync_complete(State2#state{peer_heights = PH});
                no_reorg ->
                    %% Not a recognized reorg - handle as unconnecting
                    handle_unconnecting_headers(Headers, Peer, State)
            end
    end.

%% Drop the leading headers that are already on our header chain (at or
%% below the tip, hash-matched -- a stale height slot never matches). Core
%% AcceptBlockHeader simply finds them in m_block_index; without this a
%% re-sent shared prefix ([B1', B2'] when B1' is our tip) looked like a fork
%% off B1''s parent and ran a needless rollback of B1'.
drop_known_headers([], _State) ->
    [];
drop_known_headers([H | Rest] = Headers, #state{tip_height = TipHeight} = State) ->
    Hash = beamchain_serialize:block_hash(H),
    case beamchain_db:get_block_index_by_hash(Hash) of
        {ok, #{height := Ht}} when Ht =< TipHeight ->
            drop_known_headers(Rest, State);
        _ ->
            Headers
    end.

%% A batch carries a header we already found consensus-invalid (or one that
%% builds on it). Core: AcceptBlockHeader -> BLOCK_CACHED_INVALID
%% ("duplicate-invalid") and BLOCK_INVALID_PREV; MaybePunishNodeForBlock
%% does not punish an INBOUND peer for a cached-invalid block, and the block
%% is never requested again. We drop the batch, forget the peer's claimed
%% height (so it is not re-picked as "ahead" in a getheaders loop) and do
%% not punish.
cached_invalid_headers(Peer, State) ->
    logger:info("header_sync: ~p sent headers on a chain we already found "
                "invalid -- ignored, not requested", [Peer]),
    State2 = remove_peer_state(Peer, cancel_timer(State)),
    pick_sync_peer_and_start(State2#state{sync_peer = undefined,
                                          status = idle}).

%% Rewind the header chain off a consensus-invalid block (see
%% invalid_block_found/3).
do_invalid_block_found(Hash, Height, Culprit,
                       #state{tip_height = TipHeight} = State)
  when Height >= 1, TipHeight >= Height ->
    case {beamchain_db:get_block_index(Height),
          beamchain_db:get_block_index(Height - 1)} of
        {{ok, #{hash := Hash}}, {ok, #{hash := PHash, chainwork := PCW}}} ->
            rewind_off_invalid(PHash, Height - 1, PCW, Height, Culprit,
                               State);
        _ ->
            %% The failed block may be a fork block kept off the active
            %% height slots. If it is on our header chain, every header
            %% above it on that chain is invalid too; the best valid chain
            %% we know is the connected (active) one, so the header chain
            %% rewinds to the connected tip (Core RecalculateBestHeader;
            %% other branches come back through getheaders).
            case {beamchain_header_chain:hash_at(Height),
                  beamchain_chainstate:get_tip()} of
                {{ok, Hash}, {ok, {_, CHeight}}} when CHeight < Height ->
                    State;
                {{ok, Hash}, {ok, {CHash, CHeight}}} ->
                    case beamchain_db:get_block_index(CHeight) of
                        {ok, #{hash := CHash, chainwork := CCW}} ->
                            rewind_off_invalid(CHash, CHeight, CCW, Height,
                                               Culprit, State);
                        _ ->
                            State
                    end;
                _ ->
                    %% Our header chain is no longer on that block.
                    State
            end
    end;
do_invalid_block_found(_Hash, _Height, _Culprit, State) ->
    State.

rewind_off_invalid(PHash, PHeight, PCW, Height, Culprit,
                   #state{tip_height = TipHeight} = State) ->
    logger:warning("header_sync: header chain rewound from ~B to ~B "
                   "off invalid block at ~B", [TipHeight, PHeight, Height]),
    ok = beamchain_db:set_header_tip(PHash, PHeight),
    State2 = cancel_timer(State#state{
        tip_height = PHeight,
        tip_hash = PHash,
        tip_chainwork = PCW,
        mtp_window = load_mtp_window_for(PHash, PHeight),
        hss_state = undefined,
        sync_peer = undefined,
        status = idle}),
    State3 = case Culprit of
        undefined -> State2;
        _ -> remove_peer_state(Culprit, State2)
    end,
    case select_next_probe_peer(State3#state.peer_heights, []) of
        {ok, Peer} ->
            start_probe(Peer, State3);
        none ->
            State3#state{status = complete}
    end.


%% invalidateblock (see best_header_invalidated/2).  The header tip is on
%% the failed branch iff it is itself failed: chainstate marks the
%% invalidated block and every descendant in the height-indexed header
%% chain hash-keyed failed before this cast is sent.
do_best_header_invalidated(ChainTipHash, ChainTipHeight,
                           #state{tip_hash = TipHash} = State)
  when ChainTipHeight >= 0 ->
    case beamchain_chainstate:is_known_invalid(TipHash) of
        true ->
            case header_entry(ChainTipHash, ChainTipHeight) of
                {ok, CW} ->
                    logger:warning("header_sync: best header ~B is on an "
                                   "invalidated branch; best header is now "
                                   "the active tip ~B",
                                   [State#state.tip_height, ChainTipHeight]),
                    set_best_header(ChainTipHash, ChainTipHeight, CW,
                                    State);
                not_found ->
                    State
            end;
        false ->
            State
    end;
do_best_header_invalidated(_, _, State) ->
    State.

%% reconsiderblock (see best_header_reconsidered/2).  Only a header that
%% IS the height-indexed header chain's entry at its height is adopted, so
%% the header chain stays one connected, height-indexed branch.
do_best_header_reconsidered(Hash, Height,
                            #state{tip_chainwork = TipCW} = State)
  when Height >= 0 ->
    case header_entry(Hash, Height) of
        {ok, CW} ->
            case binary:decode_unsigned(CW, big) >
                 binary:decode_unsigned(TipCW, big) of
                true ->
                    logger:info("header_sync: reconsidered header ~B is "
                                "the best header", [Height]),
                    set_best_header(Hash, Height, CW, State);
                false ->
                    State
            end;
        not_found ->
            State
    end;
do_best_header_reconsidered(_, _, State) ->
    State.

header_entry(Hash, Height) ->
    case beamchain_db:get_block_index(Height) of
        {ok, #{hash := Hash, chainwork := CW}} -> {ok, CW};
        _ -> not_found
    end.

set_best_header(Hash, Height, CW, #state{params = Params} = State) ->
    ok = beamchain_db:set_header_tip(Hash, Height),
    cancel_timer(State#state{
        tip_height = Height,
        tip_hash = Hash,
        tip_chainwork = CW,
        mtp_window = load_mtp_window(Height, Params),
        hss_state = undefined,
        sync_peer = undefined,
        status = complete}).

%% Check if a header connects to our current chain tip
headers_connect_to_chain(Header, #state{tip_hash = TipHash}) ->
    Header#block_header.prev_hash =:= TipHash.

%%% ===================================================================
%%% Internal: BIP-130 announcement ingestion
%%% ===================================================================

%% Process an unsolicited headers message received while idle/complete.
%% Route it through the normal pipeline exactly like a solicited batch:
%% connecting headers are validated + stored (advancing the tip and, via
%% notify_headers_complete, triggering block download); unconnecting ones
%% go through check_reorg / handle_unconnecting_headers, which replies
%% with a getheaders to the announcing peer from our real tip (Core's
%% MaybeSendGetHeaders-on-unconnecting behavior).
handle_announced_headers(_Peer, [], State) ->
    {noreply, State};
handle_announced_headers(Peer, Headers, State) ->
    LastHash = beamchain_serialize:block_hash(lists:last(Headers)),
    case beamchain_db:get_block_index_by_hash(LastHash) of
        {ok, #{height := KnownHeight}} ->
            %% Re-announcement of headers we already have (e.g. several
            %% peers announcing the same new block). Nothing to process,
            %% but refresh the peer's known height so peer selection has
            %% live data instead of the handshake-time snapshot -- unless
            %% that block is one we found invalid (cached-invalid: do not
            %% credit the peer with it, or it is picked as "ahead").
            case beamchain_chainstate:is_known_invalid(LastHash) of
                true -> {noreply, remove_peer_state(Peer, State)};
                false -> {noreply, note_peer_height(Peer, KnownHeight, State)}
            end;
        not_found ->
            case check_headers_pow_and_continuity(Headers, State) of
                ok ->
                    %% Promote the announcer to sync peer for this batch.
                    State2 = cancel_timer(State),
                    State3 = State2#state{status = syncing,
                                           sync_peer = Peer,
                                           hss_state = undefined,
                                           headers_received = 0},
                    {noreply, process_headers(Headers, Peer, State3)};
                {error, invalid_pow} ->
                    logger:warning("header_sync: announced headers from ~p "
                                   "have invalid PoW", [Peer]),
                    beamchain_peer:add_misbehavior(Peer, 100),
                    {noreply, remove_peer_state(Peer, State)};
                {error, non_continuous} ->
                    logger:warning("header_sync: announced headers from ~p "
                                   "are non-continuous", [Peer]),
                    beamchain_peer:add_misbehavior(Peer, 20),
                    {noreply, remove_peer_state(Peer, State)}
            end
    end.

%% Refresh a peer's recorded height in both the local peer_heights map and
%% peer_manager's peer_entry.best_height (previously dead code — zero
%% callers, so every height was frozen at the version-handshake value and
%% all height-gated selectors lied after IBD). Mirrors Core's
%% UpdateBlockAvailability / UpdatePeerStateForReceivedHeaders.
note_peer_height(Peer, Height, #state{peer_heights = PeerHeights} = State) ->
    Recorded = maps:get(Peer, PeerHeights, 0),
    case Height > Recorded of
        true ->
            catch beamchain_peer_manager:update_peer_height(Peer, Height),
            catch beamchain_block_sync:note_peer_height(Peer, Height),
            State#state{peer_heights = maps:put(Peer, Height, PeerHeights)};
        false ->
            State
    end.

%% Best-effort height note for a batch we can't process right now (from a
%% non-sync peer during an active sync). If the batch's last header is
%% already in our index, record that height; else if its first header
%% connects to a known block, the peer knows at least that height plus
%% the batch length.
note_announced_peer_height(_Peer, [], State) ->
    State;
note_announced_peer_height(Peer, Headers, State) ->
    LastHash = beamchain_serialize:block_hash(lists:last(Headers)),
    case beamchain_db:get_block_index_by_hash(LastHash) of
        {ok, #{height := H}} ->
            note_peer_height(Peer, H, State);
        not_found ->
            FirstPrev = (hd(Headers))#block_header.prev_hash,
            case beamchain_db:get_block_index_by_hash(FirstPrev) of
                {ok, #{height := H0}} ->
                    note_peer_height(Peer, H0 + length(Headers), State);
                not_found ->
                    State
            end
    end.

%% Check if unconnecting headers represent a reorg (fork with more work).
%% If the first header's prev_hash points to a known block in our index,
%% the peer is offering an alternative chain from that fork point.
check_reorg(FirstHeader, Headers, #state{tip_chainwork = TipCW} = State) ->
    PrevHash = FirstHeader#block_header.prev_hash,
    case beamchain_db:get_block_index_by_hash(PrevHash) of
        {ok, #{height := ForkHeight, chainwork := ForkCW}} ->
            %% The headers connect to a known block at ForkHeight.
            %% Estimate the incoming chain's work: fork chainwork +
            %% work from the new headers.
            NewWork = lists:foldl(fun(H, Acc) ->
                Acc + beamchain_pow:compute_work(H#block_header.bits)
            end, 0, Headers),
            ForkCWInt = binary:decode_unsigned(ForkCW, big),
            IncomingCWInt = ForkCWInt + NewWork,
            TipCWInt = binary:decode_unsigned(TipCW, big),
            AnyInvalid = lists:any(fun(H) ->
                beamchain_chainstate:is_known_invalid(
                  beamchain_serialize:block_hash(H))
            end, Headers),
            case AnyInvalid orelse
                 beamchain_chainstate:is_known_invalid(PrevHash) of
                true ->
                    %% Never reorg the header chain onto a branch we already
                    %% found invalid (Core: a FAILED block is never a
                    %% best-header candidate).
                    cached_invalid;
                false when length(Headers) < ?MAX_HEADERS_RESULTS ->
                    check_reorg_work(IncomingCWInt, TipCWInt, ForkHeight,
                                     PrevHash, ForkCW, known_fork, State);
                false ->
                    check_reorg_work(IncomingCWInt, TipCWInt, ForkHeight,
                                     PrevHash, ForkCW, no_reorg, State)
            end;
        not_found ->
            %% prev_hash not in our index at all
            no_reorg
    end.

check_reorg_work(IncomingCWInt, TipCWInt, ForkHeight, PrevHash, ForkCW,
                 LessWork, #state{tip_height = TipHeight, params = Params} = State) ->
    case incoming_chain_wins(IncomingCWInt, TipCWInt) of
        true ->
            %% Strictly more work: the fork becomes the best HEADER chain.
            logger:info("header_sync: fork at height ~B "
                        "(depth ~B), incoming work ~B vs tip ~B",
                        [ForkHeight,
                         TipHeight - ForkHeight,
                         IncomingCWInt, TipCWInt]),
            %% Headers only: rewind the header chain to the fork point so the
            %% fork's headers are stored on top of it. The active chain, the
            %% UTXO set and the validity of the blocks being out-worked are
            %% NOT touched (Core AcceptBlockHeader only adds index entries;
            %% ActivateBestChain switches once the fork's bodies connect).
            %% block_sync sees the header chain diverge from the connected
            %% tip, downloads the fork from ForkHeight + 1, and
            %% beamchain_chainstate:submit_block/1 reorgs when the connected
            %% fork has more work. If the bodies never arrive, or one is
            %% invalid, the old chain stays active and intact.
            State2 = rewind_header_chain_to(ForkHeight, PrevHash, ForkCW,
                                            Params, State),
            {reorg, ForkHeight, PrevHash, ForkCW, State2};
        false ->
            %% Less work - don't reorg
            logger:debug("header_sync: ignoring fork at ~B "
                         "(less work)", [ForkHeight]),
            LessWork
    end.

%% Chain selection is by CHAINWORK ALONE.
%%
%% Core: CBlockIndexWorkComparator (validation.cpp:3114-3123) orders candidates
%% by nChainWork and breaks ties on nSequenceId — never on height or block
%% count. Bitcoin abandoned length-based selection in 2010.
%%
%% This predicate used to carry a second arm that accepted a fork which was
%% merely LONGER IN BLOCK COUNT, provided the fork point sat within 10 blocks
%% of the tip:
%%
%%     IncomingCW > TipCW orelse
%%       (length(Headers) + ForkHeight > TipHeight andalso
%%        ForkHeight >= TipHeight - 10)
%%
%% Measured against a real gen_server with no source modification, that arm
%% ALONE — no header drift, no other precondition — let a 6-header fork
%% carrying 95.05% of the tip's work evict five validated blocks
%% (receipts/beamchain-length-based-reorg-2026-08-23.md). The eviction is not
%% recoverable: the caller then ran mark_orphaned_blocks BEFORE the fork's
%% headers were validated, writing FAILED_VALID with HAVE_DATA cleared, so
%% find_best_valid_chain permanently excluded the evicted chain. (The caller
%% no longer marks or disconnects anything: a heavier fork only moves the
%% header chain, see check_reorg_work/7.)
%%
%% The arm existed for a real reason: a peer may still have more headers to
%% send, so a partial batch can understate a fork's true work. But that case
%% already has a NON-DESTRUCTIVE path — returning no_reorg falls through to
%% handle_unconnecting_headers, which sends another getheaders (bounded by
%% MAX_UNCONNECTING_HEADERS before the peer is dropped). Waiting for the
%% evidence costs a round trip; guessing costs the chain.
-spec incoming_chain_wins(non_neg_integer(), non_neg_integer()) -> boolean().
incoming_chain_wins(IncomingCW, TipCW) ->
    IncomingCW > TipCW.

%% Rewind the header chain (header tip + header_sync state) to a fork point.
%% Header state only: the chainstate is never disconnected from here.
rewind_header_chain_to(ForkHeight, ForkHash, ForkCW, _Params, State) ->
    ok = beamchain_db:set_header_tip(ForkHash, ForkHeight),
    State#state{
        tip_height = ForkHeight,
        tip_hash = ForkHash,
        tip_chainwork = ForkCW,
        mtp_window = load_mtp_window_for(ForkHash, ForkHeight)
    }.

%% The MTP window ending at header Hash (at Height), oldest first like
%% load_mtp_window/2. Walked back by prev_hash so it follows Hash's own
%% branch: each step takes the height slot when the slot holds that exact
%% block (on a linear chain that is every step, the same reads as
%% load_mtp_window/2) and otherwise the entry by hash -- a fork header at
%% or below the connected tip is kept off the slots, and the slot there
%% holds the active block, whose timestamp is not this branch's.
load_mtp_window_for(Hash, Height) ->
    load_mtp_window_for(Hash, Height, ?MTP_WINDOW, []).

load_mtp_window_for(_Hash, Height, N, Acc) when Height < 0; N =:= 0 ->
    Acc;
load_mtp_window_for(Hash, Height, N, Acc) ->
    Entry = case beamchain_db:get_block_index(Height) of
        {ok, #{hash := Hash} = E} -> {ok, E};
        _ -> beamchain_header_chain:lookup(Hash)
    end,
    case Entry of
        {ok, #{header := #block_header{prev_hash = P, timestamp = Ts}}} ->
            load_mtp_window_for(P, Height - 1, N - 1, [{Height, Ts} | Acc]);
        not_found ->
            Acc
    end.

%% Process headers that connect to our chain
process_connecting_headers(Headers, Peer, State) ->
    case validate_and_store_headers(Headers, State) of
        {ok, State2} ->
            NumReceived = length(Headers),
            Total = State2#state.headers_received + NumReceived,
            %% A peer serving connecting headers demonstrably knows the
            %% chain up to our new tip — refresh its recorded height.
            State2b = note_peer_height(Peer, State2#state.tip_height, State2),
            State3 = State2b#state{headers_received = Total},
            report_progress(State3),
            case NumReceived >= ?MAX_HEADERS_RESULTS of
                true ->
                    %% Peer likely has more, request next batch
                    send_getheaders(State3);
                false ->
                    %% Got fewer than 2000, peer's tip reached
                    logger:info("header_sync: received ~B headers "
                                "(~B total, tip at ~B)",
                                [NumReceived, Total,
                                 State3#state.tip_height]),
                    check_sync_complete(State3)
            end;
        {error, cached_invalid, State2} ->
            %% Headers before the invalid one (if any) were stored.
            cached_invalid_headers(Peer, State2);
        {error, Reason, State2} ->
            logger:warning("header_sync: validation failed: ~p", [Reason]),
            %% Misbehaving peer, try another
            beamchain_peer:add_misbehavior(Peer, 20),
            State3 = State2#state{sync_peer = undefined, status = idle},
            pick_sync_peer_and_start(State3)
    end.

%% Handle headers that don't connect to our chain tip
handle_unconnecting_headers(Headers, Peer, State) ->
    %% Increment unconnecting counter for this peer
    PeerState = get_peer_header_state(Peer, State),
    UnconnectingCount = maps:get(unconnecting_count, PeerState, 0) + 1,

    case UnconnectingCount > ?MAX_UNCONNECTING_HEADERS of
        true ->
            %% Peer has sent too many unconnecting headers - disconnect
            logger:warning("header_sync: peer ~p exceeded max unconnecting "
                          "headers (~B), disconnecting",
                          [Peer, ?MAX_UNCONNECTING_HEADERS]),
            handle_misbehaving_peer(Peer, 100, State);
        false ->
            %% Check if this might be a deep fork requiring more work
            FirstHeader = hd(Headers),
            case check_deep_fork(FirstHeader, State) of
                ok ->
                    %% Send getheaders to try to connect the chain
                    State2 = update_peer_unconnecting_count(Peer, UnconnectingCount, State),
                    logger:debug("header_sync: unconnecting headers from ~p "
                                "(count ~B), sending getheaders",
                                [Peer, UnconnectingCount]),
                    %% Record last unconnecting header for potential later use
                    LastHash = beamchain_serialize:block_hash(lists:last(Headers)),
                    State3 = update_peer_last_header(Peer, LastHash, State2),
                    send_getheaders(State3);
                {error, deep_fork_insufficient_work} ->
                    %% Deep fork without sufficient work - reject
                    logger:warning("header_sync: peer ~p sent deep fork headers "
                                  "without sufficient work", [Peer]),
                    handle_misbehaving_peer(Peer, 20, State)
            end
    end.

%%% ===================================================================
%%% Anti-DoS: PoW and continuity checks
%%% ===================================================================

%% Validate PoW on all headers and check continuity before any processing.
%% This prevents memory exhaustion from invalid headers.
-spec check_headers_pow_and_continuity([#block_header{}], #state{}) ->
    ok | {error, invalid_pow | non_continuous}.
check_headers_pow_and_continuity([], _State) ->
    ok;
check_headers_pow_and_continuity(Headers, #state{params = Params}) ->
    PowLimit = maps:get(pow_limit, Params),
    check_headers_pow_and_continuity(Headers, PowLimit, undefined).

check_headers_pow_and_continuity([], _PowLimit, _PrevHash) ->
    ok;
check_headers_pow_and_continuity([Header | Rest], PowLimit, PrevHash) ->
    BlockHash = beamchain_serialize:block_hash(Header),
    %% Check PoW: block hash must be <= target <= pow_limit
    case beamchain_pow:check_pow(BlockHash, Header#block_header.bits, PowLimit) of
        false ->
            {error, invalid_pow};
        true ->
            %% Check continuity: each header's prev_hash must match previous
            case PrevHash of
                undefined ->
                    %% First header - skip continuity check (will check connection later)
                    check_headers_pow_and_continuity(Rest, PowLimit, BlockHash);
                _ when Header#block_header.prev_hash =:= PrevHash ->
                    check_headers_pow_and_continuity(Rest, PowLimit, BlockHash);
                _ ->
                    {error, non_continuous}
            end
    end.

%% Handle a misbehaving peer: add misbehavior score and try another peer
handle_misbehaving_peer(Peer, Score, State) ->
    beamchain_peer:add_misbehavior(Peer, Score),
    %% Remove peer from tracking
    State2 = remove_peer_state(Peer, State),
    State3 = State2#state{sync_peer = undefined, status = idle},
    pick_sync_peer_and_start(State3).

%%% ===================================================================
%%% Anti-DoS: Per-peer state management
%%% ===================================================================

%% Get the header state for a specific peer
get_peer_header_state(Peer, #state{peer_header_state = PeerStates}) ->
    maps:get(Peer, PeerStates, #{}).

%% Reset the unconnecting header count for a peer (they sent connecting headers)
reset_unconnecting_count(Peer, #state{peer_header_state = PeerStates} = State) ->
    PeerState = maps:get(Peer, PeerStates, #{}),
    PeerState2 = PeerState#{unconnecting_count => 0},
    State#state{peer_header_state = maps:put(Peer, PeerState2, PeerStates)}.

%% Update the unconnecting header count for a peer
update_peer_unconnecting_count(Peer, Count, #state{peer_header_state = PeerStates} = State) ->
    PeerState = maps:get(Peer, PeerStates, #{}),
    PeerState2 = PeerState#{unconnecting_count => Count},
    State#state{peer_header_state = maps:put(Peer, PeerState2, PeerStates)}.

%% Record the last header hash received from a peer (for future download)
update_peer_last_header(Peer, Hash, #state{peer_header_state = PeerStates} = State) ->
    PeerState = maps:get(Peer, PeerStates, #{}),
    PeerState2 = PeerState#{last_header_hash => Hash},
    State#state{peer_header_state = maps:put(Peer, PeerState2, PeerStates)}.

%% Remove all state for a peer
remove_peer_state(Peer, #state{peer_header_state = PeerStates,
                                peer_heights = PeerHeights,
                                probe_attempted = Attempted} = State) ->
    State#state{
        peer_header_state = maps:remove(Peer, PeerStates),
        peer_heights = maps:remove(Peer, PeerHeights),
        probe_attempted = lists:delete(Peer, Attempted)
    }.

%%% ===================================================================
%%% Anti-DoS: Deep fork protection
%%% ===================================================================

%% Check if headers represent a deep fork that requires more work.
%% If headers fork more than 288 blocks from our tip, they must have
%% more cumulative work to be accepted.
check_deep_fork(FirstHeader, #state{tip_height = TipHeight,
                                     tip_chainwork = TipCW,
                                     params = Params}) ->
    %% Try to find where this header connects to our chain
    case find_fork_point(FirstHeader#block_header.prev_hash) of
        {ok, ForkHeight, _ForkChainwork} ->
            Depth = TipHeight - ForkHeight,
            MinChainwork = maps:get(min_chainwork, Params, <<0:256>>),
            TipCWInt = binary:decode_unsigned(TipCW, big),
            MinCWInt = binary:decode_unsigned(MinChainwork, big),
            classify_deep_fork(Depth, TipCWInt, MinCWInt,
                               beamchain_config:prune_enabled());
        not_found ->
            %% Can't find fork point - this is an unconnecting header
            %% Allow it for now, the getheaders will try to connect
            ok
    end.

%% Pure decision for whether a competing fork at the given depth may proceed.
%%
%% Bitcoin Core has NO fork-DEPTH ceiling: headers-first sync keeps requesting a
%% competing branch's headers and follows it whenever its HEADERS demonstrate
%% more work than our tip, at ANY fork depth. The anti-DoS is WORK-based (the
%% GetAntiDoSWorkThreshold / PRESYNC-commitment pipeline), never "reject a fork
%% deeper than N". (net_processing.cpp / headerssync.cpp.)
-spec classify_deep_fork(integer(), integer(), integer(), boolean()) ->
    ok | {error, deep_fork_insufficient_work}.
classify_deep_fork(Depth, _TipCWInt, _MinCWInt, _PruneEnabled)
  when Depth =< ?MIN_FORK_DEPTH_FOR_WORK_CHECK ->
    %% Shallow fork — always allow.
    ok;
classify_deep_fork(_Depth, TipCWInt, MinCWInt, _PruneEnabled)
  when TipCWInt < MinCWInt ->
    %% Still in IBD (tip below the network minimum chainwork) — allow deep forks
    %% so we can catch up to the honest chain.
    ok;
classify_deep_fork(_Depth, _TipCWInt, _MinCWInt, PruneEnabled) ->
    %% Deep fork past the minimum chainwork.  The reorg decision itself is
    %% WORK-based in check_reorg (incoming ForkCW + header work vs tip work), so
    %% rejecting here purely on DEPTH would BAN an honest peer offering a
    %% higher-work branch that forks >288 back — stranding us on the lower-work
    %% minority chain (a consensus-liveness divergence). On an ARCHIVE node (all
    %% undo retained, reorgs to any depth like Core) we ALLOW the deep fork and
    %% let check_reorg judge it on work. Only a PRUNED node keeps the depth
    %% rejection: a reorg deeper than its retained undo window (288 =
    %% MIN_BLOCKS_TO_KEEP) is physically un-appliable — the same pruning-gated
    %% model as beamchain_chainstate's MAX_REORG_DEPTH cap.
    case PruneEnabled of
        true -> {error, deep_fork_insufficient_work};
        false -> ok
    end.

%% Find the fork point for a given previous hash
find_fork_point(PrevHash) ->
    case beamchain_db:get_block_index_by_hash(PrevHash) of
        {ok, #{height := Height, chainwork := CW}} ->
            {ok, Height, CW};
        not_found ->
            not_found
    end.

%%% ===================================================================
%%% Internal: sync completion check
%%% ===================================================================

%% Check if we're fully synced or need to try another peer.
check_sync_complete(#state{peer_heights = PeerHeights,
                            tip_height = TipHeight} = State) ->
    %% See if any peer claims to have more headers
    MaxPeerHeight = maps:fold(fun(_Pid, H, Max) ->
        max(H, Max)
    end, 0, PeerHeights),
    case MaxPeerHeight > TipHeight of
        true ->
            %% Some peer claims to be ahead, try syncing from them
            State2 = State#state{sync_peer = undefined, status = idle},
            pick_sync_peer_and_start(State2);
        false ->
            logger:info("header_sync: sync complete at height ~B",
                        [TipHeight]),
            %% Notify sync coordinator that headers are done
            beamchain_sync:notify_headers_complete(TipHeight),
            State#state{status = complete, sync_peer = undefined}
    end.

%% Validate a batch of headers and store them.
validate_and_store_headers([], State) ->
    {ok, State};
validate_and_store_headers([Header | Rest], State) ->
    case validate_one_header(Header, State) of
        {ok, State2} ->
            validate_and_store_headers(Rest, State2);
        {error, Reason} ->
            {error, Reason, State}
    end.

%% Validate a single header against our current tip.
validate_one_header(Header, #state{tip_height = TipHeight,
                                    tip_hash = TipHash,
                                    tip_chainwork = TipCW,
                                    mtp_window = MTPWindow,
                                    params = Params} = State) ->
    NewHeight = TipHeight + 1,
    BlockHash = beamchain_serialize:block_hash(Header),
    PowLimit = maps:get(pow_limit, Params),

    try
        %% 1. prev_hash must connect to our tip
        Header#block_header.prev_hash =:= TipHash
            orelse throw(bad_prev_hash),

        %% 1b. Never re-accept (and so never re-download) a header whose
        %% block we already found consensus-invalid (Core AcceptBlockHeader:
        %% BLOCK_FAILED_MASK -> BLOCK_CACHED_INVALID "duplicate-invalid").
        beamchain_chainstate:is_known_invalid(BlockHash)
            andalso throw(cached_invalid),

        %% 2. PoW: block hash <= target, target <= pow_limit
        beamchain_pow:check_pow(BlockHash, Header#block_header.bits, PowLimit)
            orelse throw(high_hash),

        %% 2b. Lightweight difficulty-transition sanity check (mirrors Core
        %% headerssync.cpp:189 / 237) — reject headers whose bits are implausible
        %% relative to the previous bits without needing full ancestor lookups.
        %% Always passes on testnet/regtest (AllowMinDiff → permitted returns true).
        PrevBits = (prev_header(State))#block_header.bits,
        beamchain_pow:permitted_difficulty_transition(
            Params, NewHeight, PrevBits, Header#block_header.bits)
            orelse throw(bad_diffbits),

        %% 3. Timestamp must be > MTP
        MTP = compute_mtp(MTPWindow),
        Header#block_header.timestamp > MTP
            orelse throw(time_too_old),

        %% 4. Timestamp must be < now + 2 hours
        Now = erlang:system_time(second),
        Header#block_header.timestamp =< Now + ?MAX_FUTURE_DRIFT
            orelse throw(time_too_new),

        %% 5. Difficulty must match expected
        PrevIndex = #{height => TipHeight, header => prev_header(State),
                      chainwork => TipCW},
        ExpectedBits = beamchain_pow:get_next_work_required(
            PrevIndex, Header, Params),
        Header#block_header.bits =:= ExpectedBits
            orelse throw(bad_diffbits),

        %% 6. Checkpoint enforcement (exact match at checkpoint heights)
        check_checkpoint(NewHeight, BlockHash, Params),

        %% 6b. Enhanced checkpoint enforcement: reject headers that would
        %% fork below the last checkpoint (anti-DoS measure)
        case check_checkpoint_ancestry(NewHeight, BlockHash, Params) of
            ok -> ok;
            {error, checkpoint_ancestry_mismatch} -> throw(checkpoint_ancestry_mismatch)
        end,

        %% 7. BIP94 (testnet4): first block of retarget period
        check_bip94(NewHeight, Header, State),

        %% 7b. BIP34/66/65 version floors. Core's AcceptBlockHeader runs
        %% ContextualCheckBlockHeader on every received header, so a header
        %% below a floor is bad-version before it is indexed.
        case beamchain_validation:block_version_check(
               NewHeight, Header#block_header.version, Params) of
            ok -> ok;
            BadVersion -> throw(BadVersion)
        end,

        %% 8. Calculate chainwork
        BlockWork = beamchain_pow:compute_work(Header#block_header.bits),
        PrevCWInt = binary:decode_unsigned(TipCW, big),
        NewCWInt = PrevCWInt + BlockWork,
        NewCW = chainwork_to_binary(NewCWInt),

        %% 9. Store in block index (Core AcceptBlockHeader: add an entry,
        %% never touch the active chain). Status 1 = headers only.
        ok = store_header_entry(NewHeight, BlockHash, Header, NewCW),

        %% 10. Update chain tip in DB
        ok = beamchain_db:set_header_tip(BlockHash, NewHeight),

        %% 11. Update MTP window
        NewMTPWindow = update_mtp_window(MTPWindow, NewHeight,
                                          Header#block_header.timestamp),

        {ok, State#state{
            tip_height = NewHeight,
            tip_hash = BlockHash,
            tip_chainwork = NewCW,
            mtp_window = NewMTPWindow
        }}
    catch
        throw:Reason -> {error, Reason}
    end.

%% Record a validated header. Above the connected tip the height slots are
%% the header chain: the header goes into its slot, as it always has, and so
%% does a header for an empty slot (below a snapshot base the slots are
%% empty until headers fill them). At or below the connected tip a slot
%% that holds a block IS the active chain, which other code reads by height
%% for consensus (MTP, BIP68 ancestor MTP) and getblockhash, so a different
%% header never takes it (Core AcceptBlockHeader never changes the active
%% chain): one we already index is left as it is (rewriting it would drop
%% the have-bits of a block whose body we hold), a new one is kept
%% hash-keyed in the side-branch index, the rule
%% beamchain_chainstate:store_header_only/5 applies to submitheader.
store_header_entry(Height, Hash, Header, CW) ->
    case Height > beamchain_header_chain:connected_tip_height() of
        true ->
            beamchain_db:store_block_index(Height, Hash, Header, CW, 1);
        false ->
            case beamchain_db:get_block_index(Height) of
                not_found ->
                    beamchain_db:store_block_index(Height, Hash, Header, CW,
                                                   1);
                {ok, #{hash := Hash}} ->
                    ok;
                {ok, _ActiveBlock} ->
                    case beamchain_header_chain:lookup(Hash) of
                        {ok, _} ->
                            ok;
                        not_found ->
                            beamchain_db:store_side_branch_index(
                              Hash, #{height => Height, header => Header,
                                      chainwork => CW, status => 1,
                                      n_tx => 0})
                    end
            end
    end.

%% Get the header record for the current tip (needed for difficulty calc).
prev_header(#state{tip_height = -1, params = Params}) ->
    Genesis = maps:get(genesis_block, Params),
    Genesis#block.header;
prev_header(#state{tip_height = Height, tip_hash = TipHash}) ->
    case beamchain_db:get_block_index(Height) of
        {ok, #{hash := TipHash, header := Header}} ->
            Header;
        Slot ->
            %% The header tip is a fork header kept off the active height
            %% slots (side-branch index): read it by hash.
            case beamchain_header_chain:lookup(TipHash) of
                {ok, #{header := Header}} -> Header;
                not_found ->
                    case Slot of
                        {ok, #{header := Header}} -> Header;
                        not_found -> error({block_index_not_found, Height})
                    end
            end
    end.

%%% ===================================================================
%%% Internal: MTP sliding window
%%% ===================================================================

%% Compute MTP from the sliding window.
%% The window stores [{Height, Timestamp}] for the last 11 blocks.
compute_mtp([]) ->
    0;
compute_mtp(Window) ->
    Timestamps = [Ts || {_H, Ts} <- Window],
    Sorted = lists:sort(Timestamps),
    lists:nth((length(Sorted) div 2) + 1, Sorted).

%% Add a new timestamp and keep only the last 11.
update_mtp_window(Window, Height, Timestamp) ->
    Window2 = Window ++ [{Height, Timestamp}],
    case length(Window2) > ?MTP_WINDOW of
        true -> tl(Window2);
        false -> Window2
    end.

%% Load the last 11 timestamps from DB for the MTP window.
load_mtp_window(Height, _Params) when Height < 0 ->
    [];
load_mtp_window(Height, _Params) ->
    StartHeight = max(0, Height - ?MTP_WINDOW + 1),
    lists:filtermap(fun(H) ->
        case beamchain_db:get_block_index(H) of
            {ok, #{header := Hdr}} ->
                {true, {H, Hdr#block_header.timestamp}};
            not_found ->
                false
        end
    end, lists:seq(StartHeight, Height)).

%%% ===================================================================
%%% Internal: checkpoint enforcement
%%% ===================================================================

%% Check if a header matches any checkpoint at its height.
%% If the height has a checkpoint, the hash must match.
check_checkpoint(Height, BlockHash, Params) ->
    Checkpoints = maps:get(checkpoints, Params, #{}),
    case maps:find(Height, Checkpoints) of
        {ok, ExpectedHash} ->
            %% Config checkpoint hashes are in display byte order,
            %% but BlockHash is in internal byte order. Reverse to compare.
            case BlockHash =:= beamchain_serialize:reverse_bytes(ExpectedHash) of
                true -> ok;
                false -> throw(checkpoint_mismatch)
            end;
        error ->
            ok
    end.

%% Enhanced checkpoint enforcement: reject headers on a chain that
%% forks before the last checkpoint. This prevents an attacker from
%% feeding us a fake chain that diverges early in history.
%% Returns ok if the header is acceptable, or {error, Reason} if not.
-spec check_checkpoint_ancestry(non_neg_integer(), binary(), map()) ->
    ok | {error, term()}.
check_checkpoint_ancestry(Height, BlockHash, Params) ->
    Checkpoints = maps:get(checkpoints, Params, #{}),
    case maps:size(Checkpoints) of
        0 ->
            %% No checkpoints configured (testnet4, regtest)
            ok;
        _ ->
            LastCheckpointHeight = get_last_checkpoint_height(Checkpoints),
            case Height < LastCheckpointHeight of
                true ->
                    %% We're below the last checkpoint - must be on checkpoint chain
                    %% Check if our chain of headers leads to the checkpoint
                    %% For now, we just verify any checkpoints at this height match
                    case maps:find(Height, Checkpoints) of
                        {ok, ExpectedHash} ->
                            case BlockHash =:= beamchain_serialize:reverse_bytes(ExpectedHash) of
                                true -> ok;
                                false -> {error, checkpoint_ancestry_mismatch}
                            end;
                        error ->
                            %% No checkpoint at this exact height - allow
                            %% The actual checkpoint enforcement happens when we reach
                            %% a checkpoint height
                            ok
                    end;
                false ->
                    %% Above last checkpoint - allow
                    ok
            end
    end.

%% Get the highest checkpoint height
get_last_checkpoint_height(Checkpoints) ->
    maps:fold(fun(H, _, Max) -> max(H, Max) end, 0, Checkpoints).

%%% ===================================================================
%%% Internal: BIP94 (testnet4 difficulty adjustment)
%%% ===================================================================

%% BIP94: On testnet4 (and any network with enforce_bip94 = true), the first
%% block of a retarget period must not be more than 600 seconds before the
%% previous block — guards against the timewarp attack on the adjustment
%% boundary.  Core: validation.cpp:4097-4104, consensus.h:MAX_TIMEWARP=600.
%% Use enforce_bip94 boolean, not a network-name check.
check_bip94(Height, Header, #state{params = Params} = State) ->
    EnforceBIP94 = maps:get(enforce_bip94, Params, false),
    case EnforceBIP94 of
        true ->
            case Height rem ?DIFFICULTY_ADJUSTMENT_INTERVAL =:= 0
                 andalso Height > 0 of
                true ->
                    PrevHeader = prev_header(State),
                    Header#block_header.timestamp >=
                        PrevHeader#block_header.timestamp - 600
                        orelse throw(time_timewarp_attack);
                false ->
                    ok
            end;
        false ->
            ok
    end.

%%% ===================================================================
%%% Internal: chain tip loading
%%% ===================================================================

%% Load the current chain tip from the database.
%% Returns {Height, Hash, Chainwork, MTPWindow}.
load_chain_tip(Params) ->
    case beamchain_db:get_header_tip() of
        {ok, #{hash := Hash, height := Height}} ->
            %% Load the chainwork from block_index. The header tip may be a
            %% fork header kept off the active height slots: then by hash.
            case beamchain_db:get_block_index(Height) of
                {ok, #{hash := Hash, chainwork := CW}} ->
                    {Height, Hash, CW, load_mtp_window_for(Hash, Height)};
                Slot ->
                    case beamchain_header_chain:lookup(Hash) of
                        {ok, #{chainwork := CW}} ->
                            {Height, Hash, CW,
                             load_mtp_window_for(Hash, Height)};
                        not_found ->
                            Chainwork = case Slot of
                                {ok, #{chainwork := CW}} -> CW;
                                not_found -> <<0:256>>
                            end,
                            {Height, Hash, Chainwork,
                             load_mtp_window(Height, Params)}
                    end
            end;
        not_found ->
            %% Fresh database — store genesis block index
            init_genesis(Params)
    end.

%% Initialize the block index with the genesis block.
init_genesis(Params) ->
    Genesis = maps:get(genesis_block, Params),
    GenesisHeader = Genesis#block.header,
    %% Compute the hash from the header (internal byte order) rather than
    %% using the config's genesis_hash which is in display byte order.
    GenesisHash = beamchain_serialize:block_hash(GenesisHeader),
    GenesisWork = beamchain_pow:compute_work(GenesisHeader#block_header.bits),
    CW = chainwork_to_binary(GenesisWork),
    ok = beamchain_db:store_block_index(0, GenesisHash, GenesisHeader, CW, 1),
    ok = beamchain_db:set_header_tip(GenesisHash, 0),
    MTPWindow = [{0, GenesisHeader#block_header.timestamp}],
    {0, GenesisHash, CW, MTPWindow}.

%%% ===================================================================
%%% Internal: progress reporting
%%% ===================================================================

report_progress(#state{progress_cb = undefined}) ->
    ok;
report_progress(#state{progress_cb = Cb, tip_height = Height,
                         estimated_tip = EstTip,
                         peer_heights = PeerHeights,
                         headers_received = Count} = _State) ->
    TotalKnown = EstTip > 0 andalso Height >= EstTip,
    Info = #{
        phase => headers,
        current => Height,
        total => EstTip,
        total_known => TotalKnown,
        headers_received => Count,
        peer_count => maps:size(PeerHeights)
    },
    try Cb(Info)
    catch _:_ -> ok
    end.

%%% ===================================================================
%%% Internal: helpers
%%% ===================================================================

cancel_timer(#state{timer_ref = undefined} = State) ->
    State;
cancel_timer(#state{timer_ref = Ref} = State) ->
    erlang:cancel_timer(Ref),
    %% Flush any pending timeout message
    receive getheaders_timeout -> ok after 0 -> ok end,
    State#state{timer_ref = undefined}.

%%% ===================================================================
%%% Internal: PRESYNC/REDOWNLOAD pipeline initialisation
%%% ===================================================================

%% Initialise a per-peer HeadersSyncState (beamchain_headerssync) when our
%% persisted tip chainwork is below the network minimum.
%%
%% If we are already above min_chainwork, the pipeline is not needed —
%% the peer can be trusted to be on the real chain and we process headers
%% directly.  This matches Core's logic in net_processing.cpp where
%% HeadersSyncState is only created when pindexBestHeader chainwork is
%% below nMinimumChainWork.
-spec maybe_init_hss(pid(), #state{}) -> #state{}.
maybe_init_hss(Peer, #state{tip_chainwork = TipCW,
                              tip_height = TipHeight,
                              tip_hash = TipHash,
                              params = Params} = State) ->
    MinChainwork = maps:get(min_chainwork, Params, <<0:256>>),
    MinCWInt = binary:decode_unsigned(MinChainwork, big),
    TipCWInt = binary:decode_unsigned(TipCW, big),
    case TipCWInt >= MinCWInt of
        true ->
            %% Already above minimum chain work — no presync pipeline needed.
            State#state{hss_state = undefined};
        false ->
            %% Below minimum_required_work: create the PRESYNC state.
            %% chain_start = current tip (fork point for this peer's headers).
            Network = beamchain_config:network(),
            MTPPast = compute_mtp(State#state.mtp_window),
            ChainStart = #{
                height   => TipHeight,
                hash     => TipHash,
                chainwork => TipCWInt,
                bits     => tip_bits(State),
                mtp_past => MTPPast
            },
            HssSt = beamchain_headerssync:new(
                        Peer, Params, ChainStart, MinCWInt, Network),
            logger:info("header_sync: peer=~p starting presync pipeline "
                        "(tip_work=~B < min_work=~B)",
                        [Peer, TipCWInt, MinCWInt]),
            State#state{hss_state = HssSt}
    end.

%% Return the nBits of the current tip block (needed for HSS chain_start).
tip_bits(#state{tip_height = H}) ->
    case beamchain_db:get_block_index(H) of
        {ok, #{header := Hdr}} -> Hdr#block_header.bits;
        _                      -> 16#1d00ffff   %% genesis default
    end.

%% Encode a chainwork integer as a minimal big-endian binary,
%% padded to at least 32 bytes.
chainwork_to_binary(0) ->
    <<0:256>>;
chainwork_to_binary(N) ->
    Bin = binary:encode_unsigned(N, big),
    case byte_size(Bin) < 32 of
        true ->
            Pad = 32 - byte_size(Bin),
            <<0:(Pad * 8), Bin/binary>>;
        false ->
            Bin
    end.
