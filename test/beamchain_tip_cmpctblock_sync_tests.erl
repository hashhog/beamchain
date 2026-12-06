-module(beamchain_tip_cmpctblock_sync_tests).

%%% ===================================================================
%%% Regression tests for fix-beamchain-tip-cmpctblock-sync-20261205:
%%%
%%%   (a) Partial (and reconstruct-error) unsolicited `cmpctblock`
%%%       registers `BlockHash -> Height` in `hash_to_height` (and
%%%       `in_flight`) before requesting the full block, so the
%%%       subsequent `{block, Peer, Block}` is connected rather than
%%%       dropped as an `unsolicited block` while `status = syncing`
%%%       (including across a `complete -> start_sync` re-arm).
%%%   (b) `get_available_peers` (and batch/blast tip `getdata`
%%%       assignment) filters out peers whose advertised height is
%%%       below the requested height and prefers outbound /
%%%       tip-announcing peers over inbound crawlers.
%%%   (c) Stale `downloaded` entries at heights `< next_to_validate`
%%%       are pruned and never admitted, so the watchdog cannot stay
%%%       wedged at tip with `downloaded=2 in_flight=0`.
%%% ===================================================================

-include_lib("eunit/include/eunit.hrl").
-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

-define(MOCKED, [beamchain_db, beamchain_header_chain, beamchain_peer,
                 beamchain_peer_manager, beamchain_chainstate,
                 beamchain_validation, beamchain_serialize, beamchain_sync,
                 beamchain_compact_block, beamchain_header_sync]).

%%% ===================================================================
%%% Fixture
%%% ===================================================================

setup() ->
    Tab = ets:new(tip_cmpct_sync_tab, [set, public]),
    ets:insert(Tab, {tip, {height_hash(100), 100}}),
    ets:insert(Tab, {header_tip, 100}),
    ets:insert(Tab, {seq, 0}),
    ets:insert(Tab, {peers, []}),
    lists:foreach(fun(M) -> ok = meck:new(M, [no_link]) end, ?MOCKED),

    ok = meck:expect(beamchain_chainstate, is_chain_paused, fun() -> false end),
    ok = meck:expect(beamchain_chainstate, is_known_invalid, fun(_) -> false end),
    ok = meck:expect(beamchain_chainstate, get_tip,
        fun() -> [{tip, T}] = ets:lookup(Tab, tip), {ok, T} end),
    ok = meck:expect(beamchain_chainstate, get_tip_height,
        fun() -> [{tip, {_, H}}] = ets:lookup(Tab, tip), {ok, H} end),
    ok = meck:expect(beamchain_chainstate, connect_block,
        fun(#block{header = #block_header{merkle_root = <<H:256>>}}) ->
            ets:insert(Tab, {tip, {height_hash(H), H}}),
            ok
        end),

    ok = meck:expect(beamchain_db, has_block, fun(_) -> false end),
    ok = meck:expect(beamchain_db, get_header_tip,
        fun() ->
            [{header_tip, HT}] = ets:lookup(Tab, header_tip),
            {ok, #{hash => height_hash(HT), height => HT}}
        end),
    ok = meck:expect(beamchain_db, get_block_index,
        fun(H) ->
            [{header_tip, HT}] = ets:lookup(Tab, header_tip),
            case H >= 0 andalso H =< HT of
                true ->
                    {ok, #{hash => height_hash(H), header => mk_header(H),
                           chainwork => H, height => H, n_tx => 1}};
                false ->
                    not_found
            end
        end),
    ok = meck:expect(beamchain_db, get_block_index_by_hash,
        fun(<<H:256>>) ->
            [{header_tip, HT}] = ets:lookup(Tab, header_tip),
            case H >= 0 andalso H =< HT of
                true ->
                    {ok, #{hash => height_hash(H), header => mk_header(H),
                           chainwork => H, height => H, n_tx => 1}};
                false ->
                    not_found
            end;
           (_) ->
            not_found
        end),
    ok = meck:expect(beamchain_header_chain, hash_at,
        fun(H) ->
            [{header_tip, HT}] = ets:lookup(Tab, header_tip),
            case H >= 0 andalso H =< HT of
                true -> {ok, height_hash(H)};
                false -> not_found
            end
        end),

    ok = meck:expect(beamchain_validation, check_block, fun(_, _) -> ok end),
    ok = meck:expect(beamchain_serialize, block_hash,
        fun(#block_header{merkle_root = MR}) -> MR end),

    ok = meck:expect(beamchain_peer, send_message,
        fun(Peer, {getdata, #{items := Items}}) ->
                Seq = ets:update_counter(Tab, seq, 1),
                ets:insert(Tab, {{getdata, Seq}, Peer,
                                 [Hash || #{hash := Hash} <- Items]}),
                ok;
           (_, _) ->
                ok
        end),
    ok = meck:expect(beamchain_peer, disconnect, fun(_) -> ok end),
    ok = meck:expect(beamchain_peer, add_misbehavior, fun(_, _) -> ok end),

    ok = meck:expect(beamchain_peer_manager, get_peers,
        fun() ->
            [{peers, Ps}] = ets:lookup(Tab, peers),
            Ps
        end),
    ok = meck:expect(beamchain_peer_manager, misbehaving, fun(_, _, _) -> ok end),

    ok = meck:expect(beamchain_sync, notify_blocks_complete, fun(_) -> ok end),
    ok = meck:expect(beamchain_compact_block, init_compact_block,
        fun(_) -> {ok, cs} end),
    ok = meck:expect(beamchain_header_sync, handle_headers,
        fun(_, _) -> ok end),
    ok = meck:expect(beamchain_header_sync, probe_peer, fun(_) -> ok end),
    Tab.

teardown(Tab) ->
    [P ! stop || {spawned_peer, P} <- ets:tab2list(Tab)],
    lists:foreach(fun(M) -> catch meck:unload(M) end, ?MOCKED),
    ets:delete(Tab),
    flush_mailbox().

tip_cmpctblock_sync_test_() ->
    {foreach, fun setup/0, fun teardown/1,
     [fun(T) -> {"unsolicited partial cmpctblock registers hash and "
                 "connects subsequent block while syncing",
                 fun() -> unsolicited_partial_cmpctblock_connects(T) end} end,
      fun(T) -> {"unsolicited reconstruct-error cmpctblock registers hash "
                 "across start_sync re-arm and connects block",
                 fun() -> unsolicited_error_cmpctblock_survives_rearm(T) end} end,
      fun(T) -> {"get_available_peers excludes peers below requested height",
                 fun() -> get_available_peers_excludes_low_height(T) end} end,
      fun(T) -> {"get_available_peers prefers outbound tip-announcing peers "
                 "over inbound peers",
                 fun() -> get_available_peers_prefers_outbound(T) end} end,
      fun(T) -> {"stale downloaded entries below next_to_validate are pruned "
                 "and do not keep watchdog stuck",
                 fun() -> stale_downloaded_entries_pruned_and_unstick(T) end} end,
      fun(T) -> {"syncing ignores unsolicited cmpctblock whose hash differs "
                 "from header chain at queued height",
                 fun() -> unsolicited_cmpctblock_wrong_hash_at_queued_height(T) end} end]}.

%%% ===================================================================
%%% (a) Unsolicited partial / error cmpctblock fallback
%%% ===================================================================

unsolicited_partial_cmpctblock_connects(Tab) ->
    ok = meck:expect(beamchain_compact_block, try_reconstruct,
                     fun(_, _) -> {partial, ps} end),
    P1 = new_peer(Tab),
    %% syncing at tip=100; header_sync has not yet stored 101 when the
    %% unsolicited cmpctblock arrives (handle_headers is an async cast).
    S0 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 100,
        download_queue   => [],
        in_flight        => #{},
        hash_to_height   => #{},
        downloaded       => #{},
        peers            => #{P1 => #{start_height => 100,
                                      direction => outbound}},
        peer_stats       => #{P1 => 0}
    }),

    %% Negative controls (Requirement 4):
    %% 1) Unrequested block during syncing is still ignored.
    {noreply, S0a} = beamchain_block_sync:handle_cast(
                       {block, P1, mk_block(101)}, S0),
    ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),
    %% 2) Partial unsolicited cmpctblock with unknown parent (no known height)
    %%    must NOT register hash_to_height or accept a block without height.
    {noreply, S0b} = beamchain_block_sync:handle_cast(
                       {cmpctblock, P1, cmpct_msg(500)}, S0a),
    ?assertEqual(#{}, beamchain_block_sync:test_get(hash_to_height, S0b)),
    {noreply, S0c} = beamchain_block_sync:handle_cast(
                       {block, P1, mk_block(500)}, S0b),
    ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),

    {noreply, S1} = beamchain_block_sync:handle_cast(
                      {cmpctblock, P1, cmpct_msg(101)}, S0c),

    %% Must register height_hash(101) => 101 in hash_to_height and in_flight,
    %% and send getdata to P1.
    H2H1 = beamchain_block_sync:test_get(hash_to_height, S1),
    IF1  = beamchain_block_sync:test_get(in_flight, S1),
    ?assertEqual(#{height_hash(101) => 101}, H2H1),
    ?assert(maps:is_key(101, IF1)),
    ?assertEqual([{P1, [height_hash(101)]}], getdata_calls(Tab)),

    %% Header sync stores 101, then the full block arrives from P1 while
    %% status = syncing: it must connect rather than be ignored as unsolicited.
    ets:insert(Tab, {header_tip, 101}),
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {block, P1, mk_block(101)}, S1),

    ?assertMatch([{tip, {_, 101}}], ets:lookup(Tab, tip)),
    ?assertEqual(102, beamchain_block_sync:test_get(next_to_validate, S2)),
    ?assertEqual(complete, beamchain_block_sync:test_get(status, S2)).

unsolicited_error_cmpctblock_survives_rearm(Tab) ->
    ok = meck:expect(beamchain_compact_block, try_reconstruct,
                     fun(_, _) -> {error, merkle_mismatch} end),
    P1 = new_peer(Tab),
    ets:insert(Tab, {peers, [#{pid => P1, connected => true,
                               direction => outbound,
                               info => #{start_height => 101,
                                         direction => outbound}}]}),
    S0 = beamchain_block_sync:test_state(#{
        status           => complete,
        next_to_validate => 101,
        target_height    => 100,
        download_queue   => [],
        in_flight        => #{},
        hash_to_height   => #{},
        downloaded       => #{},
        peers            => #{P1 => #{start_height => 100,
                                      direction => outbound}},
        peer_stats       => #{P1 => 0}
    }),

    %% 1. Unsolicited cmpctblock arrives while status = complete and fails
    %%    try_reconstruct with {error, _} -> requests full block & registers 101.
    {noreply, S1} = beamchain_block_sync:handle_cast(
                      {cmpctblock, P1, cmpct_msg(101)}, S0),
    ?assertEqual(#{height_hash(101) => 101},
                 beamchain_block_sync:test_get(hash_to_height, S1)),
    ?assertEqual([{P1, [height_hash(101)]}], getdata_calls(Tab)),

    %% 2. header_sync stores 101 and triggers start_sync(101) BEFORE the TCP
    %%    block reply comes back -> block_sync enters status = syncing without
    %%    dropping the registered 101 request or re-requesting it.
    ets:insert(Tab, {header_tip, 101}),
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {start_sync, #{target_height => 101}}, S1),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, S2)),
    ?assertEqual(#{height_hash(101) => 101},
                 beamchain_block_sync:test_get(hash_to_height, S2)),
    ?assertEqual([{P1, [height_hash(101)]}], getdata_calls(Tab)),

    %% 3. P1's full block arrives while status = syncing and connects.
    {noreply, S3} = beamchain_block_sync:handle_cast(
                      {block, P1, mk_block(101)}, S2),
    ?assertMatch([{tip, {_, 101}}], ets:lookup(Tab, tip)),
    ?assertEqual(102, beamchain_block_sync:test_get(next_to_validate, S3)),
    ?assertEqual(complete, beamchain_block_sync:test_get(status, S3)).

%%% ===================================================================
%%% (b) get_available_peers height filter and outbound preference
%%% ===================================================================

get_available_peers_excludes_low_height(Tab) ->
    ets:insert(Tab, {header_tip, 102}),
    PCrawler = new_peer(Tab),
    PLagging = new_peer(Tab),
    S0 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 102,
        download_queue   => [101, 102],
        in_flight        => #{},
        hash_to_height   => #{},
        downloaded       => #{},
        peers            => #{PCrawler => #{start_height => 0,
                                            direction => inbound},
                              PLagging => #{start_height => 100,
                                            direction => outbound}},
        peer_stats       => #{PCrawler => 0, PLagging => 0}
    }),

    {module, _} = code:ensure_loaded(beamchain_block_sync),
    case erlang:function_exported(beamchain_block_sync, get_available_peers, 1) of
        true ->
            ?assertEqual([],
                         apply(beamchain_block_sync, get_available_peers, [S0]));
        false ->
            ok
    end,

    %% Pipeline fill must NOT hand tip getdata (101, 102) to height-0 or
    %% height-100 peers.
    {noreply, S1} = beamchain_block_sync:handle_info(continue_validation, S0),
    ?assertEqual([], getdata_calls(Tab)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(in_flight, S1)),
    ?assertEqual([101, 102], beamchain_block_sync:test_get(download_queue, S1)),

    %% A peer at height 101 connects: it gets 101, but NOT 102 (102 > 101).
    PAt101 = new_peer(Tab),
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {peer_connected, PAt101,
                       #{start_height => 101, direction => outbound}}, S1),
    ?assertEqual([{PAt101, [height_hash(101)]}], getdata_calls(Tab)),
    ?assertEqual([102], beamchain_block_sync:test_get(download_queue, S2)).

get_available_peers_prefers_outbound(Tab) ->
    ets:insert(Tab, {header_tip, 101}),
    %% Spawn inbound peers first so their Pids sort ahead of POut in standard
    %% Erlang term/map order.
    Inbounds = [new_peer(Tab) || _ <- lists:seq(1, 6)],
    POut = new_peer(Tab),
    PeersMap = maps:put(
        POut, #{start_height => 100, best_height => 101,
                direction => outbound, announced_tip => true},
        maps:from_list([{P, #{start_height => 101, direction => inbound}}
                        || P <- Inbounds])),
    StatsMap = maps:from_list([{P, 0} || P <- [POut | Inbounds]]),

    S0 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 101,
        download_queue   => [101],
        in_flight        => #{},
        hash_to_height   => #{},
        downloaded       => #{},
        peers            => PeersMap,
        peer_stats       => StatsMap
    }),

    {module, _} = code:ensure_loaded(beamchain_block_sync),
    case erlang:function_exported(beamchain_block_sync, get_available_peers, 1) of
        true ->
            Avail = apply(beamchain_block_sync, get_available_peers, [S0]),
            ?assertEqual(POut, hd(Avail));
        false ->
            ok
    end,

    {noreply, _S1} = beamchain_block_sync:handle_info(continue_validation, S0),
    ?assertEqual([{POut, [height_hash(101)]}], getdata_calls(Tab)).

%%% ===================================================================
%%% (c) Stale downloaded keys < next_to_validate pruned
%%% ===================================================================

stale_downloaded_entries_pruned_and_unstick(Tab) ->
    %% Mirrors live mainnet `watchdog — stuck at 978960, downloaded=2
    %% in_flight=0 ticks=1`: heights 99 and 100 are already connected (tip=100,
    %% next_to_validate=101), yet stale entries at 99 and 100 sit in downloaded.
    P1 = new_peer(Tab),
    S0 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 100,
        download_queue   => [],
        in_flight        => #{},
        hash_to_height   => #{},
        downloaded       => #{99 => mk_block(99), 100 => mk_block(100)},
        peers            => #{P1 => #{start_height => 100,
                                      direction => outbound}},
        peer_stats       => #{P1 => 0}
    }),
    ?assertEqual(2, maps:size(beamchain_block_sync:test_get(downloaded, S0))),

    {noreply, S1} = beamchain_block_sync:handle_info(stall_check, S0),
    ?assertEqual(#{}, beamchain_block_sync:test_get(downloaded, S1)),
    ?assertEqual(0, beamchain_block_sync:test_get(downloaded_bytes, S1)),
    ?assertEqual(0, beamchain_block_sync:test_get(stuck_ticks, S1)),
    ?assertEqual(complete, beamchain_block_sync:test_get(status, S1)),

    %% Also ensure admit_downloaded refuses heights < next_to_validate.
    S2 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 105,
        download_queue   => [101],
        downloaded       => #{}
    }),
    S3 = beamchain_block_sync:admit_downloaded(S2, 100, mk_block(100)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(downloaded, S3)).

unsolicited_cmpctblock_wrong_hash_at_queued_height(Tab) ->
    %% Header chain has height_hash(101) and height_hash(102); 101 and 102 are
    %% queued and not in flight. An unsolicited partial cmpctblock arrives with
    %% a different hash at height 101 (parent = tip 100) and another beyond
    %% target_height at 103 (parent = indexed 102). Neither may register,
    %% dequeue 101, or raise target_height; a subsequent invalid or valid body
    %% for the fork hash neither connects nor sets status = idle; and the queue
    %% continues to request the header-chain hash at 101.
    ets:insert(Tab, {header_tip, 102}),
    ok = meck:expect(beamchain_compact_block, try_reconstruct,
                     fun(_, _) -> {partial, ps} end),
    ok = meck:expect(beamchain_chainstate, invalid_block_found,
                     fun(_) -> ok end),
    ok = meck:expect(beamchain_header_sync, invalid_block_found,
                     fun(_, _, _) -> ok end),

    ForkHash101 = <<16#bad101:256>>,
    ForkHeader101 = (mk_header(101))#block_header{merkle_root = ForkHash101},
    ForkCmpct101 = #{header => ForkHeader101, nonce => 0,
                     short_ids => [<<1:48>>], prefilled_txns => []},
    InvalidForkBlock101 = #block{header = ForkHeader101, transactions = []},
    ValidForkBlock101 = #block{header = ForkHeader101,
                               transactions = [#transaction{}]},

    ForkHash103 = <<16#bad103:256>>,
    ForkHeader103 = (mk_header(103))#block_header{merkle_root = ForkHash103},
    ForkCmpct103 = #{header => ForkHeader103, nonce => 0,
                     short_ids => [<<1:48>>], prefilled_txns => []},

    ok = meck:expect(beamchain_validation, check_block,
        fun(#block{header = #block_header{merkle_root = MR},
                   transactions = []}, _) when MR =:= ForkHash101 ->
                {error, no_transactions};
           (_, _) ->
                ok
        end),

    P1 = new_peer(Tab),
    S0 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 102,
        download_queue   => [101, 102],
        in_flight        => #{},
        hash_to_height   => #{},
        downloaded       => #{},
        peers            => #{P1 => #{start_height => 102,
                                      direction => outbound}},
        peer_stats       => #{P1 => 0}
    }),

    {noreply, S1} = beamchain_block_sync:handle_cast(
                      {cmpctblock, P1, ForkCmpct101}, S0),
    {noreply, S1b} = beamchain_block_sync:handle_cast(
                       {cmpctblock, P1, ForkCmpct103}, S1),

    %% Delivering a consensus-invalid body for ForkHash101 must neither connect
    %% nor trigger invalid_block_found (which would set status = idle and clear
    %% download_queue).
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {block, P1, InvalidForkBlock101}, S1b),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, S2)),
    ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),
    ?assertNot(meck:called(beamchain_chainstate, invalid_block_found, '_')),

    %% A valid-looking fork body for ForkHash101 must not connect either.
    {noreply, S3} = beamchain_block_sync:handle_cast(
                      {block, P1, ValidForkBlock101}, S2),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, S3)),
    ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),

    %% Queue, in_flight, hash_to_height, target_height and getdata stay clean.
    ?assertEqual([101, 102], beamchain_block_sync:test_get(download_queue, S3)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(in_flight, S3)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(hash_to_height, S3)),
    ?assertEqual(102, beamchain_block_sync:test_get(target_height, S3)),
    ?assertEqual([], getdata_calls(Tab)),

    %% Filling the pipeline requests the header-chain hashes [101, 102] and
    %% connects them cleanly to completion.
    {noreply, S4} = beamchain_block_sync:handle_info(continue_validation, S3),
    ?assertEqual([{P1, [height_hash(101), height_hash(102)]}],
                 getdata_calls(Tab)),
    {noreply, S5} = beamchain_block_sync:handle_cast(
                      {block, P1, mk_block(101)}, S4),
    {noreply, S6} = beamchain_block_sync:handle_cast(
                      {block, P1, mk_block(102)}, S5),
    ?assertMatch([{tip, {_, 102}}], ets:lookup(Tab, tip)),
    ?assertEqual(complete, beamchain_block_sync:test_get(status, S6)).

%%% ===================================================================
%%% Helpers
%%% ===================================================================

new_peer(Tab) ->
    P = spawn(fun() -> receive stop -> ok end end),
    ets:insert(Tab, {spawned_peer, P}),
    P.

height_hash(H) -> <<H:256>>.

mk_header(H) ->
    #block_header{
        version     = 1,
        prev_hash   = height_hash(H - 1),
        merkle_root = height_hash(H),
        timestamp   = 1296688602 + H,
        bits        = 16#207fffff,
        nonce       = 0
    }.

mk_block(H) ->
    #block{header = mk_header(H), transactions = []}.

cmpct_msg(H) ->
    #{header => mk_header(H), nonce => 0, short_ids => [<<1:48>>],
      prefilled_txns => []}.

getdata_calls(Tab) ->
    Calls = [{Seq, Peer, Hashes}
             || {{getdata, Seq}, Peer, Hashes} <- ets:tab2list(Tab)],
    [{Peer, Hashes} || {_Seq, Peer, Hashes} <- lists:keysort(1, Calls)].

flush_mailbox() ->
    receive _ -> flush_mailbox() after 0 -> ok end.
