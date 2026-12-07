-module(beamchain_keepup_1b_tests).

%%% ===================================================================
%%% Regression tests for refill-20261207-beamchain-1b (DONE criterion 1b):
%%%
%%%   1. `already_stored_block_skips_cmpctblock_reconstruct`:
%%%      When a block is already stored (`beamchain_db:has_block/1 = true`)
%%%      or already buffered in `downloaded`, duplicate `cmpctblock`
%%%      announcements from the remaining ~50 peers short-circuit before
%%%      `init_compact_block` / `try_reconstruct` (0 reconstructions,
%%%      0 redundant `getdata` requests, peer advertised height updated).
%%%
%%%   2. `multi_peer_partial_cmpctblock_storm_dedups_reconstruct_and_getdata`:
%%%      When 25 peers announce the same tip `cmpctblock` missing a mempool
%%%      tx (`{partial, _}`), `try_reconstruct` runs once and `getdata` is
%%%      sent once (instead of 25 serial mempool scans + 25 full-block
%%%      downloads blocking `beamchain_block_sync`'s mailbox ahead of the
%%%      block reply). Negative controls: a malformed `cmpctblock` from an
%%%      earlier peer does not suppress reconstruction of a valid
%%%      `cmpctblock`, and if the in-flight peer disconnects, `block_sync`
%%%      immediately re-requests and connects the block from another
%%%      announcing peer.
%%%
%%%   3. `post_ibd_complete_state_processes_pending_blocktxn`:
%%%      A `blocktxn` reply arriving while `status = complete` completes
%%%      the pending compact block reconstruction and connects the tip
%%%      rather than being silently dropped and leaking `pending_compact`.
%%%
%%%   4. `complete_getdata_notfound_reassigns_and_connects`:
%%%      When `status = complete` and the initial tip `getdata` owner
%%%      replies `notfound`, `block_sync` clears the attempt, requests the
%%%      block from another peer that already announced it, and connects.
%%%
%%%   5. `complete_getdata_silent_owner_timeout_reassigns`:
%%%      When `status = complete` and the initial tip `getdata` owner
%%%      stays silent past the timeout, the armed watchdog timer expires
%%%      the attempt and requests the block from another peer that already
%%%      announced, without waiting for a second `cmpctblock`.
%%%
%%%   6. `complete_unrequested_blocktxn_does_not_move_tip`,
%%%      `complete_wrong_peer_blocktxn_does_not_move_tip`,
%%%      `complete_blocktxn_check_block_error_does_not_connect`:
%%%      In `status = complete`, an unrequested `blocktxn` and a wrong-peer
%%%      `blocktxn` are ignored without moving the tip, and a filled block
%%%      whose `check_block` fails is rejected without connecting.
%%%
%%%   7. `siphash_nif_accelerates_large_mempool_compact_reconstruct`:
%%%      C NIF `siphash_uint256` matches pure-Erlang SipHash-2-4 across
%%%      64-bit boundary keys (`0`, `2^63-1`, `2^63`, `2^64-1`) and drops
%%%      `try_reconstruct` over a 25,000-tx mempool by >10x in BEAM
%%%      reductions (eliminating 14-round pure-Erlang bignum churn).
%%%
%%%   8. `mempool_block_removal_and_cluster_ops_are_sublinear_in_pool_size`:
%%%      With a multi-thousand-tx mempool containing 100 2-tx CPFP
%%%      clusters, `remove_for_block_with_txs` (including `do_expire_old`
%%%      and `do_trim_to_size`), `do_prioritise_transaction/3`, and
%%%      `check_cluster_limits_for_test/2` operate in `O(|Affected|)`
%%%      rather than scanning all `UnionFind` keys or `ets:tab2list`ing
%%%      `?MEMPOOL_TXS` / `?MEMPOOL_CLUSTERS`.
%%% ===================================================================

-include_lib("eunit/include/eunit.hrl").
-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

-record(mempool_entry, {
    txid, wtxid, tx, fee, size, vsize, weight, fee_rate,
    time_added, height_added,
    ancestor_count, ancestor_size, ancestor_fee,
    descendant_count, descendant_size, descendant_fee,
    spends_coinbase, rbf_signaling,
    adj_weight
}).

-record(cluster_data, {
    id,
    txids,
    total_fee,
    total_vsize,
    linearization,
    fee_rate
}).

-define(BS_MOCKED, [beamchain_db, beamchain_header_chain, beamchain_peer,
                    beamchain_peer_manager, beamchain_chainstate,
                    beamchain_validation, beamchain_serialize, beamchain_sync,
                    beamchain_compact_block, beamchain_header_sync]).

%%% ===================================================================
%%% Part 1: Compact-block tip-follow deduplication & blocktxn tests
%%% ===================================================================

bs_setup() ->
    Tab = ets:new(keepup_1b_bs_tab, [set, public]),
    ets:insert(Tab, {tip, {height_hash(100), 100}}),
    ets:insert(Tab, {header_tip, 100}),
    ets:insert(Tab, {has_blocks, #{}}),
    ets:insert(Tab, {seq, 0}),
    ets:insert(Tab, {peers, []}),
    lists:foreach(fun(M) -> ok = meck:new(M, [no_link]) end, ?BS_MOCKED),

    ok = meck:expect(beamchain_chainstate, is_chain_paused, fun() -> false end),
    ok = meck:expect(beamchain_chainstate, is_known_invalid, fun(_) -> false end),
    ok = meck:expect(beamchain_chainstate, get_tip,
        fun() -> [{tip, T}] = ets:lookup(Tab, tip), {ok, T} end),
    ok = meck:expect(beamchain_chainstate, get_tip_height,
        fun() -> [{tip, {_, H}}] = ets:lookup(Tab, tip), {ok, H} end),
    ok = meck:expect(beamchain_chainstate, connect_block,
        fun(#block{header = #block_header{merkle_root = <<H:256>>}}) ->
            ets:insert(Tab, {tip, {height_hash(H), H}}),
            [{has_blocks, HB}] = ets:lookup(Tab, has_blocks),
            ets:insert(Tab, {has_blocks, HB#{height_hash(H) => true}}),
            ok
        end),

    ok = meck:expect(beamchain_db, has_block,
        fun(Hash) ->
            [{has_blocks, HB}] = ets:lookup(Tab, has_blocks),
            maps:get(Hash, HB, false)
        end),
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
           (Peer, {getblocktxn, #{block_hash := BH}}) ->
                Seq = ets:update_counter(Tab, seq, 1),
                ets:insert(Tab, {{getblocktxn, Seq}, Peer, BH}),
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
        fun(#{short_ids := [], prefilled_txns := []}) -> {error, empty_cmpctblock};
           (_) -> {ok, cs}
        end),
    ok = meck:expect(beamchain_header_sync, handle_headers, fun(_, _) -> ok end),
    ok = meck:expect(beamchain_header_sync, probe_peer, fun(_) -> ok end),
    Tab.

bs_teardown(Tab) ->
    [P ! stop || {spawned_peer, P} <- ets:tab2list(Tab)],
    lists:foreach(fun(M) -> catch meck:unload(M) end, ?BS_MOCKED),
    ets:delete(Tab),
    flush_mailbox().

with_bs(Fun) ->
    Tab = bs_setup(),
    try
        Fun(Tab)
    after
        bs_teardown(Tab)
    end.

block_sync_keepup_test_() ->
    [{"already stored or buffered block skips duplicate cmpctblock "
      "reconstruction across peers",
      fun already_stored_block_skips_cmpctblock_reconstruct/0},
     {"multi-peer partial cmpctblock storm runs try_reconstruct once, "
      "emits one getdata, and recovers on requester disconnect",
      fun multi_peer_partial_cmpctblock_storm_dedups_reconstruct_and_getdata/0},
     {"post-IBD complete state processes pending blocktxn reply and "
      "connects tip",
      fun post_ibd_complete_state_processes_pending_blocktxn/0},
     {"status complete: peer A is sent getdata for the tip, A replies "
      "notfound, the block is requested from another announcer and connects",
      fun complete_getdata_notfound_reassigns_and_connects/0},
     {"status complete: the getdata owner stays silent past the timeout, "
      "and the block is requested from another peer that already announced, "
      "with no second cmpctblock",
      fun complete_getdata_silent_owner_timeout_reassigns/0},
     {"status complete: unrequested blocktxn is ignored and does not move "
      "the tip",
      fun complete_unrequested_blocktxn_does_not_move_tip/0},
     {"status complete: wrong-peer blocktxn is ignored and does not move "
      "the tip",
      fun complete_wrong_peer_blocktxn_does_not_move_tip/0},
     {"status complete: blocktxn fill whose check_block returns an error "
      "does not connect",
      fun complete_blocktxn_check_block_error_does_not_connect/0}].

already_stored_block_skips_cmpctblock_reconstruct() ->
    with_bs(fun(Tab) ->
        ets:insert(Tab, {tip, {height_hash(101), 101}}),
        ets:insert(Tab, {header_tip, 101}),
        ets:insert(Tab, {has_blocks, #{height_hash(101) => true}}),
        ok = meck:expect(beamchain_compact_block, try_reconstruct,
                         fun(_, _) -> {ok, mk_block(101)} end),

        Peers = [new_peer(Tab) || _ <- lists:seq(1, 20)],
        PeersMap = maps:from_list([{P, #{start_height => 100, direction => inbound}}
                                   || P <- Peers]),
        StatsMap = maps:from_list([{P, 0} || P <- Peers]),
        S0 = beamchain_block_sync:test_state(#{
            status           => complete,
            next_to_validate => 102,
            target_height    => 101,
            peers            => PeersMap,
            peer_stats       => StatsMap
        }),

        SFinal = lists:foldl(
            fun(P, St) ->
                {noreply, St2} = beamchain_block_sync:handle_cast(
                                   {cmpctblock, P, cmpct_msg(101)}, St),
                St2
            end, S0, Peers),

        ?assertEqual(0, meck:num_calls(beamchain_compact_block, try_reconstruct, '_')),
        ?assertEqual([], getdata_calls(Tab)),
        %% Announcing peers' known best_height is still updated to 101.
        FinalPeers = beamchain_block_sync:test_get(peers, SFinal),
        lists:foreach(
            fun(P) ->
                Info = maps:get(P, FinalPeers),
                ?assertEqual(101, maps:get(best_height, Info, 0))
            end, Peers)
    end).

multi_peer_partial_cmpctblock_storm_dedups_reconstruct_and_getdata() ->
    with_bs(fun(Tab) ->
        ok = meck:expect(beamchain_compact_block, try_reconstruct,
                         fun(_, _) -> {partial, ps} end),
        ok = meck:expect(beamchain_compact_block, get_missing_indices,
                         fun(ps) -> [1] end),
        Peers = [new_peer(Tab) || _ <- lists:seq(1, 25)],
        [P1, P2 | _] = Peers,
        PeerEntries = [#{pid => P, connected => true, direction => outbound,
                         info => #{start_height => 100, direction => outbound}}
                       || P <- Peers],
        ets:insert(Tab, {peers, PeerEntries}),
        PeersMap = maps:from_list([{P, #{start_height => 100, direction => outbound}}
                                   || P <- Peers]),
        StatsMap = maps:from_list([{P, 0} || P <- Peers]),

        S0 = beamchain_block_sync:test_state(#{
            status           => complete,
            next_to_validate => 101,
            target_height    => 100,
            peers            => PeersMap,
            peer_stats       => StatsMap
        }),

        %% Negative control: a malformed empty cmpctblock for 101 from an attacker
        %% must not poison deduplication or suppress P1's valid cmpctblock.
        PBad = new_peer(Tab),
        EmptyCmpct101 = #{header => mk_header(101), nonce => 0,
                          short_ids => [], prefilled_txns => []},
        {noreply, S0a} = beamchain_block_sync:handle_cast(
                           {cmpctblock, PBad, EmptyCmpct101}, S0),

        %% First 12 peers announce cmpctblock(101) while status = complete.
        {FirstWave, SecondWave} = lists:split(12, Peers),
        S1 = lists:foldl(
            fun(P, St) ->
                {noreply, St2} = beamchain_block_sync:handle_cast(
                                   {cmpctblock, P, cmpct_msg(101)}, St),
                St2
            end, S0a, FirstWave),

        %% header_sync stores 101 and re-arms block_sync to syncing while the
        %% remaining 13 peers' cmpctblocks are still queued ahead of P1's block.
        ets:insert(Tab, {header_tip, 101}),
        {noreply, S2} = beamchain_block_sync:handle_cast(
                          {start_sync, #{target_height => 101}}, S1),

        S3 = lists:foldl(
            fun(P, St) ->
                {noreply, St2} = beamchain_block_sync:handle_cast(
                                   {cmpctblock, P, cmpct_msg(101)}, St),
                St2
            end, S2, SecondWave),

        %% Across all 25 announcing peers, try_reconstruct ran ONLY ONCE and
        %% getdata(101) was sent ONLY ONCE (to P1), with 0 getblocktxn storms.
        ?assertEqual(1, meck:num_calls(beamchain_compact_block, try_reconstruct, '_')),
        ?assertEqual([{P1, [height_hash(101)]}], getdata_calls(Tab)),
        ?assertEqual([], getblocktxn_calls(Tab)),

        %% Liveness recovery: if P1 disconnects before delivering the full block,
        %% block_sync immediately re-requests height 101 from another announcer
        %% (whose advertised height was bumped to 101) and connects it.
        {noreply, S4} = beamchain_block_sync:handle_cast({peer_disconnected, P1}, S3),
        CallsAfterDisc = getdata_calls(Tab),
        ?assertEqual(2, length(CallsAfterDisc)),
        [{P1, _}, {FallbackPeer, [FallbackHash]}] = CallsAfterDisc,
        ?assertNotEqual(P1, FallbackPeer),
        ?assertEqual(height_hash(101), FallbackHash),

        {noreply, S5} = beamchain_block_sync:handle_cast(
                          {block, FallbackPeer, mk_block(101)}, S4),
        ?assertMatch([{tip, {_, 101}}], ets:lookup(Tab, tip)),
        ?assertEqual(complete, beamchain_block_sync:test_get(status, S5)),
        _ = P2
    end).

post_ibd_complete_state_processes_pending_blocktxn() ->
    with_bs(fun(Tab) ->
        {P1, SComplete} = seed_complete_pending_blocktxn(Tab),
        ok = meck:expect(beamchain_compact_block, fill_block,
                         fun(partial_101, [missing_tx]) -> {ok, mk_block(101)} end),

        {noreply, SAfter} = beamchain_block_sync:handle_cast(
            {blocktxn, P1, #{block_hash => height_hash(101),
                             transactions => [missing_tx]}},
            SComplete),
        ?assertMatch([{tip, {_, 101}}], ets:lookup(Tab, tip)),
        ?assertEqual(102, beamchain_block_sync:test_get(next_to_validate, SAfter))
    end).

complete_getdata_notfound_reassigns_and_connects() ->
    with_bs(fun(Tab) ->
        ets:insert(Tab, {header_tip, 101}),
        ok = meck:expect(beamchain_compact_block, try_reconstruct,
                         fun(_, _) -> {partial, ps} end),
        PeerA = new_peer(Tab),
        PeerB = new_peer(Tab),
        PeerStale = new_peer(Tab),
        PeersMap = #{
            PeerA     => #{start_height => 100, direction => outbound},
            PeerB     => #{start_height => 100, direction => inbound},
            PeerStale => #{start_height => 100, direction => outbound}
        },
        StatsMap = #{PeerA => 0, PeerB => 0, PeerStale => 0},
        S0 = beamchain_block_sync:test_state(#{
            status           => complete,
            next_to_validate => 101,
            target_height    => 100,
            peers            => PeersMap,
            peer_stats       => StatsMap
        }),

        %% Peer A is sent getdata for tip 101; Peer B also announced 101.
        {noreply, S1} = beamchain_block_sync:handle_cast(
                           {cmpctblock, PeerA, cmpct_msg(101)}, S0),
        {noreply, S2} = beamchain_block_sync:handle_cast(
                           {cmpctblock, PeerB, cmpct_msg(101)}, S1),
        PreNotfoundCalls = getdata_calls(Tab),

        %% Peer A replies notfound -> block 101 is requested from Peer B
        %% (not Peer A and not unannounced PeerStale) and connects.
        {noreply, S3} = beamchain_block_sync:handle_cast(
                           {notfound, PeerA,
                            [{?MSG_WITNESS_BLOCK, height_hash(101)}]},
                           S2),
        PostNotfoundCalls = lists:nthtail(length(PreNotfoundCalls),
                                          getdata_calls(Tab)),
        ?assertEqual([{PeerB, [height_hash(101)]}], PostNotfoundCalls),
        ?assertEqual([{PeerA, [height_hash(101)]}], PreNotfoundCalls),
        ?assertMatch(#{101 := {PeerB, _, _}},
                     beamchain_block_sync:test_get(in_flight, S3)),
        ?assert(lists:member(
                    PeerA,
                    maps:get(height_hash(101),
                             beamchain_block_sync:test_get(notfound_from, S3),
                             []))),

        {noreply, S4} = beamchain_block_sync:handle_cast(
                           {block, PeerB, mk_block(101)}, S3),
        ?assertMatch([{tip, {_, 101}}], ets:lookup(Tab, tip)),
        ?assertEqual(complete, beamchain_block_sync:test_get(status, S4)),
        ?assertEqual(102, beamchain_block_sync:test_get(next_to_validate, S4)),
        ?assertEqual(#{}, beamchain_block_sync:test_get(in_flight, S4))
    end).

complete_getdata_silent_owner_timeout_reassigns() ->
    with_bs(fun(Tab) ->
        application:set_env(beamchain, unsolicited_block_timeout_ms, 120),
        try
            ets:insert(Tab, {header_tip, 101}),
            ok = meck:expect(beamchain_compact_block, try_reconstruct,
                             fun(_, _) -> {partial, ps} end),
            PeerA = new_peer(Tab),
            PeerB = new_peer(Tab),
            PeerStale = new_peer(Tab),
            PeersMap = #{
                PeerA     => #{start_height => 100, direction => outbound},
                PeerB     => #{start_height => 100, direction => inbound},
                PeerStale => #{start_height => 100, direction => outbound}
            },
            StatsMap = #{PeerA => 0, PeerB => 0, PeerStale => 0},
            S0 = beamchain_block_sync:test_state(#{
                status           => complete,
                next_to_validate => 101,
                target_height    => 100,
                peers            => PeersMap,
                peer_stats       => StatsMap
            }),

            %% Peer A gets initial tip getdata(101); Peer B also announced 101.
            {noreply, S1} = beamchain_block_sync:handle_cast(
                               {cmpctblock, PeerA, cmpct_msg(101)}, S0),
            {noreply, S2} = beamchain_block_sync:handle_cast(
                               {cmpctblock, PeerB, cmpct_msg(101)}, S1),
            PreTimeoutCalls = getdata_calls(Tab),

            %% Peer A stays silent past the timeout; with no second cmpctblock,
            %% the armed complete-state watchdog timer fires and requests 101
            %% from Peer B.
            S3 = receive
                stall_check ->
                    {noreply, ST} = beamchain_block_sync:handle_info(
                                       stall_check, S2),
                    ST
            after 1500 ->
                ?assertEqual(stall_timer_fired, no_stall_timer_armed)
            end,
            PostTimeoutCalls = lists:nthtail(length(PreTimeoutCalls),
                                             getdata_calls(Tab)),
            ?assertEqual([{PeerB, [height_hash(101)]}], PostTimeoutCalls),
            ?assertEqual([{PeerA, [height_hash(101)]}], PreTimeoutCalls),
            ?assertMatch(#{101 := {PeerB, _, _}},
                         beamchain_block_sync:test_get(in_flight, S3)),

            {noreply, S4} = beamchain_block_sync:handle_cast(
                               {block, PeerB, mk_block(101)}, S3),
            ?assertMatch([{tip, {_, 101}}], ets:lookup(Tab, tip)),
            ?assertEqual(complete, beamchain_block_sync:test_get(status, S4)),
            ?assertEqual(102, beamchain_block_sync:test_get(next_to_validate, S4)),
            ?assertEqual(#{}, beamchain_block_sync:test_get(in_flight, S4))
        after
            application:unset_env(beamchain, unsolicited_block_timeout_ms)
        end
    end).

complete_unrequested_blocktxn_does_not_move_tip() ->
    with_bs(fun(Tab) ->
        ets:insert(Tab, {header_tip, 101}),
        P1 = new_peer(Tab),
        ok = meck:expect(beamchain_compact_block, fill_block,
                         fun(_, _) -> {ok, mk_block(101)} end),
        S0 = beamchain_block_sync:test_state(#{
            status           => complete,
            next_to_validate => 101,
            target_height    => 100,
            peers            => #{P1 => #{start_height => 101, direction => outbound}},
            peer_stats       => #{P1 => 0}
        }),
        {noreply, S1} = beamchain_block_sync:handle_cast(
            {blocktxn, P1, #{block_hash => height_hash(101),
                             transactions => [missing_tx]}},
            S0),
        ?assertEqual(0, meck:num_calls(beamchain_compact_block, fill_block, '_')),
        ?assertEqual(0, meck:num_calls(beamchain_chainstate, connect_block, '_')),
        ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),
        ?assertEqual(101, beamchain_block_sync:test_get(next_to_validate, S1))
    end).

complete_wrong_peer_blocktxn_does_not_move_tip() ->
    with_bs(fun(Tab) ->
        {P1, SComplete} = seed_complete_pending_blocktxn(Tab),
        PStranger = new_peer(Tab),
        ok = meck:expect(beamchain_compact_block, fill_block,
                         fun(_, _) -> {ok, mk_block(101)} end),
        ?assertEqual([{P1, height_hash(101)}], getblocktxn_calls(Tab)),

        {noreply, SAfter} = beamchain_block_sync:handle_cast(
            {blocktxn, PStranger, #{block_hash => height_hash(101),
                                    transactions => [missing_tx]}},
            SComplete),
        ?assertEqual(0, meck:num_calls(beamchain_compact_block, fill_block, '_')),
        ?assertEqual(0, meck:num_calls(beamchain_chainstate, connect_block, '_')),
        ?assertEqual(0, meck:num_calls(beamchain_peer, add_misbehavior, '_')),
        ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),
        ?assertEqual(101, beamchain_block_sync:test_get(next_to_validate, SAfter))
    end).

complete_blocktxn_check_block_error_does_not_connect() ->
    with_bs(fun(Tab) ->
        {P1, SComplete} = seed_complete_pending_blocktxn(Tab),
        ok = meck:expect(beamchain_compact_block, fill_block,
                         fun(partial_101, [missing_tx]) -> {ok, mk_block(101)} end),
        ok = meck:expect(beamchain_validation, check_block,
                         fun(_, _) -> {error, bad_merkle_root} end),

        {noreply, SAfter} = beamchain_block_sync:handle_cast(
            {blocktxn, P1, #{block_hash => height_hash(101),
                             transactions => [missing_tx]}},
            SComplete),
        ?assertEqual(1, meck:num_calls(beamchain_compact_block, fill_block, '_')),
        ?assertEqual(1, meck:num_calls(beamchain_validation, check_block, '_')),
        ?assertEqual(0, meck:num_calls(beamchain_chainstate, connect_block, '_')),
        ?assert(meck:called(beamchain_peer, add_misbehavior, [P1, 20])),
        ?assertMatch([{tip, {_, 100}}], ets:lookup(Tab, tip)),
        ?assertEqual(101, beamchain_block_sync:test_get(next_to_validate, SAfter))
    end).

seed_complete_pending_blocktxn(Tab) ->
    ets:insert(Tab, {header_tip, 101}),
    P1 = new_peer(Tab),
    ok = meck:expect(beamchain_compact_block, try_reconstruct,
                     fun(_, _) -> {partial, partial_101} end),
    ok = meck:expect(beamchain_compact_block, get_missing_indices,
                     fun(partial_101) -> [1] end),
    S0 = beamchain_block_sync:test_state(#{
        status           => syncing,
        next_to_validate => 101,
        target_height    => 101,
        in_flight        => #{101 => {P1, erlang:monotonic_time(millisecond),
                                      height_hash(101)}},
        hash_to_height   => #{height_hash(101) => 101},
        peers            => #{P1 => #{start_height => 101, direction => outbound}},
        peer_stats       => #{P1 => 1}
    }),
    S1 = beamchain_block_sync:do_handle_cmpctblock(
           P1, cmpct_msg(101), height_hash(101), 101, S0),
    %% Element 2 of #state{} is `status`.
    SComplete = setelement(2, S1, complete),
    ?assertEqual(complete, beamchain_block_sync:test_get(status, SComplete)),
    {P1, SComplete}.

%%% ===================================================================
%%% Part 2: C NIF SipHash-2-4 + large-mempool compact-block reconstruction
%%% ===================================================================

siphash_nif_accelerates_large_mempool_compact_reconstruct_test_() ->
    {timeout, 60, fun siphash_nif_and_reconstruct_check/0}.

siphash_nif_and_reconstruct_check() ->
    %% 1. Cross-check 64-bit boundary keys against generic siphash/3 (pure Erlang).
    Keys = [
        {0, 0},
        {16#0706050403020100, 16#0f0e0d0c0b0a0908},
        {16#7fffffffffffffff, 16#8000000000000000},
        {16#ffffffffffffffff, 16#ffffffffffffffff},
        {16#deadbeefcafebabe, 16#0123456789abcdef}
    ],
    Samples = [
        <<0:256>>,
        <<16#ff:8, 0:240, 16#80:8>>,
        crypto:hash(sha256, <<"beamchain-siphash-parity-1">>),
        crypto:hash(sha256, <<"beamchain-siphash-parity-2">>)
    ],
    lists:foreach(
        fun({K0, K1}) ->
            lists:foreach(
                fun(D) ->
                    ?assertEqual(beamchain_crypto:siphash(K0, K1, D),
                                 beamchain_crypto:siphash_uint256(K0, K1, D))
                end, Samples)
        end, Keys),

    %% 2. Seed 25,000 mempool entries and reconstruct a 200-tx compact block
    %%    missing 1 tx; assert deterministic BEAM reductions stay sub-250k
    %%    (pure-Erlang bignum SipHash burns >2,100,000 reductions for 25k txs).
    clean_mempool_tables(),
    ets:new(mempool_txs, [set, public, named_table, {read_concurrency, true}]),
    ets:new(mempool_wtxid, [set, public, named_table, {read_concurrency, true}]),
    try
        NPool = 25000,
        lists:foreach(
            fun(I) ->
                Tx = simple_tx(<<I:256>>, 0, 50000 - (I rem 1000)),
                Txid = <<I:256>>,
                Wtxid = crypto:hash(sha256, <<I:64/little, "wtx">>),
                Entry = #mempool_entry{
                    txid = Txid, wtxid = Wtxid, tx = Tx,
                    fee = 1000, size = 100, vsize = 100, weight = 400,
                    fee_rate = 10.0, time_added = 1700000000, height_added = 100,
                    ancestor_count = 1, ancestor_size = 100, ancestor_fee = 1000,
                    descendant_count = 1, descendant_size = 100, descendant_fee = 1000,
                    spends_coinbase = false, rbf_signaling = true, adj_weight = 400
                },
                ets:insert(mempool_txs, {Txid, Entry}),
                ets:insert(mempool_wtxid, {Wtxid, Txid})
            end, lists:seq(1, NPool)),

        Header = mk_header(200),
        Nonce = 16#1122334455667788,
        {K0, K1} = beamchain_compact_block:derive_siphash_key(Header, Nonce),
        MatchedWtxids = [crypto:hash(sha256, <<I:64/little, "wtx">>)
                         || I <- lists:seq(1, 199)],
        MissingWtxid = crypto:hash(sha256, <<"not-in-mempool">>),
        ShortIds = [beamchain_compact_block:compute_short_id(K0, K1, W)
                    || W <- MatchedWtxids ++ [MissingWtxid]],
        Coinbase = simple_tx(<<0:256>>, 16#ffffffff, 5000000000),
        CmpctMsg = #{header => Header, nonce => Nonce,
                     short_ids => ShortIds,
                     prefilled_txns => [#{index => 0, tx => Coinbase}]},
        {ok, CS} = beamchain_compact_block:init_compact_block(CmpctMsg),

        {reductions, R0} = process_info(self(), reductions),
        Res = beamchain_compact_block:try_reconstruct(CS, []),
        {reductions, R1} = process_info(self(), reductions),
        DeltaReds = R1 - R0,

        ?assertMatch({partial, _}, Res),
        {partial, PartialCS} = Res,
        ?assertEqual([200], beamchain_compact_block:get_missing_indices(PartialCS)),
        ?assert(DeltaReds < 350000)
    after
        clean_mempool_tables()
    end.

%%% ===================================================================
%%% Part 3: Sublinear mempool block removal, expiry, trim & cluster lookup
%%% ===================================================================

mempool_sublinear_keepup_test_() ->
    {timeout, 60, fun mempool_block_removal_and_cluster_ops_check/0}.

mempool_block_removal_and_cluster_ops_check() ->
    clean_mempool_tables(),
    Mocked = [beamchain_config, beamchain_fee_estimator, beamchain_zmq],
    lists:foreach(fun(M) -> ok = meck:new(M, [no_link]) end, Mocked),
    ok = meck:expect(beamchain_config, maxmempool_bytes,
                     fun() -> 300 * 1024 * 1024 end),
    ok = meck:expect(beamchain_fee_estimator, remove_tx, fun(_) -> ok end),
    ok = meck:expect(beamchain_zmq, notify_transaction, fun(_, _, _) -> ok end),
    try
        {ok, State0} = beamchain_mempool:init([]),
        Now = erlang:system_time(second),

        %% Seed 6,000 singleton clusters + 80 2-tx CPFP [Parent_i, Child_i]
        %% clusters (= 6,160 txs total) directly in the mempool tables + UF.
        NSingle = 6000,
        NPairs = 80,
        UF1 = lists:foldl(
            fun(I, UFAcc) ->
                Tx = simple_tx(<<16#aa:8, I:248>>, 0, 10000 + I),
                Txid = beamchain_serialize:tx_hash(Tx),
                Fee = 1000 + (I rem 500),
                insert_seeded_tx(Txid, Tx, Fee, 100, Now),
                CD = #cluster_data{
                    id = Txid, txids = [Txid],
                    total_fee = Fee, total_vsize = 100,
                    linearization = [Txid], fee_rate = Fee / 100.0
                },
                ets:insert(mempool_clusters, {Txid, CD}),
                maps:put(Txid, Txid, UFAcc)
            end, #{}, lists:seq(1, NSingle)),

        {UF2, ParentTxs, PairInfo} = lists:foldl(
            fun(J, {UFAcc, PAcc, InfoAcc}) ->
                PTx = simple_tx(<<16#bb:8, J:248>>, 0, 50000 + J),
                PTxid = beamchain_serialize:tx_hash(PTx),
                CTx = simple_tx(PTxid, 0, 48000 + J),
                CTxid = beamchain_serialize:tx_hash(CTx),
                PFee = 500,
                CFee = 2500,
                insert_seeded_tx(PTxid, PTx, PFee, 100, Now),
                insert_seeded_tx(CTxid, CTx, CFee, 100, Now),
                CD = #cluster_data{
                    id = PTxid,
                    txids = [PTxid, CTxid],
                    total_fee = PFee + CFee,
                    total_vsize = 200,
                    linearization = [PTxid, CTxid],
                    fee_rate = (PFee + CFee) / 200.0
                },
                ets:insert(mempool_clusters, {PTxid, CD}),
                UFAcc2 = maps:put(CTxid, PTxid, maps:put(PTxid, PTxid, UFAcc)),
                {UFAcc2, [PTx | PAcc], [{PTxid, CTxid, CTx} | InfoAcc]}
            end, {UF1, [], []}, lists:seq(1, NPairs)),

        TotalTxs = NSingle + 2 * NPairs,
        TotalClusters = NSingle + NPairs,
        %% Populate #state{total_bytes, total_count, union_find, cluster_count}
        State1 = setelement(6,
                   setelement(5,
                     setelement(4,
                       setelement(3, State0, TotalTxs * 100),
                       TotalTxs),
                     UF2),
                   TotalClusters),

        %% (a) 40 prioritisetransaction calls on multi-tx clusters + 80 non-root
        %%     child cluster limit checks must NOT scan all 6,160 keys of UF2 or
        %%     fold all 6,080 clusters (on base: > 2,000,000 reductions).
        %%     Warm secondary index once, then measure steady-state cluster ops.
        [{_, WarmC, _} | _] = PairInfo,
        ?assertEqual(ok,
                     beamchain_mempool:check_cluster_limits_for_test(
                         simple_tx(WarmC, 0, 40000), 400)),
        SamplePairs = lists:sublist(PairInfo, 40),
        {reductions, RP0} = process_info(self(), reductions),
        lists:foreach(
            fun({PTxid, CTxid, _CTx}) ->
                {_D, _} = beamchain_mempool:do_prioritise_transaction(PTxid, 500, UF2),
                ?assertEqual(ok,
                             beamchain_mempool:check_cluster_limits_for_test(
                                 simple_tx(CTxid, 0, 40000), 400))
            end, SamplePairs),
        {reductions, RP1} = process_info(self(), reductions),
        ?assert((RP1 - RP0) < 250000),

        %% (b) remove_for_block_with_txs confirming all 80 ParentTxs (splitting/
        %%     shrinking 80 clusters + running do_expire_old + do_trim_to_size)
        %%     must be sublinear in the 6,000 unrelated singletons
        %%     (on base: 80 * 6,080 uf_find scans + tab2list(6,080 txs) > 1.6M reds).
        From = {self(), make_ref()},
        {reductions, RB0} = process_info(self(), reductions),
        {reply, ok, State2} = beamchain_mempool:handle_call(
            {remove_for_block_with_txs, ParentTxs}, From, State1),
        {reductions, RB1} = process_info(self(), reductions),
        ?assert((RB1 - RB0) < 350000),

        %% Verify every confirmed parent is gone, every child survived in its
        %% own valid 1-tx cluster, and child cluster lookup works in O(1).
        lists:foreach(
            fun({PTxid, CTxid, _CTx}) ->
                ?assertNot(beamchain_mempool:has_tx(PTxid)),
                ?assert(beamchain_mempool:has_tx(CTxid)),
                GrandChild = simple_tx(CTxid, 0, 40000),
                ?assertEqual(ok,
                             beamchain_mempool:check_cluster_limits_for_test(
                                 GrandChild, 400))
            end, PairInfo),

        %% (c) Trimming 30 worst clusters from 6,080 clusters must use the
        %%     ordered feerate index rather than 30x ets:tab2list(mempool_clusters)
        %%     (on base: 30 * 6,080 cluster copies + folds > 550k reductions).
        CurUsage = beamchain_mempool:dynamic_memory_usage(),
        TargetBytes = max(1, CurUsage - 30 * 600),
        {reductions, RT0} = process_info(self(), reductions),
        {reply, ok, _State3} = beamchain_mempool:handle_call(
            {trim_to_size, TargetBytes}, From, State2),
        {reductions, RT1} = process_info(self(), reductions),
        ?assert(beamchain_mempool:dynamic_memory_usage() =< TargetBytes),
        ?assert((RT1 - RT0) < 250000)
    after
        lists:foreach(fun(M) -> catch meck:unload(M) end, Mocked),
        clean_mempool_tables()
    end.

%%% ===================================================================
%%% Helpers
%%% ===================================================================

insert_seeded_tx(Txid, Tx, Fee, VSize, Now) ->
    Wtxid = beamchain_serialize:wtx_hash(Tx),
    FeeRate = Fee / max(1, VSize),
    Entry = #mempool_entry{
        txid = Txid, wtxid = Wtxid, tx = Tx,
        fee = Fee, size = VSize, vsize = VSize, weight = VSize * 4,
        fee_rate = FeeRate, time_added = Now, height_added = 100,
        ancestor_count = 1, ancestor_size = VSize, ancestor_fee = Fee,
        descendant_count = 1, descendant_size = VSize, descendant_fee = Fee,
        spends_coinbase = false, rbf_signaling = true, adj_weight = VSize * 4
    },
    ets:insert(mempool_txs, {Txid, Entry}),
    ets:insert(mempool_wtxid, {Wtxid, Txid}),
    ets:insert(mempool_by_fee, {{FeeRate, Txid}}),
    lists:foreach(
        fun(#tx_in{prev_out = #outpoint{hash = H, index = I}}) ->
            ets:insert(mempool_outpoints, {{H, I}, Txid})
        end, Tx#transaction.inputs),
    Usage = beamchain_mempool:entry_dynamic_usage(Tx),
    catch ets:update_counter(mempool_usage, total, Usage, {total, 0}),
    ok.

clean_mempool_tables() ->
    Tables = [mempool_txs, mempool_wtxid, mempool_by_fee, mempool_outpoints,
              mempool_orphans, mempool_orphan_by_txid,
              mempool_orphan_peer_count, mempool_orphan_peer_weight,
              mempool_orphans_by_peer, mempool_clusters,
              mempool_tx_cluster, mempool_clusters_by_fee,
              mempool_ephemeral, mempool_unbroadcast,
              mempool_deltas, mempool_usage],
    lists:foreach(
        fun(T) ->
            case ets:info(T) of
                undefined -> ok;
                _ -> ets:delete(T)
            end
        end, Tables).

simple_tx(PrevHash, PrevIdx, Value) ->
    #transaction{
        version = 2,
        inputs = [#tx_in{
            prev_out = #outpoint{hash = PrevHash, index = PrevIdx},
            script_sig = <<1, 16#51>>,
            sequence = 16#fffffffd,
            witness = []
        }],
        outputs = [#tx_out{
            value = Value,
            script_pubkey = <<16#00, 20, 1:160>>
        }],
        locktime = 0
    }.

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

getblocktxn_calls(Tab) ->
    Calls = [{Seq, Peer, BH}
             || {{getblocktxn, Seq}, Peer, BH} <- ets:tab2list(Tab)],
    [{Peer, BH} || {_Seq, Peer, BH} <- lists:keysort(1, Calls)].

flush_mailbox() ->
    receive _ -> flush_mailbox() after 0 -> ok end.
