-module(beamchain_mutated_block_sync_tests).

%%% ===================================================================
%%% Regression tests for Criterion 6 MAL (fix-beamchain-mal-mutated-body):
%%%
%%% When a peer delivers a solicited block that fails with a BLOCK_MUTATED
%%% reason (e.g. witness-stripped `bad_witness_nonce_size` or
%%% `{check_block_failed, bad_merkle_root}`), block_sync must:
%%%   1. NOT mark the header hash invalid (Core Chainstate::InvalidBlockFound
%%%      skips BLOCK_MUTATED because another peer's body/witness for the
%%%      same header hash may be valid);
%%%   2. Punish the delivering peer (`beamchain_peer_manager:misbehaving/3`
%%%      with score 100, matching Core MaybePunishNodeForBlock);
%%%   3. Synchronously evict the peer from `peers`/`peer_stats`, record it in
%%%      `notfound_from` for `Hash` (so exempt manual/noban peers are not
%%%      re-asked either), and re-queue both its in-flight heights and any
%%%      unvalidated `downloaded` blocks above `NextH` back into
%%%      `download_queue` with `NextH` at the front;
%%%   4. Keep `status = syncing` without incrementing `validation_failures`
%%%      even across > MAX_VALIDATION_RETRIES distinct bad peers, and
%%%      connect through to `Target` once an honest peer delivers `NextH..`;
%%%   5. Reset `validation_failures = #{}` when `start_sync` starts from
%%%      `status = idle`.
%%% ===================================================================

-include_lib("eunit/include/eunit.hrl").
-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

-define(MOCKS, [beamchain_config, beamchain_db, beamchain_header_chain,
                beamchain_chainstate, beamchain_validation, beamchain_peer,
                beamchain_peer_manager, beamchain_sync,
                beamchain_header_sync]).
-define(TAB, beamchain_mutated_bs_tab).

%%% ===================================================================
%%% 1. Pure allow-list predicate tests
%%% ===================================================================

is_block_mutated_allowlist_test() ->
    {module, _} = code:ensure_loaded(beamchain_block_sync),
    ?assert(erlang:function_exported(beamchain_block_sync, is_block_mutated, 1)),
    IsMut = fun(R) -> beamchain_block_sync:is_block_mutated(R) end,
    MutatedTokens = [
        bad_merkle_root,
        mutated_merkle,
        dup_txid,
        bad_witness_commitment,
        bad_witness_nonce,
        bad_witness_nonce_size,
        unexpected_witness,
        missing_witness_commitment,
        {block_mutated, witness}
    ],
    lists:foreach(fun(Tok) ->
        ?assertEqual({Tok, true}, {Tok, IsMut(Tok)}),
        ?assertEqual({{check_block_failed, Tok}, true},
                     {{check_block_failed, Tok}, IsMut({check_block_failed, Tok})}),
        ?assertEqual(100, beamchain_block_sync:unsolicited_connect_penalty(Tok))
    end, MutatedTokens),

    %% Header/checkpoint penalties stay in unsolicited_connect_penalty/1,
    %% NOT in solicited re-requestable body mutations.
    lists:foreach(fun(HdrTok) ->
        ?assertEqual({HdrTok, false}, {HdrTok, IsMut(HdrTok)}),
        ?assertEqual(100, beamchain_block_sync:unsolicited_connect_penalty(HdrTok))
    end, [{bad_version, 1},
          {check_block_failed, {bad_version, 1}},
          checkpoint_mismatch,
          {check_block_failed, checkpoint_mismatch}]),

    %% Consensus verdicts and local faults are NOT block_mutated.
    lists:foreach(fun(Other) ->
        ?assertEqual({Other, false}, {Other, IsMut(Other)})
    end, [bad_cb_amount,
          {script_verify_failed, 0},
          {check_block_failed, bad_blk_length},
          {exit_during_connect, timeout},
          {internal_error, eio},
          bad_prevblk,
          time_too_new]).

%%% ===================================================================
%%% Fixture shared by inline + async block_sync tests
%%% ===================================================================

setup() ->
    catch ets:delete(?TAB),
    ets:new(?TAB, [named_table, public, set]),
    ets:insert(?TAB, {seq, 0}),
    ets:insert(?TAB, {tip, {height_hash(4), 4}}),
    ets:insert(?TAB, {header_tip, 8}),
    ets:insert(?TAB, {peers, []}),
    lists:foreach(fun(M) -> ok = meck:new(M, [no_link]) end, ?MOCKS),
    ok = meck:expect(beamchain_config, network, fun() -> regtest end),
    ok = meck:expect(beamchain_db, get_block_index_by_hash,
                     fun(_) -> not_found end),
    ok = meck:expect(beamchain_db, has_block, fun(_) -> false end),
    ok = meck:expect(beamchain_db, get_header_tip,
        fun() ->
            [{header_tip, HT}] = ets:lookup(?TAB, header_tip),
            {ok, #{height => HT, hash => height_hash(HT)}}
        end),
    ok = meck:expect(beamchain_db, get_block_index,
        fun(H) ->
            [{header_tip, HT}] = ets:lookup(?TAB, header_tip),
            case H =< HT of
                true -> {ok, #{hash => height_hash(H), header => mk_header(H, honest),
                               chainwork => H, n_tx => 1}};
                false -> not_found
            end
        end),
    ok = meck:expect(beamchain_db, get_block, fun(_) -> not_found end),
    ok = meck:expect(beamchain_header_chain, hash_at,
        fun(H) ->
            [{header_tip, HT}] = ets:lookup(?TAB, header_tip),
            case H >= 0 andalso H =< HT of
                true -> {ok, height_hash(H)};
                false -> not_found
            end
        end),
    ok = meck:expect(beamchain_chainstate, is_chain_paused, fun() -> false end),
    ok = meck:expect(beamchain_chainstate, is_known_invalid, fun(_) -> false end),
    ok = meck:expect(beamchain_chainstate, get_tip,
        fun() -> [{tip, T}] = ets:lookup(?TAB, tip), {ok, T} end),
    ok = meck:expect(beamchain_chainstate, get_tip_height,
        fun() -> [{tip, {_, H}}] = ets:lookup(?TAB, tip), {ok, H} end),
    ok = meck:expect(beamchain_chainstate, connect_block, fun mock_connect/1),
    ok = meck:expect(beamchain_chainstate, submit_block,
                     fun(_) -> {error, unexpected_submit} end),
    ok = meck:expect(beamchain_chainstate, invalid_block_found,
                     fun(_) -> ok end),
    ok = meck:expect(beamchain_validation, check_block, fun mock_check_block/2),
    ok = meck:expect(beamchain_peer, send_message,
        fun(P, {getdata, #{items := Items}}) ->
                ets:insert(?TAB, {{getdata, next_seq()}, P,
                                  [Hash || #{hash := Hash} <- Items]}),
                ok;
           (_, _) -> ok
        end),
    ok = meck:expect(beamchain_peer, add_misbehavior, fun(_, _) -> ok end),
    ok = meck:expect(beamchain_peer, disconnect, fun(_) -> ok end),
    ok = meck:expect(beamchain_peer_manager, get_peers,
        fun() ->
            [{peers, Ps}] = ets:lookup(?TAB, peers),
            [#{pid => P, connected => true, info => #{}} || P <- Ps]
        end),
    ok = meck:expect(beamchain_peer_manager, misbehaving,
                     fun(_, _, _) -> ok end),
    ok = meck:expect(beamchain_sync, notify_blocks_complete, fun(_) -> ok end),
    ok = meck:expect(beamchain_header_sync, invalid_block_found,
                     fun(_, _, _) -> ok end),
    ok.

teardown(_) ->
    stop_block_sync(),
    application:unset_env(beamchain, block_sync_async_validate),
    [P ! stop || {spawned_peer, P} <- ets:tab2list(?TAB)],
    lists:foreach(fun(M) -> catch meck:unload(M) end, ?MOCKS),
    catch ets:delete(?TAB),
    flush_mailbox(),
    ok.

stop_block_sync() ->
    case whereis(beamchain_block_sync) of
        undefined -> ok;
        Pid ->
            unlink(Pid),
            Ref = erlang:monitor(process, Pid),
            exit(Pid, kill),
            receive {'DOWN', Ref, process, Pid, _} -> ok after 5000 -> ok end
    end.

mutated_block_sync_test_() ->
    {foreach, fun setup/0, fun teardown/1,
     [fun(_) -> {"solicited bad_witness_nonce_size (async_validate=false): "
                 "punishes E, drops buffered blocks, survives 5 bad peers, "
                 "finishes from H",
                 fun() -> inline_mutated_scenario(bad_witness_nonce_size) end}
      end,
      fun(_) -> {"solicited {check_block_failed, bad_merkle_root} "
                 "(async_validate=false): punishes E, drops buffered blocks, "
                 "survives 5 bad peers, finishes from H",
                 fun() -> inline_mutated_scenario(
                            {check_block_failed, bad_merkle_root}) end}
      end,
      fun(_) -> {"solicited bad_witness_nonce_size (async_validate=true): "
                 "punishes E, drops buffered/prepared state, survives 5 bad "
                 "peers, finishes from H",
                 fun() -> async_mutated_scenario(bad_witness_nonce_size) end}
      end,
      fun(_) -> {"solicited {check_block_failed, bad_merkle_root} "
                 "(async_validate=true): punishes E, drops buffered/prepared "
                 "state, survives 5 bad peers, finishes from H",
                 fun() -> async_mutated_scenario(
                            {check_block_failed, bad_merkle_root}) end}
      end,
      fun(_) -> {"over-budget stale block_source entry does not duplicate an "
                 "honest peer's in_flight height into download_queue",
                 fun over_budget_stale_block_source_keeps_inflight_disjoint/0}
      end,
      fun(_) -> {"start_sync from idle resets stale validation_failures",
                 fun start_sync_from_idle_resets_validation_failures/0}
      end,
      fun(_) -> {"control: local connect fault increments validation_failures "
                 "without punishing Source",
                 fun local_fault_increments_failures_without_punishment/0}
      end,
      fun(_) -> {"control: consensus verdict marks Hash invalid and punishes "
                 "Source",
                 fun consensus_verdict_marks_invalid_and_punishes_source/0}
      end]}.

%%% ===================================================================
%%% 2. Inline (async_validate = false) solicited mutation scenario
%%% ===================================================================

inline_mutated_scenario(Reason) ->
    ets:insert(?TAB, {mutated_reason, Reason}),
    E1 = new_peer(),
    S0 = beamchain_block_sync:test_state(#{
        status => syncing,
        async_validate => false,
        next_to_validate => 5,
        target_height => 8,
        download_queue => [5, 6, 7, 8],
        in_flight => #{},
        hash_to_height => #{},
        downloaded => #{},
        peers => #{E1 => #{}},
        peer_stats => #{E1 => 0},
        params => beamchain_chain_params:params(regtest)
    }),

    %% Initial pipeline fill assigns 5..8 to E1.
    {noreply, S1} = beamchain_block_sync:handle_info(continue_validation, S0),
    ?assertEqual([{E1, height_hash(H)} || H <- [5, 6, 7, 8]], new_requests()),

    %% E1 delivers 6 and 7 out-of-order first (buffered at > NextH with
    %% block_source = E1; 8 stays in_flight for E1), then delivers mutated 5.
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {block, E1, mk_block(6, bad)}, S1),
    {noreply, S3} = beamchain_block_sync:handle_cast(
                      {block, E1, mk_block(7, bad)}, S2),
    ?assertEqual([6, 7],
                 lists:sort(maps:keys(
                   beamchain_block_sync:test_get(downloaded, S3)))),
    {noreply, S4} = beamchain_block_sync:handle_cast(
                      {block, E1, mk_block(5, bad)}, S3),

    %% Header 5 must NOT be marked invalid; E1 must be punished (+100) and
    %% synchronously evicted along with its buffered 6,7 and in-flight 8.
    ?assertNot(meck:called(beamchain_chainstate, invalid_block_found, '_')),
    ?assertNot(meck:called(beamchain_header_sync, invalid_block_found, '_')),
    ?assertEqual(1, meck:num_calls(beamchain_peer_manager, misbehaving,
                                   [E1, 100, '_'])),
    ?assertNot(maps:is_key(E1, beamchain_block_sync:test_get(peers, S4))),
    ?assertEqual(#{}, beamchain_block_sync:test_get(downloaded, S4)),
    ?assertEqual(0, beamchain_block_sync:test_get(downloaded_bytes, S4)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(in_flight, S4)),
    ?assertEqual([5, 6, 7, 8],
                 beamchain_block_sync:test_get(download_queue, S4)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(validation_failures, S4)),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, S4)),
    ?assert(lists:member(
              E1, maps:get(height_hash(5),
                           beamchain_block_sync:test_get(notfound_from, S4),
                           []))),
    %% E1 was NOT immediately re-asked for 5..8 before disconnect arrived.
    ?assertEqual([], new_requests()),

    %% Even if E1 is an exempt manual/noban peer that stays connected,
    %% notfound_from keeps E1 from being re-asked for Hash 5.
    {noreply, S4a} = beamchain_block_sync:handle_cast(
                       {peer_connected, E1, #{}}, S4),
    ?assertNot(lists:member({E1, height_hash(5)}, new_requests())),
    {noreply, S4b} = beamchain_block_sync:handle_cast(
                       {peer_disconnected, E1}, S4a),

    %% 4 more distinct bad peers (5 total > ?MAX_VALIDATION_RETRIES = 3)
    %% each deliver mutated 5: status stays syncing, validation_failures = #{}.
    BadPeers = [new_peer() || _ <- lists:seq(1, 4)],
    S5 = lists:foldl(fun(BadP, AccS) ->
        {noreply, Acc1} = beamchain_block_sync:handle_cast(
                            {peer_connected, BadP, #{}}, AccS),
        Reqs = new_requests(),
        ?assert(lists:member({BadP, height_hash(5)}, Reqs)),
        {noreply, Acc2} = beamchain_block_sync:handle_cast(
                            {block, BadP, mk_block(5, bad)}, Acc1),
        ?assertEqual(1, meck:num_calls(beamchain_peer_manager, misbehaving,
                                       [BadP, 100, '_'])),
        ?assertEqual(syncing, beamchain_block_sync:test_get(status, Acc2)),
        ?assertEqual(#{},
                     beamchain_block_sync:test_get(validation_failures, Acc2)),
        ?assertEqual([], new_requests()),
        Acc2
    end, S4b, BadPeers),

    %% Honest peer H connects and delivers 5..8 -> sync completes at 8.
    H = new_peer(),
    {noreply, S6} = beamchain_block_sync:handle_cast(
                      {peer_connected, H, #{}}, S5),
    HReqs = [Hash || {Peer, Hash} <- new_requests(), Peer =:= H],
    ?assertEqual([height_hash(Ht) || Ht <- [5, 6, 7, 8]], HReqs),
    S7 = lists:foldl(fun(Ht, AccS) ->
        {noreply, NextS} = beamchain_block_sync:handle_cast(
                             {block, H, mk_block(Ht, honest)}, AccS),
        NextS
    end, S6, [5, 6, 7, 8]),
    ?assertEqual(complete, beamchain_block_sync:test_get(status, S7)),
    ?assertEqual(9, beamchain_block_sync:test_get(next_to_validate, S7)),
    ?assertEqual({ok, {height_hash(8), 8}}, beamchain_chainstate:get_tip()),
    ?assertEqual(0, meck:num_calls(beamchain_peer_manager, misbehaving,
                                   [H, '_', '_'])).

%%% ===================================================================
%%% 3. Async (async_validate = true) solicited mutation scenario
%%% ===================================================================

async_mutated_scenario(Reason) ->
    application:set_env(beamchain, block_sync_async_validate, true),
    ets:insert(?TAB, {mutated_reason, Reason}),
    close_gate(5),

    E1 = new_peer(),
    ets:insert(?TAB, {peers, [E1]}),
    {ok, Pid} = beamchain_block_sync:start_link(),
    unlink(Pid),
    ok = beamchain_block_sync:start_sync(#{target_height => 8}),
    ?assert(wait_until(fun() ->
        length([1 || {P, _} <- all_requests(), P =:= E1]) =:= 4
    end, 2000)),
    _ = new_requests(),

    %% E1 delivers 5, 6, 7 while 5 is gated in its validation worker, so 6
    %% spawns a prepared worker and 6, 7 sit buffered from E1 while 8 stays
    %% in flight from E1.
    beamchain_block_sync:handle_block(E1, mk_block(5, bad)),
    ?assert(wait_until(fun() -> in_connect(5) end, 2000)),
    beamchain_block_sync:handle_block(E1, mk_block(6, bad)),
    beamchain_block_sync:handle_block(E1, mk_block(7, bad)),
    ?assert(wait_until(fun() ->
        St = sys:get_state(beamchain_block_sync, 2000),
        maps:is_key(7, beamchain_block_sync:test_get(downloaded, St))
    end, 2000)),

    release_gate(5),
    ?assert(wait_until(fun() ->
        meck:num_calls(beamchain_peer_manager, misbehaving, [E1, 100, '_']) =:= 1
    end, 2000)),

    St1 = sys:get_state(beamchain_block_sync, 2000),
    ?assertNot(meck:called(beamchain_chainstate, invalid_block_found, '_')),
    ?assertNot(meck:called(beamchain_header_sync, invalid_block_found, '_')),
    ?assertNot(maps:is_key(E1, beamchain_block_sync:test_get(peers, St1))),
    ?assertEqual(undefined, beamchain_block_sync:test_get(prepared, St1)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(downloaded, St1)),
    ?assertEqual(0, beamchain_block_sync:test_get(downloaded_bytes, St1)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(in_flight, St1)),
    ?assertEqual([5, 6, 7, 8],
                 beamchain_block_sync:test_get(download_queue, St1)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(validation_failures, St1)),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, St1)),
    ?assertEqual([], new_requests()),

    %% 4 more distinct bad peers (5 total > ?MAX_VALIDATION_RETRIES = 3).
    lists:foreach(fun(_) ->
        BadP = new_peer(),
        beamchain_block_sync:handle_peer_connected(BadP, #{}),
        ?assert(wait_until(fun() ->
            lists:member({BadP, height_hash(5)}, all_requests())
        end, 2000)),
        _ = new_requests(),
        beamchain_block_sync:handle_block(BadP, mk_block(5, bad)),
        ?assert(wait_until(fun() ->
            meck:num_calls(beamchain_peer_manager, misbehaving,
                           [BadP, 100, '_']) =:= 1
        end, 2000)),
        StBad = sys:get_state(beamchain_block_sync, 2000),
        ?assertEqual(syncing, beamchain_block_sync:test_get(status, StBad)),
        ?assertEqual(#{},
                     beamchain_block_sync:test_get(validation_failures, StBad)),
        ?assertEqual([], new_requests())
    end, lists:seq(1, 4)),

    %% Honest peer H connects and delivers honest 5..8 -> complete at 8.
    H = new_peer(),
    beamchain_block_sync:handle_peer_connected(H, #{}),
    ?assert(wait_until(fun() ->
        length([1 || {P, _} <- all_requests(), P =:= H]) =:= 4
    end, 2000)),
    lists:foreach(fun(Ht) ->
        beamchain_block_sync:handle_block(H, mk_block(Ht, honest))
    end, [5, 6, 7, 8]),
    ?assert(wait_until(fun() ->
        maps:get(status, beamchain_block_sync:get_status()) =:= complete
    end, 5000)),
    ?assertMatch(#{status := complete, next_to_validate := 9},
                 beamchain_block_sync:get_status()),
    ?assertEqual({ok, {height_hash(8), 8}}, beamchain_chainstate:get_tip()),
    ?assertEqual(0, meck:num_calls(beamchain_peer_manager, misbehaving,
                                   [H, '_', '_'])).

%%% ===================================================================
%%% 3b. Stale block_source from an over-budget arrival keeps frontier disjoint
%%% ===================================================================

over_budget_stale_block_source_keeps_inflight_disjoint() ->
    application:set_env(beamchain, block_download_buffer_mb, 8),
    try
        ets:insert(?TAB, {mutated_reason, bad_witness_nonce_size}),
        E1 = new_peer(),
        H = new_peer(),
        S0 = beamchain_block_sync:test_state(#{
            status => syncing,
            async_validate => false,
            next_to_validate => 5,
            target_height => 7,
            download_queue => [5, 6, 7],
            in_flight => #{},
            hash_to_height => #{},
            downloaded => #{},
            peers => #{E1 => #{}},
            peer_stats => #{E1 => 0},
            params => beamchain_chain_params:params(regtest)
        }),
        {noreply, S1} = beamchain_block_sync:handle_info(
                          continue_validation, S0),
        _ = new_requests(),

        %% E1 delivers buffered block 6 (~100 B, admitted into downloaded)
        %% and then an over-budget 9 MiB payload for height 7 (> 8 MiB cap):
        %% handle_block_received writes block_source[7] = E1 before
        %% admit_downloaded rejects 7 back into download_queue.
        {noreply, S2} = beamchain_block_sync:handle_cast(
                          {block, E1, mk_block(6, bad)}, S1),
        Hdr7 = beamchain_serialize:encode_block_header(mk_header(7, honest)),
        BigPayload7 = <<Hdr7/binary, (binary:copy(<<0>>, 9 * 1024 * 1024))/binary>>,
        {noreply, S3} = beamchain_block_sync:handle_cast(
                          {block, E1, BigPayload7}, S2),
        ?assertNot(maps:is_key(7, beamchain_block_sync:test_get(downloaded, S3))),

        %% Remove E1's capacity or connect H so height 7 is assigned in_flight
        %% to honest peer H while block_source[7] still holds stale E1.
        %% Specifically, put 7 in_flight to H by letting H take the re-queued 7
        %% when E1 is temporarily at capacity, or via peer_connected when 7 is
        %% at the head of download_queue:
        %% Above, fill_pipeline on S3 re-assigned 7 to E1; simulate E1 answering
        %% notfound on 7 and honest H connecting to own 7 in in_flight while
        %% block_source[7] = E1 remains stale from BigPayload7!
        {noreply, S4} = beamchain_block_sync:handle_cast(
                          {notfound, E1, [{?MSG_WITNESS_BLOCK, height_hash(7)}]},
                          S3),
        {noreply, S5} = beamchain_block_sync:handle_cast(
                          {peer_connected, H, #{}}, S4),
        ?assertMatch(#{7 := {H, _, _}},
                     beamchain_block_sync:test_get(in_flight, S5)),
        ?assertNot(lists:member(
                     7, beamchain_block_sync:test_get(download_queue, S5))),

        %% Now E1 delivers witness-mutated block 5.
        {noreply, S6} = beamchain_block_sync:handle_cast(
                          {block, E1, mk_block(5, bad)}, S5),
        ?assertEqual(1, meck:num_calls(beamchain_peer_manager, misbehaving,
                                       [E1, 100, '_'])),
        %% Height 6 (buffered from E1) was dropped from downloaded and re-queued
        %% for H; height 7 was ALREADY in_flight from H (not in downloaded), so
        %% 7 must stay in_flight for H and must NOT be duplicated in
        %% download_queue, and stale block_source[7] = E1 must be cleared.
        ?assertEqual(#{}, beamchain_block_sync:test_get(downloaded, S6)),
        InFlight6 = beamchain_block_sync:test_get(in_flight, S6),
        Queue6 = beamchain_block_sync:test_get(download_queue, S6),
        ?assertMatch(#{5 := {H, _, _}, 6 := {H, _, _}, 7 := {H, _, _}},
                     InFlight6),
        ?assertEqual([], Queue6),
        ?assertEqual(#{}, beamchain_block_sync:test_get(block_source, S6)),

        %% Honest H delivers 5, 6, 7 -> complete at 7.
        S7 = lists:foldl(fun(Ht, AccS) ->
            {noreply, NextS} = beamchain_block_sync:handle_cast(
                                 {block, H, mk_block(Ht, honest)}, AccS),
            NextS
        end, S6, [5, 6, 7]),
        ?assertEqual(complete, beamchain_block_sync:test_get(status, S7)),
        ?assertEqual(8, beamchain_block_sync:test_get(next_to_validate, S7))
    after
        application:unset_env(beamchain, block_download_buffer_mb)
    end.

%%% ===================================================================
%%% 4. start_sync from idle resets stale validation_failures
%%% ===================================================================

start_sync_from_idle_resets_validation_failures() ->
    ets:insert(?TAB, {connect_override, {error, {exit_during_connect, timeout}}}),
    P = new_peer(),
    ets:insert(?TAB, {peers, [P]}),
    S0 = beamchain_block_sync:test_state(#{
        status => syncing,
        async_validate => false,
        next_to_validate => 5,
        target_height => 8,
        download_queue => [5, 6, 7, 8],
        in_flight => #{},
        hash_to_height => #{},
        downloaded => #{},
        peers => #{P => #{}},
        peer_stats => #{P => 0},
        params => beamchain_chain_params:params(regtest)
    }),
    {noreply, S1} = beamchain_block_sync:handle_info(continue_validation, S0),
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {block, P, mk_block(5, honest)}, S1),
    {noreply, S3} = beamchain_block_sync:handle_cast(
                      {block, P, mk_block(5, honest)}, S2),
    {noreply, S4} = beamchain_block_sync:handle_cast(
                      {block, P, mk_block(5, honest)}, S3),
    ?assertEqual(idle, beamchain_block_sync:test_get(status, S4)),
    ?assertEqual(#{5 => 3},
                 beamchain_block_sync:test_get(validation_failures, S4)),

    %% Re-arming start_sync from idle must clear stale validation_failures.
    ets:delete(?TAB, connect_override),
    {noreply, S5} = beamchain_block_sync:handle_cast(
                      {start_sync, #{target_height => 8}}, S4),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, S5)),
    ?assertEqual(#{}, beamchain_block_sync:test_get(validation_failures, S5)).

%%% ===================================================================
%%% 5. Controls: local fault vs consensus verdict
%%% ===================================================================

local_fault_increments_failures_without_punishment() ->
    ets:insert(?TAB, {connect_override, {error, {exit_during_connect, timeout}}}),
    P = new_peer(),
    S0 = beamchain_block_sync:test_state(#{
        status => syncing,
        async_validate => false,
        next_to_validate => 5,
        target_height => 5,
        download_queue => [5],
        in_flight => #{},
        hash_to_height => #{},
        downloaded => #{},
        peers => #{P => #{}},
        peer_stats => #{P => 0},
        params => beamchain_chain_params:params(regtest)
    }),
    {noreply, S1} = beamchain_block_sync:handle_info(continue_validation, S0),
    _ = new_requests(),
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {block, P, mk_block(5, honest)}, S1),
    ?assertNot(meck:called(beamchain_chainstate, invalid_block_found, '_')),
    ?assertNot(meck:called(beamchain_header_sync, invalid_block_found, '_')),
    ?assertNot(meck:called(beamchain_peer_manager, misbehaving, '_')),
    ?assertNot(meck:called(beamchain_peer, add_misbehavior, '_')),
    ?assert(maps:is_key(P, beamchain_block_sync:test_get(peers, S2))),
    ?assertEqual(syncing, beamchain_block_sync:test_get(status, S2)),
    ?assertEqual(#{5 => 1},
                 beamchain_block_sync:test_get(validation_failures, S2)),
    ?assertEqual([{P, height_hash(5)}], new_requests()).

consensus_verdict_marks_invalid_and_punishes_source() ->
    ets:insert(?TAB, {connect_override, {error, bad_cb_amount}}),
    P = new_peer(),
    Hash5 = height_hash(5),
    S0 = beamchain_block_sync:test_state(#{
        status => syncing,
        async_validate => false,
        next_to_validate => 5,
        target_height => 5,
        download_queue => [5],
        in_flight => #{},
        hash_to_height => #{},
        downloaded => #{},
        peers => #{P => #{}},
        peer_stats => #{P => 0},
        params => beamchain_chain_params:params(regtest)
    }),
    {noreply, S1} = beamchain_block_sync:handle_info(continue_validation, S0),
    {noreply, S2} = beamchain_block_sync:handle_cast(
                      {block, P, mk_block(5, honest)}, S1),
    ?assert(meck:called(beamchain_chainstate, invalid_block_found, [Hash5])),
    ?assert(meck:called(beamchain_header_sync, invalid_block_found,
                        [Hash5, 5, P])),
    ?assertEqual(1, meck:num_calls(beamchain_peer_manager, misbehaving,
                                   [P, 100, '_'])),
    ?assertEqual(idle, beamchain_block_sync:test_get(status, S2)).

%%% ===================================================================
%%% Helpers
%%% ===================================================================

next_seq() ->
    ets:update_counter(?TAB, seq, 1).

new_peer() ->
    P = spawn(fun() -> receive stop -> ok end end),
    ets:insert(?TAB, {spawned_peer, P}),
    P.

height_hash(H) ->
    Header = mk_header(H, honest),
    beamchain_serialize:block_hash(Header).

mk_header(0, _Kind) ->
    #block_header{
        version = 4,
        prev_hash = <<0:256>>,
        merkle_root = <<0:256>>,
        timestamp = 1296688602,
        bits = 16#207fffff,
        nonce = 0
    };
mk_header(H, _Kind) ->
    #block_header{
        version = 4,
        prev_hash = height_hash(H - 1),
        merkle_root = <<H:256>>,
        timestamp = 1296688602 + H,
        bits = 16#207fffff,
        nonce = 0
    }.

%% Tag the block's transaction list so the mock connect_block/check_block can
%% distinguish a peer's mutated body from an honest peer's valid body while
%% keeping the exact same 80-byte header (and therefore identical header hash).
mk_block(H, honest) ->
    #block{header = mk_header(H, honest), transactions = []};
mk_block(H, bad) ->
    DummyTx = #transaction{version = 2, inputs = [], outputs = [], locktime = H},
    #block{header = mk_header(H, honest), transactions = [DummyTx]}.

mock_check_block(_Block, _Params) ->
    ok.

mock_connect(#block{header = Header, transactions = Txs}) ->
    Hash = beamchain_serialize:block_hash(Header),
    H = header_height(Header),
    gate(H),
    case ets:lookup(?TAB, connect_override) of
        [{_, Err}] ->
            Err;
        [] ->
            case Txs of
                [_ | _] ->
                    [{mutated_reason, Reason}] = ets:lookup(?TAB, mutated_reason),
                    {error, Reason};
                [] ->
                    [{tip, {TipHash, _}}] = ets:lookup(?TAB, tip),
                    case Header#block_header.prev_hash =:= TipHash of
                        true ->
                            ets:insert(?TAB, {tip, {Hash, H}}),
                            ok;
                        false ->
                            {error, bad_prevblk}
                    end
            end
    end.

header_height(#block_header{merkle_root = <<H:256>>}) -> H.

close_gate(H) ->
    ets:insert(?TAB, {{gate, H}, closed}).

gate(H) ->
    case ets:lookup(?TAB, {gate, H}) of
        [{_, closed}] ->
            ets:insert(?TAB, {{in_connect, H}, self()}),
            receive {release, H} -> ok after 10000 -> ok end;
        _ ->
            ok
    end.

in_connect(H) ->
    ets:lookup(?TAB, {in_connect, H}) =/= [].

release_gate(H) ->
    ets:insert(?TAB, {{gate, H}, open}),
    case wait_until(fun() -> in_connect(H) end, 2000) of
        true ->
            [{_, Pid}] = ets:lookup(?TAB, {in_connect, H}),
            Pid ! {release, H};
        false ->
            ok
    end.

all_requests() ->
    lists:append(
      [[{P, Hash} || Hash <- Hashes]
       || {_, P, Hashes} <- lists:sort(
                              [{S, P, Hs}
                               || {{getdata, S}, P, Hs} <- ets:tab2list(?TAB)])]).

new_requests() ->
    All = all_requests(),
    Seen = case get(getdata_seen) of undefined -> 0; N -> N end,
    put(getdata_seen, length(All)),
    lists:nthtail(min(Seen, length(All)), All).

wait_until(Fun, LeftMs) when LeftMs =< 0 ->
    Fun();
wait_until(Fun, LeftMs) ->
    case Fun() of
        true -> true;
        false ->
            timer:sleep(10),
            wait_until(Fun, LeftMs - 10)
    end.

flush_mailbox() ->
    receive _ -> flush_mailbox() after 0 -> ok end.
