-module(beamchain_script_check_queue_large_tx_tests).

%% Regression and consensus-invariant tests for beamchain_script_check_queue
%% on large-input transactions (mainnet block 980010 O(N^2) ETS OOM).
%%
%% Root cause on pre-fix master:
%%   expand_inputs/8 embedded `{Tx, Idx, Value, AllPrevOuts}` inside EVERY
%%   per-input `#script_check{}` row before ets:insert/2. Because ETS deep-
%%   copies every row independently with zero cross-row sharing, a tx with
%%   N inputs allocated O(N^2) ETS memory (~100+ GiB for block 980010's
%%   24,313-input tx) and OOM-killed beamchain before a single script ran.

-include_lib("eunit/include/eunit.hrl").
-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

-define(MIB, (1024 * 1024)).
-define(BLOCK_980010_INPUTS, 24313).
-define(PREFLIGHT_INPUTS, 1500).
-define(PREFLIGHT_MAX_ETS_BYTES, (32 * ?MIB)).

large_tx_queue_test_() ->
    {setup,
     fun setup/0,
     fun teardown/1,
     fun(_) ->
         [
          {timeout, 60,
           {"ETS memory is O(N) not O(N^2) on a 2000-input tx",
            fun test_ets_memory_linear_on_2000_input_tx/0}},
          {timeout, 60,
           {"block 980010 shape (24,313 legacy empty-scriptSig inputs) validates in <5s and <50 MiB ETS",
            fun test_block_980010_shape_24313_inputs/0}},
          {timeout, 60,
           {"6,000-input tx with failing scripts reports exact min-{tx,in} at N=1 and N=4",
            fun test_large_tx_failing_input_min_order/0}},
          {timeout, 60,
           {"consensus: mixed legacy + Taproot tx commits to AllPrevOuts",
            fun test_mixed_legacy_and_taproot_tx_consensus/0}},
          {timeout, 60,
           {"consensus: worker TxCache never bleeds across transactions",
            fun test_multi_tx_worker_cache_isolation/0}},
          {timeout, 120,
           {"synchronous rerun path after worker heap kill resolves shared TxCtx",
            fun test_rerun_after_worker_heap_kill_uses_tx_ctx/0}}
         ]
     end}.

setup() ->
    case whereis(beamchain_sig_cache) of
        undefined ->
            {ok, Pid} = beamchain_sig_cache:start_link(),
            Pid;
        Existing ->
            Existing
    end.

teardown(_) ->
    ok.

%%% ===================================================================
%%% Regression tests: O(N) ETS memory (fails on unmodified master)
%%% ===================================================================

test_ets_memory_linear_on_2000_input_tx() ->
    N = 2000,
    Job = make_block_980010_shape_job(N, #{}),
    {ok, PeakEtsDelta, _WallUs} = measure_verify([Job], 0, 4),
    Stats = beamchain_script_check_queue:last_stats(),
    io:format(user,
              "~n[large-tx] N=~B peak_ets_delta=~.2f MiB stats=~p~n",
              [N, PeakEtsDelta / ?MIB, Stats]),
    %% On unmodified master, 2000 copies of a 2000-input {Tx, AllPrevOuts}
    %% allocate ~500-1000 MiB in ETS. Linear storage uses ~1-2 MiB.
    ?assert(PeakEtsDelta < 50 * ?MIB),
    ?assertEqual(0, maps:get(killed_workers, Stats)),
    ?assertEqual(N, maps:get(ets_objects, Stats)),
    EtsBytes = maps:get(ets_bytes, Stats, undefined),
    ?assert(is_integer(EtsBytes) andalso EtsBytes > 0 andalso EtsBytes < 50 * ?MIB).

test_block_980010_shape_24313_inputs() ->
    %% Preflight guard so running this module on unmodified master fails
    %% cleanly on the assertion instead of OOM-killing the test VM.
    assert_ets_linear_preflight(),
    N = ?BLOCK_980010_INPUTS,
    Job = make_block_980010_shape_job(N, #{}),
    {ok, PeakEtsDelta, WallUs} = measure_verify([Job], 0, 4),
    Stats = beamchain_script_check_queue:last_stats(),
    EtsBytes = maps:get(ets_bytes, Stats),
    io:format(user,
              "~n[block-980010-shape] N=~B wall_ms=~.1f ets_bytes=~.2f MiB peak_ets_delta=~.2f MiB killed=~B~n",
              [N, WallUs / 1000.0, EtsBytes / ?MIB, PeakEtsDelta / ?MIB,
               maps:get(killed_workers, Stats)]),
    ?assert(WallUs < 5_000_000),
    ?assert(EtsBytes < 50 * ?MIB),
    ?assert(PeakEtsDelta < 200 * ?MIB),
    ?assertEqual(0, maps:get(killed_workers, Stats)),
    ?assertEqual(N, maps:get(ets_objects, Stats)).

test_large_tx_failing_input_min_order() ->
    assert_ets_linear_preflight(),
    N = 6000,
    %% Two failing inputs at high indices; exact min-{tx,in} must pick 5000.
    Job = make_block_980010_shape_job(N, #{5000 => <<0>>, 5500 => <<0>>}),
    D1 = catch_verify([Job], 0, 1),
    D4 = catch_verify([Job], 0, 4),
    ?assertEqual({error, {script_verify_failed, 5000}}, D1),
    ?assertEqual(D1, D4),
    Stats = beamchain_script_check_queue:last_stats(),
    ?assertEqual(0, maps:get(killed_workers, Stats)),
    ?assert(maps:get(ets_bytes, Stats) < 50 * ?MIB).

%%% ===================================================================
%%% Consensus invariants for shared TxCtx + worker cache
%%% ===================================================================

test_mixed_legacy_and_taproot_tx_consensus() ->
    %% 50 legacy OP_TRUE inputs followed by 1 Taproot key-path spend at
    %% input 50. Proves has_taproot_input detects a non-first Taproot input
    %% and supplies AllPrevOuts committing to every input's value/SPK.
    Priv = <<7:256>>,
    {ok, <<_Prefix:8, XOnly:32/binary>>} = beamchain_crypto:pubkey_from_privkey(Priv),
    TapSPK = <<16#51, 32, XOnly/binary>>,
    Flags = ?SCRIPT_VERIFY_P2SH bor ?SCRIPT_VERIFY_WITNESS bor ?SCRIPT_VERIFY_TAPROOT,
    NLegacy = 50,
    TapIdx = NLegacy,
    LegacyIns = [#tx_in{
        prev_out = #outpoint{hash = <<I:256>>, index = 0},
        script_sig = <<>>,
        sequence = 16#ffffffff,
        witness = []
    } || I <- lists:seq(0, NLegacy - 1)],
    TapIn0 = #tx_in{
        prev_out = #outpoint{hash = <<TapIdx:256>>, index = 0},
        script_sig = <<>>,
        sequence = 16#ffffffff,
        witness = []
    },
    LegacyCoins = [#utxo{
        value = 1000 + I,
        script_pubkey = <<16#51>>,
        is_coinbase = false,
        height = 800_000
    } || I <- lists:seq(0, NLegacy - 1)],
    TapCoin = #utxo{
        value = 50_000,
        script_pubkey = TapSPK,
        is_coinbase = false,
        height = 800_000
    },
    Coins = LegacyCoins ++ [TapCoin],
    PrevOuts = [{C#utxo.value, C#utxo.script_pubkey} || C <- Coins],
    Tx0 = #transaction{
        version = 2,
        inputs = LegacyIns ++ [TapIn0],
        outputs = [#tx_out{value = 40_000, script_pubkey = <<16#51>>}],
        locktime = 0
    },
    SigHash = beamchain_script:sighash_taproot(
                Tx0, TapIdx, PrevOuts, 0, undefined, undefined, 16#ffffffff),
    {ok, Sig} = beamchain_crypto:schnorr_sign(SigHash, Priv, <<0:256>>),
    Tx = Tx0#transaction{inputs = LegacyIns ++ [TapIn0#tx_in{witness = [Sig]}]},

    %% Positive: valid mixed tx passes at N=1 and N=4.
    ?assertEqual(ok, catch_verify([{Tx, Coins}], Flags, 1)),
    ?assertEqual(ok, catch_verify([{Tx, Coins}], Flags, 4)),

    %% Negative 1: corrupted Schnorr sig rejects input 50 at N=1 and N=4.
    <<First:8, RestSig/binary>> = Sig,
    BadSig = <<(First bxor 16#ff):8, RestSig/binary>>,
    BadSigTx = Tx#transaction{inputs = LegacyIns ++ [TapIn0#tx_in{witness = [BadSig]}]},
    ?assertEqual({error, {script_verify_failed, TapIdx}},
                 catch_verify([{BadSigTx, Coins}], Flags, 1)),
    ?assertEqual({error, {script_verify_failed, TapIdx}},
                 catch_verify([{BadSigTx, Coins}], Flags, 4)),

    %% Negative 2: mutating input 0's prevout value breaks BIP-341
    %% sha_amounts commitment and MUST reject input 50 at N=1 and N=4.
    [Coin0 | RestCoins] = Coins,
    BadCoins = [Coin0#utxo{value = Coin0#utxo.value + 1} | RestCoins],
    ?assertEqual({error, {script_verify_failed, TapIdx}},
                 catch_verify([{Tx, BadCoins}], Flags, 1)),
    ?assertEqual({error, {script_verify_failed, TapIdx}},
                 catch_verify([{Tx, BadCoins}], Flags, 4)).

test_multi_tx_worker_cache_isolation() ->
    %% Two transactions with different locktimes verified in the same pool
    %% call. At N=1 the single worker MUST switch TxCache cleanly between
    %% tx 0 (locktime=100) and tx 1 (locktime=50). If tx 0's cached Tx
    %% leaked into tx 1, a CLTV 100 check on tx 1 would falsely pass!
    Flags = ?SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY,
    %% Script: <LockVal> OP_CHECKLOCKTIMEVERIFY OP_DROP OP_1
    Cltv100 = <<1, 100, 16#b1, 16#75, 16#51>>,
    Cltv50  = <<1, 50,  16#b1, 16#75, 16#51>>,
    Tx0Good = make_cltv_job(100, 8, Cltv100),
    Tx1Good = make_cltv_job(50,  8, Cltv50),
    Tx1Bad  = make_cltv_job(50,  8, Cltv100),

    %% Positive: both txs satisfy their own CLTV at N=1 and N=4.
    ?assertEqual(ok, catch_verify([Tx0Good, Tx1Good], Flags, 1)),
    ?assertEqual(ok, catch_verify([Tx0Good, Tx1Good], Flags, 4)),

    %% Negative: tx 1 has locktime=50 < 100, MUST fail at input 0 of tx 1.
    ?assertEqual({error, {script_verify_failed, 0}},
                 catch_verify([Tx0Good, Tx1Bad], Flags, 1)),
    ?assertEqual({error, {script_verify_failed, 0}},
                 catch_verify([Tx0Good, Tx1Bad], Flags, 4)).

test_rerun_after_worker_heap_kill_uses_tx_ctx() ->
    %% Put a heavy fun job right before a multi-input transaction so the
    %% single worker dies at the heap guard and the caller synchronously
    %% re-runs the transaction inputs via TxTab + TxCache.
    HeavyPass = fun() ->
        W = beamchain_script_check_queue:worker_max_heap_words(),
        L = lists:seq(1, W),
        case length(L) of W -> true end
    end,
    PassTx = make_block_980010_shape_job(32, #{}),
    FailTx = make_block_980010_shape_job(32, #{19 => <<0>>}),

    ?assertEqual(ok, beamchain_script_check_queue:verify([HeavyPass, PassTx], 0, 1)),
    Stats1 = beamchain_script_check_queue:last_stats(),
    ?assert(maps:get(killed_workers, Stats1) >= 1),
    ?assert(maps:get(rerun_checks, Stats1) >= 33),

    ?assertEqual({error, {script_verify_failed, 19}},
                 catch_verify([HeavyPass, FailTx], 0, 1)).

%%% ===================================================================
%%% Helpers
%%% ===================================================================

assert_ets_linear_preflight() ->
    Job = make_block_980010_shape_job(?PREFLIGHT_INPUTS, #{}),
    {ok, PeakEtsDelta, _} = measure_verify([Job], 0, 4),
    ?assert(PeakEtsDelta < ?PREFLIGHT_MAX_ETS_BYTES).

make_block_980010_shape_job(NInputs, OverrideSpks) ->
    Inputs = [#tx_in{
        prev_out = #outpoint{hash = <<I:256>>, index = 0},
        script_sig = <<>>,
        sequence = 16#ffffffff,
        witness = []
    } || I <- lists:seq(0, NInputs - 1)],
    Coins = [#utxo{
        value = 1000,
        script_pubkey = maps:get(I, OverrideSpks, <<16#51>>),
        is_coinbase = false,
        height = 900_000
    } || I <- lists:seq(0, NInputs - 1)],
    Tx = #transaction{
        version = 1,
        inputs = Inputs,
        outputs = [#tx_out{value = 1000, script_pubkey = <<16#51>>}],
        locktime = 0
    },
    {Tx, Coins}.

make_cltv_job(LockTime, NInputs, SPK) ->
    Inputs = [#tx_in{
        prev_out = #outpoint{hash = <<LockTime:128, I:128>>, index = 0},
        script_sig = <<>>,
        %% Non-final sequence so BIP-65 CLTV is active.
        sequence = 16#fffffffe,
        witness = []
    } || I <- lists:seq(0, NInputs - 1)],
    Coins = [#utxo{
        value = 1000,
        script_pubkey = SPK,
        is_coinbase = false,
        height = 500_000
    } || _ <- lists:seq(0, NInputs - 1)],
    Tx = #transaction{
        version = 2,
        inputs = Inputs,
        outputs = [#tx_out{value = 1000, script_pubkey = <<16#51>>}],
        locktime = LockTime
    },
    {Tx, Coins}.

%% Sample erlang:memory(ets) every 1 ms while verify/3 runs, returning
%% {Result, PeakEtsDeltaBytes, WallUs}.
measure_verify(Jobs, Flags, N) ->
    erlang:garbage_collect(),
    BaseEts = erlang:memory(ets),
    Parent = self(),
    Ref = make_ref(),
    Sampler = spawn_link(fun() ->
        sample_ets_loop(Parent, Ref, BaseEts)
    end),
    {WallUs, Res} = timer:tc(fun() ->
        catch_verify(Jobs, Flags, N)
    end),
    Sampler ! {stop, Ref},
    PeakEts = receive
        {peak_ets, Ref, P} -> P
    end,
    {Res, max(0, PeakEts - BaseEts), WallUs}.

sample_ets_loop(Parent, Ref, MaxEts) ->
    Cur = erlang:memory(ets),
    Max1 = max(MaxEts, Cur),
    receive
        {stop, Ref} ->
            Parent ! {peak_ets, Ref, max(Max1, erlang:memory(ets))}
    after 1 ->
        sample_ets_loop(Parent, Ref, Max1)
    end.

catch_verify(Jobs, Flags, N) ->
    try
        beamchain_script_check_queue:verify(Jobs, Flags, N)
    catch
        throw:Reason -> {error, Reason}
    end.
