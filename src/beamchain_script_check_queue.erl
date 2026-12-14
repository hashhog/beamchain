-module(beamchain_script_check_queue).

%% CCheckQueue analogue for ConnectBlock script verification.
%%
%% Bitcoin Core (checkqueue.h, validation.cpp CheckInputScripts /
%% ConnectBlock, init.cpp -par, validation.h MAX_SCRIPTCHECK_THREADS=15):
%% push one CScriptCheck per input onto a bounded queue, N worker threads
%% drain it, the block is accepted only if every check returns true, and
%% the accept/reject decision must not depend on how the work was split.
%%
%% BEAM adaptation:
%%   * ECDSA/Schnorr NIFs are already ERL_NIF_DIRTY_JOB_CPU_BOUND, so a
%%     pool of ordinary processes actually occupies extra cores. There is
%%     no GIL.
%%   * The caller does not join the pool (it only waits), so -par=0 auto
%%     uses every dirty-CPU scheduler, not cores-1.
%%   * Jobs live in one ETS table (`Tab`, one lightweight row per input)
%%     and per-transaction context (`{Tx, AllPrevOuts}`) lives ONCE per
%%     transaction in a companion ETS table (`TxTab`), keyed by `TxIdx`.
%%     ETS deep-copies every inserted row with zero cross-row sharing, so
%%     embedding `Tx` and `AllPrevOuts` in each per-input row allocates
%%     O(N_inputs^2) memory (~100+ GiB on a 24,313-input mainnet tx like
%%     block 980010). Storing per-tx context once keeps ETS O(N_inputs),
%%     and workers cache the last looked-up `{TxIdx, Tx, AllPrevOuts}` so
%%     they do not re-copy a large transaction out of ETS on every input.
%%   * Every check runs. Among failures we keep the minimum {tx,in} order
%%     so reject reasons are identical at 1 worker and at N (Core's first
%%     writer wins, which is racy at N>1; we are stricter).
%%
%%   * Three outcomes per check (gate 6): OK, SCRIPT_ERROR (a verdict),
%%     INTERNAL (verify_script raised -- a NIF fault, badarg, an
%%     interpreter bug; never a verdict). An INTERNAL check is re-run once
%%     in the caller; if it is INTERNAL again the node latches
%%     (beamchain_fatal:abort_node/1, Core AbortNode) and this raises
%%     error({script_internal, _}) -- the block is neither accepted nor
%%     rejected, nobody is punished, the node halts.
%%
%%   * A worker that dies is NEVER a script verdict. Workers carry a
%%     max_heap_size guard, and the VM kills a worker whose heap (live
%%     data PLUS not-yet-collected garbage, so the trip point depends on
%%     GC timing, not on the script) crosses it. Block 969434 (a 1234-input
%%     taproot tx; ~200K words per check from copying the tx in) tripped
%%     it nondeterministically and the old collect/2 turned `killed` into
%%     {script_verify_failed, killed}: a valid main-chain block rejected
%%     for a resource reason. Core never rejects for a resource reason.
%%     Now every check that a worker did not see PASS is re-run
%%     synchronously in the caller (no heap cap) after the pool drains,
%%     and that result is the verdict. Any other abnormal worker exit
%%     takes the same re-run (gate 6: retry once); an INTERNAL re-run
%%     latches the node (never valid and never invalid).
%%
%% The previous verify_scripts_parallel/2 spawned one process per
%% transaction with a FIFO collector — unbounded, and a late-spawned
%% failure waited on the head. That is the thing this module replaces.

-include("beamchain.hrl").

-export([verify/2, verify/3, verify_funs/2]).
-export([resolve_threads/1, max_scriptcheck_threads/0, last_stats/0]).
-export([worker_max_heap_words/0]).

%% Core's cap is 15 extra threads. This box has 32 cores and the queue
%% item is "use them"; 32 bounds RSS without leaving 17 cores idle.
-define(MAX_SCRIPTCHECK_THREADS, 32).
%% Memory guard only — tripping it costs a synchronous re-run in the
%% caller, never a verdict. 4M words = 32 MB/worker (<= 1 GB at 32
%% workers). 1M tripped on ordinary mainnet blocks (969399, 969434).
-define(WORKER_MAX_HEAP_WORDS, 4_000_000).
-define(PASSED, 1).
-define(INTERNAL, 2).
-define(STATS_KEY, beamchain_script_check_queue_stats).

-record(script_check, {
    order         :: {non_neg_integer(), non_neg_integer()},
    n_in          :: non_neg_integer() | undefined,
    flags         :: integer() | undefined,
    script_sig    :: binary() | undefined,
    script_pubkey :: binary() | undefined,
    witness       :: [binary()] | undefined,
    amount        :: non_neg_integer() | undefined,
    check_fun     :: fun(() -> ok | {error, term()}) | undefined
}).

%%% ===================================================================
%%% Public API
%%% ===================================================================

-spec max_scriptcheck_threads() -> pos_integer().
max_scriptcheck_threads() ->
    ?MAX_SCRIPTCHECK_THREADS.

-spec worker_max_heap_words() -> pos_integer().
worker_max_heap_words() ->
    ?WORKER_MAX_HEAP_WORDS.

%% @doc Map a Core-style -par value to a worker count.
%%   N > 0  → N, clamped to [1, MAX]
%%   N = 0  → auto = dirty CPU schedulers (every core)
%%   N < 0  → auto, leaving |N| cores free
-spec resolve_threads(integer()) -> pos_integer().
resolve_threads(N) when is_integer(N), N > 0 ->
    clamp(N);
resolve_threads(N) when is_integer(N), N =< 0 ->
    clamp(cores() + N);
resolve_threads(_) ->
    clamp(cores()).

-spec last_stats() -> map().
last_stats() ->
    persistent_term:get(?STATS_KEY, #{}).

%% @doc Verify `{Tx, InputCoins}` jobs (ConnectBlock shape) with auto
%% worker count. Throws `{script_verify_failed, InIdx}` on failure.
-spec verify([{#transaction{}, [#utxo{}]}], integer()) -> ok.
verify(Jobs, Flags) ->
    verify(Jobs, Flags, resolve_threads(0)).

-spec verify([{#transaction{}, [#utxo{}]}] | [fun()], integer(), integer()) -> ok.
verify(Jobs, Flags, N) when is_integer(N), N < 1 ->
    verify(Jobs, Flags, 1);
verify(Jobs, Flags, N) when is_integer(N) ->
    {Checks, TxCtxs} = expand_jobs(Jobs, Flags),
    case Checks of
        [] ->
            record_stats(#{workers => 0, jobs => 0, ets_objects => 0,
                           tx_ctx_objects => 0, ets_bytes => 0,
                           max_heap_words => ?WORKER_MAX_HEAP_WORDS}),
            ok;
        _ ->
            run_pool(Checks, TxCtxs, N)
    end.

%% @doc Test helper: run 0-arity funs returning `ok | {error, Reason}`.
-spec verify_funs([fun(() -> ok | {error, term()})], integer()) -> ok.
verify_funs(Funs, N) ->
    verify(Funs, 0, N).

%%% ===================================================================
%%% Expand ConnectBlock jobs to per-input checks (Core CScriptCheck)
%%% ===================================================================

expand_jobs(Jobs, Flags) ->
    expand_jobs(Jobs, Flags, 0, [], []).

expand_jobs([], _Flags, _TxIdx, ChecksAcc, TxCtxAcc) ->
    {lists:append(lists:reverse(ChecksAcc)), lists:reverse(TxCtxAcc)};
expand_jobs([Fun | Rest], Flags, TxIdx, ChecksAcc, TxCtxAcc)
  when is_function(Fun, 0) ->
    Check = #script_check{order = {TxIdx, 0}, check_fun = Fun},
    expand_jobs(Rest, Flags, TxIdx + 1, [[Check] | ChecksAcc], TxCtxAcc);
expand_jobs([{Tx, Coins} | Rest], Flags, TxIdx, ChecksAcc, TxCtxAcc) ->
    TxChecks = expand_inputs(Tx#transaction.inputs, Coins, Flags, TxIdx, 0, []),
    TxCtxAcc1 = case TxChecks of
        [] ->
            TxCtxAcc;
        _ ->
            AllPrevOuts = case has_taproot_input(Coins) of
                true -> [{C#utxo.value, C#utxo.script_pubkey} || C <- Coins];
                false -> undefined
            end,
            [{TxIdx, {Tx, AllPrevOuts}} | TxCtxAcc]
    end,
    expand_jobs(Rest, Flags, TxIdx + 1, [TxChecks | ChecksAcc], TxCtxAcc1).

%% BIP-341 Taproot is native witness v1 with a 32-byte program; only
%% sighash_taproot/7 reads AllPrevOuts. Skipping the list when no input
%% spends a Taproot output avoids allocating an O(N) prevout list for
%% legacy/SegWit-v0 transactions.
has_taproot_input([]) ->
    false;
has_taproot_input([#utxo{script_pubkey = <<16#51, 32, _:32/binary>>} | _]) ->
    true;
has_taproot_input([_ | Rest]) ->
    has_taproot_input(Rest).

expand_inputs([], [], _Flags, _TxIdx, _Idx, Acc) ->
    lists:reverse(Acc);
expand_inputs([In | Ins], [Coin | Coins], Flags, TxIdx, Idx, Acc) ->
    Witness = case In#tx_in.witness of
        undefined -> [];
        W -> W
    end,
    Check = #script_check{
        order = {TxIdx, Idx},
        n_in = Idx,
        flags = Flags,
        script_sig = In#tx_in.script_sig,
        script_pubkey = Coin#utxo.script_pubkey,
        witness = Witness,
        amount = Coin#utxo.value
    },
    expand_inputs(Ins, Coins, Flags, TxIdx, Idx + 1, [Check | Acc]).

%%% ===================================================================
%%% Bounded pool
%%% ===================================================================

run_pool(Checks, TxCtxs, NWorkers) ->
    NJobs = length(Checks),
    N = max(1, min(NWorkers, NJobs)),
    Tab = ets:new(beamchain_script_check_jobs,
                  [public, set, {read_concurrency, true}]),
    try
        TxTab = ets:new(beamchain_script_check_tx_ctx,
                        [public, set, {read_concurrency, true}]),
        try
            true = ets:insert(Tab, lists:zip(lists:seq(1, NJobs), Checks)),
            case TxCtxs of
                [] -> ok;
                _ -> true = ets:insert(TxTab, TxCtxs)
            end,
            %% Starts at 0 so the first add_get returns 1, matching ETS keys
            %% 1..NJobs. Putting 1 here skipped job 1 — a 1-input block would
            %% have accepted without running its only script check.
            Counter = atomics:new(1, [{signed, false}]),
            %% Per-job slot, set to ?PASSED by a worker only AFTER the check
            %% returned ok. Anything else (failed, in flight when a worker was
            %% killed, never claimed) is re-run by the caller if a worker dies.
            Done = atomics:new(NJobs, [{signed, false}]),
            EtsBytes = (ets:info(Tab, memory) + ets:info(TxTab, memory)) *
                       erlang:system_info(wordsize),
            Stats0 = #{workers => N,
                       jobs => NJobs,
                       ets_objects => ets:info(Tab, size),
                       tx_ctx_objects => ets:info(TxTab, size),
                       ets_bytes => EtsBytes,
                       max_heap_words => ?WORKER_MAX_HEAP_WORDS,
                       killed_workers => 0,
                       rerun_checks => 0},
            record_stats(Stats0),
            spawn_and_collect(Tab, TxTab, Counter, Done, N, NJobs, Stats0)
        after
            ets:delete(TxTab)
        end
    after
        ets:delete(Tab)
    end.

spawn_and_collect(Tab, TxTab, Counter, Done, N, NJobs, Stats0) ->
    SpawnOpts = [
        monitor,
        {max_heap_size, #{size => ?WORKER_MAX_HEAP_WORDS,
                          kill => true,
                          error_logger => false}}
    ],
    Monitors = lists:foldl(fun(_, Acc) ->
        {_Pid, Ref} = erlang:spawn_opt(fun() ->
            Fail = worker_drain(Tab, TxTab, Counter, Done, undefined, undefined),
            exit({check_ok, Fail})
        end, SpawnOpts),
        Acc#{Ref => true}
    end, #{}, lists:seq(1, N)),
    {Fail0, Killed, Crashes} = collect(Monitors, undefined, 0, []),
    Internal = count_internal(Done, NJobs),
    Fail = case {Killed, Crashes, Internal} of
        {0, [], 0} ->
            record_stats(Stats0),
            Fail0;
        _ ->
            %% Not a verdict yet. A worker killed at the heap guard (a
            %% resource limit), a worker that crashed (a bug in the worker
            %% path) and a check whose verify raised (INTERNAL) all leave
            %% checks without a recorded result. Re-run every check not
            %% marked PASSED, here, with no heap cap -- once. Failures
            %% already reported by healthy workers are re-derived too, so
            %% the min-{tx,in} reason is unchanged.
            Rerun = [I || I <- lists:seq(1, NJobs),
                          atomics:get(Done, I) =/= ?PASSED],
            {RerunFail, RerunInternal, _} = lists:foldl(fun(I, {FAcc, IAcc, TxCache}) ->
                [{I, Check}] = ets:lookup(Tab, I),
                {Res, TxCache1} = run_check(Check, TxTab, TxCache, false),
                case Res of
                    ok -> {FAcc, IAcc, TxCache1};
                    {error, Reason} ->
                        {min_fail(FAcc, {Check#script_check.order, Reason}),
                         IAcc, TxCache1};
                    {internal, Detail} ->
                        {FAcc, min_fail(IAcc, {Check#script_check.order,
                                               Detail}),
                         TxCache1}
                end
            end, {undefined, undefined, undefined}, Rerun),
            record_stats(Stats0#{killed_workers => Killed,
                                 crashed_workers => length(Crashes),
                                 internal_checks => Internal,
                                 rerun_checks => length(Rerun)}),
            logger:warning("script_check_queue: ~B worker(s) killed at the "
                           "~B-word heap guard, ~B crashed (~0p), ~B check(s) "
                           "INTERNAL; re-ran ~B of ~B checks synchronously "
                           "(a system fault is not a verdict)",
                           [Killed, ?WORKER_MAX_HEAP_WORDS, length(Crashes),
                            lists:sublist(Crashes, 3), Internal,
                            length(Rerun), NJobs]),
            case RerunInternal of
                undefined ->
                    ok;
                {Order, Detail} ->
                    %% INTERNAL twice for the same check: Core AbortNode.
                    beamchain_fatal:abort_node(
                      {script_internal, #{check => Order, detail => Detail}}),
                    error({script_internal, Detail})
            end,
            min_fail(Fail0, RerunFail)
    end,
    case Fail of
        undefined -> ok;
        {_Order, Reason} -> throw(Reason)
    end.

count_internal(Done, NJobs) ->
    lists:foldl(fun(I, N) ->
        case atomics:get(Done, I) of
            ?INTERNAL -> N + 1;
            _ -> N
        end
    end, 0, lists:seq(1, NJobs)).

worker_drain(Tab, TxTab, Counter, Done, TxCache, Acc) ->
    Idx = atomics:add_get(Counter, 1, 1),
    case ets:lookup(Tab, Idx) of
        [] ->
            Acc;
        [{Idx, Check}] ->
            {Res, TxCache1} = run_check(Check, TxTab, TxCache, true),
            Acc1 = case Res of
                ok ->
                    atomics:put(Done, Idx, ?PASSED),
                    Acc;
                {error, Reason} ->
                    min_fail(Acc, {Check#script_check.order, Reason});
                {internal, _Detail} ->
                    %% No result: the caller re-runs it (never a verdict).
                    atomics:put(Done, Idx, ?INTERNAL),
                    Acc
            end,
            worker_drain(Tab, TxTab, Counter, Done, TxCache1, Acc1)
    end.

%% Returns {MinFail, KilledCount, OtherCrashReasons}. A worker's DOWN
%% reason is only a verdict when it is {check_ok, _}.
collect(Map, Acc, Killed, Crashes) when map_size(Map) =:= 0 ->
    {Acc, Killed, lists:reverse(Crashes)};
collect(Map, Acc, Killed, Crashes) ->
    receive
        {'DOWN', Ref, process, _Pid, Reason} when is_map_key(Ref, Map) ->
            Map1 = maps:remove(Ref, Map),
            case Reason of
                {check_ok, Fail} ->
                    collect(Map1, min_fail(Acc, Fail), Killed, Crashes);
                killed ->
                    %% max_heap_size guard (or an external kill): resource,
                    %% not a script result.
                    collect(Map1, Acc, Killed + 1, Crashes);
                _ ->
                    collect(Map1, Acc, Killed, [Reason | Crashes])
            end
    end.

%% ok | {error, Reason} (SCRIPT_ERROR, a verdict) | {internal, Detail}
%% (a raise: never a verdict). Only throw/1 is a script result; an
%% error/exit-class exception is INTERNAL.
run_check(#script_check{check_fun = Fun}, _TxTab, TxCache, _ShouldGc)
  when is_function(Fun, 0) ->
    Res = try Fun() of
        ok -> ok;
        {error, _} = E -> E;
        true -> ok;
        false -> {error, {script_verify_failed, 0}}
    catch
        throw:Reason -> {error, Reason};
        error:{script_internal, D} -> {internal, D};
        Class:R -> {internal, {Class, R}}
    end,
    {Res, TxCache};
run_check(#script_check{order = {TxIdx, _}, n_in = Idx, flags = Flags,
                        script_sig = ScriptSig, script_pubkey = SPK,
                        witness = Witness, amount = Amount},
          TxTab, TxCache, ShouldGc) ->
    {Tx, Prev, TxCache1} = fetch_tx_ctx(TxTab, TxIdx, TxCache, ShouldGc),
    Checker = {Tx, Idx, Amount, Prev},
    Res = try beamchain_script:verify_script(ScriptSig, SPK, Witness, Flags,
                                             Checker) of
        true -> ok;
        false -> {error, {script_verify_failed, Idx}}
    catch
        error:{script_internal, D} -> {internal, D};
        Class:R -> {internal, {Class, R}}
    end,
    {Res, TxCache1}.

fetch_tx_ctx(_TxTab, TxIdx, {TxIdx, Tx, Prev} = Cache, _ShouldGc) ->
    {Tx, Prev, Cache};
fetch_tx_ctx(TxTab, TxIdx, undefined, _ShouldGc) ->
    [{TxIdx, {Tx, Prev}}] = ets:lookup(TxTab, TxIdx),
    {Tx, Prev, {TxIdx, Tx, Prev}};
fetch_tx_ctx(TxTab, TxIdx, {_OldTxIdx, _OldTx, _OldPrev}, ShouldGc) ->
    %% Drop old cached transaction reference before loading a new one so
    %% switching away from a large transaction can reclaim worker heap.
    fetch_tx_ctx_fresh(TxTab, TxIdx, ShouldGc).

fetch_tx_ctx_fresh(TxTab, TxIdx, ShouldGc) ->
    case ShouldGc of
        true -> maybe_gc_worker();
        false -> ok
    end,
    [{TxIdx, {Tx, Prev}}] = ets:lookup(TxTab, TxIdx),
    {Tx, Prev, {TxIdx, Tx, Prev}}.

maybe_gc_worker() ->
    case erlang:process_info(self(), total_heap_size) of
        {total_heap_size, Words} when Words > (?WORKER_MAX_HEAP_WORDS div 4) ->
            erlang:garbage_collect();
        _ ->
            ok
    end.

min_fail(undefined, F) -> F;
min_fail(F, undefined) -> F;
min_fail({O1, _} = A, {O2, _} = B) ->
    case O2 < O1 of
        true -> B;
        false -> A
    end.

clamp(N) ->
    max(1, min(N, ?MAX_SCRIPTCHECK_THREADS)).

cores() ->
    try erlang:system_info(dirty_cpu_schedulers) of
        D when is_integer(D), D > 0 -> D
    catch
        _:_ -> erlang:system_info(schedulers)
    end.

record_stats(Map) ->
    persistent_term:put(?STATS_KEY, Map).
