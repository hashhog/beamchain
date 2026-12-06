-module(beamchain_dbcache_rss_cap_tests).

%%% Post-IBD memory ceiling for --dbcache (and default when omitted).
%%%
%%% Verifies:
%%%   1. With --dbcache omitted (like the live mainnet unit), post-IBD caps
%%%      the SUM of the ETS UTXO cache and the shared RocksDB LRU at 450 MiB
%%%      (338 MiB ETS + 112 MiB RocksDB), and scales max_cache_entries down.
%%%   2. With --dbcache=<MiB> set (both < 450, e.g. 200, and > 450, e.g. 800,
%%%      plus sub-4 MiB clamping to Core's 4 MiB MIN_DB_CACHE floor), post-IBD
%%%      caps ETS + RocksDB LRU at the configured total.
%%%   3. Post-IBD maybe_evict_cache enforces max_cache_bytes (not just entry
%%%      count), evicting clean UTXOs while keeping every coin in RocksDB.
%%%   4. Booting on an already-recent chain tip (< 24h old) applies the
%%%      steady-state post-IBD cap immediately without waiting for a new block.
%%%   5. Effective cap (total + ETS/RocksDB split) is logged once at start
%%%      and once at the IBD-to-steady transition.

-include_lib("eunit/include/eunit.hrl").
-include("beamchain.hrl").

-export([log/2]).

-define(MIB, (1024 * 1024)).
-define(SAVED_ENVS,
        ["BEAMCHAIN_DBCACHE", "BEAMCHAIN_DATADIR",
         "BEAMCHAIN_NETWORK", "BEAMCHAIN_CONF"]).

dbcache_rss_cap_test_() ->
    {foreach,
     fun save_env/0,
     fun restore_env/1,
     [
      {"omitted --dbcache caps post-IBD ETS + RocksDB LRU sum at 450 MiB",
       {timeout, 60, fun omitted_dbcache_post_ibd_sum_cap/0}},
      {"--dbcache=200 caps post-IBD ETS + RocksDB LRU sum at 200 MiB",
       {timeout, 60, fun configured_dbcache_200_post_ibd_sum_cap/0}},
      {"--dbcache=800 caps post-IBD ETS + RocksDB LRU sum at 800 MiB",
       {timeout, 60, fun configured_dbcache_800_post_ibd_sum_cap/0}},
      {"--dbcache below 4 MiB clamps to Core's 4 MiB floor (ETS + RocksDB)",
       {timeout, 60, fun configured_dbcache_min_floor_4mb_sum_cap/0}},
      {"post-IBD eviction enforces max_cache_bytes on large-script UTXOs",
       {timeout, 60, fun post_ibd_evicts_clean_ets_entries_by_bytes/0}},
      {"maybe_evict_cache trims by bytes even when entry count is under limit",
       {timeout, 60, fun evict_trims_by_bytes_under_entry_limit/0}},
      {"restarting on a recent (<24h) tip applies steady-state cap at boot",
       {timeout, 60, fun restart_at_recent_tip_applies_steady_cap_at_boot/0}},
      {"logs effective cap once at start and once at IBD-to-steady transition",
       {timeout, 60, fun logs_effective_cap_at_start_and_ibd_exit/0}}
     ]}.

%%% ===================================================================
%%% Cases
%%% ===================================================================

omitted_dbcache_post_ibd_sum_cap() ->
    with_node(undefined, genesis_only, fun(_Dir) ->
        ?assertEqual(false, beamchain_chainstate:is_synced()),
        connect_block_with_ts(1, erlang:system_time(second), fun(_) -> ok end),
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        {EtsCap, RocksCap} = live_caps_bytes(),
        ?assertEqual(RocksCap, beamchain_db:coins_db_cache_bytes()),
        ?assertEqual(450 * ?MIB, EtsCap + RocksCap),
        ?assertEqual(112 * ?MIB, RocksCap),
        ?assertEqual(338 * ?MIB, EtsCap),
        MaxEntries = element(8, sys:get_state(beamchain_chainstate)),
        ?assert(MaxEntries > 0),
        ?assert(MaxEntries < 2000000)
    end).

configured_dbcache_200_post_ibd_sum_cap() ->
    with_node("200", genesis_only, fun(_Dir) ->
        {IbdEts, IbdRocks} = live_caps_bytes(),
        ?assertEqual(200 * ?MIB, IbdEts + IbdRocks),
        connect_block_with_ts(1, erlang:system_time(second), fun(_) -> ok end),
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        {EtsCap, RocksCap} = live_caps_bytes(),
        ?assertEqual(50 * ?MIB, RocksCap),
        ?assertEqual(150 * ?MIB, EtsCap),
        ?assertEqual(200 * ?MIB, EtsCap + RocksCap),
        ?assertEqual(RocksCap, beamchain_db:coins_db_cache_bytes()),
        {RpcEts, RpcRocks} = rpc_chainstate_caps_bytes(),
        ?assertEqual(EtsCap, RpcEts),
        ?assertEqual(RocksCap, RpcRocks)
    end).

configured_dbcache_800_post_ibd_sum_cap() ->
    with_node("800", genesis_only, fun(_Dir) ->
        connect_block_with_ts(1, erlang:system_time(second), fun(_) -> ok end),
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        {EtsCap, RocksCap} = live_caps_bytes(),
        ?assertEqual(200 * ?MIB, RocksCap),
        ?assertEqual(600 * ?MIB, EtsCap),
        ?assertEqual(800 * ?MIB, EtsCap + RocksCap),
        ?assertEqual(RocksCap, beamchain_db:coins_db_cache_bytes())
    end).

configured_dbcache_min_floor_4mb_sum_cap() ->
    with_node("2", genesis_only, fun(_Dir) ->
        connect_block_with_ts(1, erlang:system_time(second), fun(_) -> ok end),
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        {EtsCap, RocksCap} = live_caps_bytes(),
        ?assertEqual(1 * ?MIB, RocksCap),
        ?assertEqual(3 * ?MIB, EtsCap),
        ?assertEqual(4 * ?MIB, EtsCap + RocksCap),
        ?assertEqual(RocksCap, beamchain_db:coins_db_cache_bytes())
    end).

post_ibd_evicts_clean_ets_entries_by_bytes() ->
    with_node("8", genesis_only, fun(_Dir) ->
        Now = erlang:system_time(second),
        connect_block_with_ts(1, Now - 60, fun(_) -> ok end),
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        connect_large_utxo_blocks(Now),

        MemAfter = beamchain_chainstate:cache_memory_usage(),
        EntriesAfter = ets:info(beamchain_utxo_cache, size),
        ?assert(MemAfter =< 6 * ?MIB),
        {EtsCap, RocksCap} = live_caps_bytes(),
        ?assertEqual(6 * ?MIB, EtsCap),
        ?assertEqual(2 * ?MIB, RocksCap),
        ?assert(EntriesAfter < 2000),
        ?assert(EntriesAfter > 0),
        assert_large_utxos_resolvable()
    end).

evict_trims_by_bytes_under_entry_limit() ->
    with_node(undefined, genesis_only, fun(_Dir) ->
        Now = erlang:system_time(second),
        connect_block_with_ts(1, Now - 60, fun(_) -> ok end),
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        %% Force max_cache_bytes=6 MiB while leaving max_cache_entries=10M so
        %% maybe_flush fires on ETS word-heap bytes while Size << 10M.
        sys:replace_state(beamchain_chainstate,
                          fun(S) ->
                              S2 = setelement(7, S, 6 * ?MIB),
                              setelement(8, S2, 10000000)
                          end),
        %% Connect 3,000 on-heap (<=64B) coins/block and stop IMMEDIATELY on the
        %% first block that crosses 6 MiB (block 9 at 24,000 coins ~6.5 MiB), so
        %% trailing blocks cannot mask a full-table wipe.
        OnHeapSpk = binary:copy(<<16#51>>, 60),
        AddOnHeapCoins = fun(H) ->
            lists:foreach(
              fun(I) ->
                  Txid = <<H:32, I:32, 16#bb:8, 0:184>>,
                  U = #utxo{value = 1000 + I,
                            script_pubkey = <<OnHeapSpk/binary, H:16, I:16>>,
                            is_coinbase = false,
                            height = H},
                  beamchain_chainstate:add_utxo(Txid, 0, U)
              end,
              lists:seq(1, 3000))
        end,
        TotalInserted = connect_until_evict_or_limit(2, 11, Now, AddOnHeapCoins, 0),
        MemAfter = beamchain_chainstate:cache_memory_usage(),
        EntriesAfter = ets:info(beamchain_utxo_cache, size),
        TargetBytes = (6 * ?MIB * 3) div 4,
        ?assert(MemAfter =< TargetBytes),
        %% Must trim to the ~75% window (~4.4 MiB / ~16k entries), NOT wipe to 0.
        ?assert(MemAfter >= 3 * ?MIB),
        ?assert(EntriesAfter >= 10000),
        ?assert(EntriesAfter < TotalInserted)
    end).

connect_until_evict_or_limit(H, MaxH, _Now, _AddFun, Inserted) when H > MaxH ->
    Inserted;
connect_until_evict_or_limit(H, MaxH, Now, AddFun, Inserted0) ->
    connect_block_with_ts(H, Now - 60 + H, AddFun),
    Inserted = Inserted0 + 3000,
    case ets:info(beamchain_utxo_cache, size) < Inserted of
        true ->
            %% Eviction fired on this block; inspect state right here without
            %% connecting any trailing blocks.
            Inserted;
        false ->
            connect_until_evict_or_limit(H + 1, MaxH, Now, AddFun, Inserted)
    end.

connect_large_utxo_blocks(Now) ->
    %% Add 2,000 coins of ~4 KiB each across 10 post-IBD blocks (~8.5 MiB
    %% in ETS > 6 MiB EtsCap, while 2,000 << entry-count limit).
    BigSpk = binary:copy(<<16#51>>, 4096),
    AddLargeCoins = fun(H) ->
        lists:foreach(
          fun(I) ->
              Txid = <<H:32, I:32, 16#aa:8, 0:184>>,
              U = #utxo{value = 1000 + I,
                        script_pubkey = <<BigSpk/binary, H:16, I:16>>,
                        is_coinbase = false,
                        height = H},
              beamchain_chainstate:add_utxo(Txid, 0, U)
          end,
          lists:seq(1, 200))
    end,
    lists:foreach(
      fun(H) ->
          connect_block_with_ts(H, Now - 60 + H, AddLargeCoins)
      end,
      lists:seq(2, 11)).

assert_large_utxos_resolvable() ->
    lists:foreach(
      fun(H) ->
          TxidFirst = <<H:32, 1:32, 16#aa:8, 0:184>>,
          TxidLast = <<H:32, 200:32, 16#aa:8, 0:184>>,
          ?assertMatch({ok, #utxo{height = H}},
                       beamchain_chainstate:get_utxo(TxidFirst, 0)),
          ?assertMatch({ok, #utxo{height = H}},
                       beamchain_chainstate:get_utxo(TxidLast, 0))
      end,
      lists:seq(2, 11)).

restart_at_recent_tip_applies_steady_cap_at_boot() ->
    with_node(undefined, recent_tip, fun(_Dir) ->
        %% No blocks connected after start_link/0: tip was already <24h old.
        ?assertEqual(true, beamchain_chainstate:is_synced()),
        {EtsCap, RocksCap} = live_caps_bytes(),
        ?assertEqual(112 * ?MIB, RocksCap),
        ?assertEqual(338 * ?MIB, EtsCap),
        ?assertEqual(450 * ?MIB, EtsCap + RocksCap),
        ?assertEqual(RocksCap, beamchain_db:coins_db_cache_bytes())
    end).

logs_effective_cap_at_start_and_ibd_exit() ->
    Self = self(),
    HandlerId = beamchain_dbcache_log_capture,
    #{level := PrevPrimaryLevel} = logger:get_primary_config(),
    HandlerCfg = #{level => info,
                   config => #{pid => Self}},
    _ = logger:remove_handler(HandlerId),
    ok = logger:set_primary_config(level, info),
    ok = logger:add_handler(HandlerId, ?MODULE, HandlerCfg),
    try
        with_node(undefined, genesis_only, fun(_Dir) ->
            StartLogs = drain_logs(),
            StartCapLines = [M || M <- StartLogs,
                                  string:find(M, "effective dbcache cap") =/= nomatch],
            ?assertEqual(1, length(StartCapLines)),
            [StartLine] = StartCapLines,
            ?assertNotEqual(nomatch, string:find(StartLine, "4096 MiB")),
            ?assertNotEqual(nomatch, string:find(StartLine, "3840 MiB")),
            ?assertNotEqual(nomatch, string:find(StartLine, "256 MiB")),

            Now = erlang:system_time(second),
            connect_block_with_ts(1, Now - 10, fun(_) -> ok end),
            ExitLogs = drain_logs(),
            ExitCapLines = [M || M <- ExitLogs,
                                 string:find(M, "leaving IBD") =/= nomatch,
                                 string:find(M, "450 MiB") =/= nomatch,
                                 string:find(M, "338 MiB") =/= nomatch,
                                 string:find(M, "112 MiB") =/= nomatch],
            ?assertEqual(1, length(ExitCapLines)),

            %% Subsequent steady-state blocks do not re-log the transition.
            connect_block_with_ts(2, Now - 5, fun(_) -> ok end),
            SteadyLogs = drain_logs(),
            ReExitLines = [M || M <- SteadyLogs,
                                string:find(M, "leaving IBD") =/= nomatch],
            ?assertEqual([], ReExitLines)
        end)
    after
        _ = logger:remove_handler(HandlerId),
        _ = logger:set_primary_config(level, PrevPrimaryLevel)
    end.

%%% ===================================================================
%%% Logger handler callback
%%% ===================================================================

log(#{msg := Msg}, #{config := #{pid := Pid}}) ->
    Formatted = case Msg of
        {report, R} -> io_lib:format("~p", [R]);
        {string, S} -> S;
        {Fmt, Args} -> io_lib:format(Fmt, Args)
    end,
    Pid ! {captured_log, lists:flatten(Formatted)},
    ok;
log(_, _) ->
    ok.

drain_logs() ->
    receive
        {captured_log, Line} -> [Line | drain_logs()]
    after 0 ->
        []
    end.

%%% ===================================================================
%%% Harness helpers
%%% ===================================================================

save_env() ->
    [{K, os:getenv(K)} || K <- ?SAVED_ENVS].

restore_env(Saved) ->
    stop_services(),
    lists:foreach(
      fun({K, false}) -> os:unsetenv(K);
         ({K, V})     -> os:putenv(K, V)
      end,
      Saved),
    application:unset_env(beamchain, datadir),
    application:unset_env(beamchain, network),
    ok.

with_node(DbCacheEnv, SeedMode, Fun) ->
    stop_services(),
    BaseDir = filename:absname("_build/test/dbcache_rss_cap_tmp"),
    TmpDir = filename:join(
               BaseDir,
               "run_" ++ integer_to_list(erlang:unique_integer([positive]))),
    ok = filelib:ensure_dir(filename:join(TmpDir, "dummy")),
    lists:foreach(fun os:unsetenv/1, ?SAVED_ENVS),
    case DbCacheEnv of
        undefined -> ok;
        Val -> os:putenv("BEAMCHAIN_DBCACHE", Val)
    end,
    application:ensure_all_started(crypto),
    application:ensure_all_started(rocksdb),
    application:set_env(beamchain, datadir, TmpDir),
    application:set_env(beamchain, network, regtest),
    {module, beamchain_validation} = code:ensure_loaded(beamchain_validation),
    ok = meck:new(beamchain_validation, [no_link, passthrough]),
    ok = meck:expect(beamchain_validation, connect_block,
                     fun(_Block, Height, _Prev, _Params) ->
                         case persistent_term:get(dbcache_test_utxo_hook, undefined) of
                             undefined -> ok;
                             Hook -> Hook(Height)
                         end,
                         ok
                     end),
    try
        {ok, _} = beamchain_config:start_link(),
        {ok, _} = beamchain_db:start_link(),
        seed_chain(SeedMode),
        {ok, _} = beamchain_chainstate:start_link(),
        Fun(TmpDir)
    after
        persistent_term:erase(dbcache_test_utxo_hook),
        stop_services(),
        os:cmd("rm -rf " ++ TmpDir)
    end.

seed_chain(genesis_only) ->
    Genesis = beamchain_chain_params:genesis_block(regtest),
    GenesisHash = Genesis#block.hash,
    ok = beamchain_db:store_block(Genesis, 0),
    ok = beamchain_db:store_block_index(0, GenesisHash,
                                        Genesis#block.header, <<0, 0, 0, 1>>, 3),
    ok = beamchain_db:set_chain_tip(GenesisHash, 0),
    ok = beamchain_db:set_header_tip(GenesisHash, 0);
seed_chain(recent_tip) ->
    seed_chain(genesis_only),
    Genesis = beamchain_chain_params:genesis_block(regtest),
    RecentTs = erlang:system_time(second) - 60,
    B1 = make_block(Genesis#block.hash, 1, RecentTs),
    ok = beamchain_db:store_block(B1, 1),
    ok = beamchain_db:store_block_index(1, B1#block.hash,
                                        B1#block.header, <<0, 0, 0, 2>>, 3),
    ok = beamchain_db:set_chain_tip(B1#block.hash, 1),
    ok = beamchain_db:set_header_tip(B1#block.hash, 1).

connect_block_with_ts(Height, Timestamp, UtxoHook) ->
    {ok, {PrevHash, PrevHeight}} = beamchain_chainstate:get_tip(),
    ?assertEqual(Height - 1, PrevHeight),
    Block = make_block(PrevHash, Height, Timestamp),
    persistent_term:put(dbcache_test_utxo_hook, UtxoHook),
    try
        ?assertEqual(ok, beamchain_chainstate:connect_block(Block))
    after
        persistent_term:erase(dbcache_test_utxo_hook)
    end.

make_block(PrevHash, Height, Timestamp) ->
    Header = #block_header{
        version = 4,
        prev_hash = PrevHash,
        merkle_root = <<Height:256>>,
        timestamp = Timestamp,
        bits = 16#207fffff,
        nonce = Height
    },
    Hash = beamchain_serialize:block_hash(Header),
    Coinbase = #transaction{
        version = 1,
        inputs = [#tx_in{
            prev_out = #outpoint{hash = <<0:256>>, index = 16#ffffffff},
            script_sig = <<Height:32/little>>,
            sequence = 16#ffffffff,
            witness = []
        }],
        outputs = [#tx_out{value = 5000000000, script_pubkey = <<16#51>>}],
        locktime = 0
    },
    #block{header = Header, transactions = [Coinbase], hash = Hash}.

live_caps_bytes() ->
    Meta = beamchain_chainstate:get_chainstate_meta(),
    EtsCap = maps:get(coins_tip_cache_bytes, Meta),
    DbState = sys:get_state(beamchain_db),
    BlockCache = element(9, DbState),
    RocksCap = rocksdb:cache_info(BlockCache, capacity),
    {EtsCap, RocksCap}.

rpc_chainstate_caps_bytes() ->
    {ok_raw_json, Bin} = beamchain_rpc:rpc_getchainstates(),
    Decoded = jsx:decode(Bin, [return_maps]),
    [Entry] = maps:get(<<"chainstates">>, Decoded),
    {maps:get(<<"coins_tip_cache_bytes">>, Entry),
     maps:get(<<"coins_db_cache_bytes">>, Entry)}.

stop_services() ->
    catch gen_server:stop(beamchain_chainstate),
    catch meck:unload(beamchain_validation),
    catch beamchain_db:stop(),
    catch gen_server:stop(beamchain_config),
    lists:foreach(
      fun(T) ->
          case ets:info(T) of
              undefined -> ok;
              _ -> ets:delete(T)
          end
      end,
      [beamchain_utxo_cache, beamchain_utxo_dirty, beamchain_utxo_fresh,
       beamchain_utxo_spent, beamchain_chain_meta]),
    ok.
