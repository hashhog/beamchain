-module(beamchain_config).
-behaviour(gen_server).

-compile({no_auto_import, [get/1]}).

-include("beamchain.hrl").
-include("beamchain_protocol.hrl").

%% Core HIGH_TX_FEE_PER_KB (wallet/wallet.h): COIN / 100 sat/kvB.
-define(HIGH_TX_FEE_PER_KB, 1000000).

%% API
-export([start_link/0,
         get/1,
         get/2,
         network/0,
         network_params/0,
         network_params/1,
         datadir/0,
         magic/0,
         txindex_enabled/0,
         fallbackfee_satvb/0,
         check_fallbackfee/0,
         parse_money/1,
         prune_enabled/0,
         prune_target/0,
         prune_manual_mode/0,
         dbcache_mb/0,
         dbcache_split_mb/1,
         maxmempool_bytes/0,
         mempool_full_rbf/0,
         txreconciliation/0,
         zmq_enabled/0,
         node_bloom_enabled/0,
         blockfilterindex_enabled/0,
         coinstatsindex_enabled/0,
         txospenderindex_enabled/0,
         rest_enabled/0,
         batch_mode/0,
         %% ASMap
         asmap_path/0,
         %% Proxy configuration
         proxy/0,
         onion_proxy/0,
         i2p_sam/0,
         listen_onion/0,
         torcontrol_addr/0,
         torcontrol_password/0,
         %% PayJoin (W119 FIX-67)
         payjoin_budget_ms/0,
         payjoin_require_token/0,
         %% Script-check pool (Core -par)
         scriptcheck_threads/0]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

-define(SERVER, ?MODULE).
-define(CONFIG_TABLE, beamchain_config_ets).

-record(state, {
    network     :: atom(),
    datadir     :: string(),
    config_map  :: map()
}).

%%% ===================================================================
%%% API
%%% ===================================================================

start_link() ->
    gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%% @doc Get a config value by key
-spec get(atom()) -> term() | undefined.
get(Key) ->
    get(Key, undefined).

%% @doc Script verification worker count. Core `-par`: 0 = auto (every
%% dirty-CPU scheduler), >0 = that many workers, <0 = leave |n| cores
%% free. Env `BEAMCHAIN_PAR` overrides config `par=`. Clamped to
%% [1, max_scriptcheck_threads()].
-spec scriptcheck_threads() -> pos_integer().
scriptcheck_threads() ->
    beamchain_script_check_queue:resolve_threads(par_raw()).

par_raw() ->
    case os:getenv("BEAMCHAIN_PAR") of
        false ->
            case get(par, 0) of
                N when is_integer(N) -> N;
                S when is_list(S) -> parse_par_int(S);
                B when is_binary(B) -> parse_par_int(binary_to_list(B));
                _ -> 0
            end;
        S ->
            parse_par_int(S)
    end.

parse_par_int(S) ->
    case catch list_to_integer(string:trim(S)) of
        N when is_integer(N) -> N;
        _ -> 0
    end.

%% @doc Get a config value by key with default. Returns the default if the
%% config gen_server has not initialised its ETS table yet (early boot or a
%% bare-module unit test), so a config read never crashes with badarg.
-spec get(atom(), term()) -> term().
get(Key, Default) ->
    case ets:whereis(?CONFIG_TABLE) of
        undefined -> Default;
        _ ->
            case ets:lookup(?CONFIG_TABLE, Key) of
                [{Key, Value}] -> Value;
                [] -> Default
            end
    end.

%% @doc Get current network atom
-spec network() -> atom().
network() ->
    get(network, mainnet).

%% @doc Get full network params record
-spec network_params() -> #network_params{}.
network_params() ->
    case get(network_params) of
        #network_params{} = P -> P;
        _ -> error(network_params_not_configured)
    end.

%% @doc Get data directory path
-spec datadir() -> string().
datadir() ->
    case get(datadir) of
        undefined -> error(datadir_not_configured);
        Dir -> Dir
    end.

%% @doc Get network magic bytes
-spec magic() -> binary().
magic() ->
    Params = get(network_params),
    case Params of
        #network_params{magic = Magic} -> Magic;
        _ -> error(network_params_not_configured)
    end.

%% @doc Check if transaction index is enabled.
%% Precedence: BEAMCHAIN_TXINDEX env var (also set by the --txindex CLI flag,
%% beamchain_cli:apply_opts/1) > config file `txindex=` > default.
%%
%% Default is OFF, matching Bitcoin Core's DEFAULT_TXINDEX = false
%% (index/txindex.h, init.cpp `-txindex`). It used to default ON, so every
%% block paid a per-tx tx_index put (and the tx_index CF compacted against
%% the UTXO CF) on nodes nobody queried by txid. The datadir carries a
%% per-index marker (beamchain_db: txindex_best / txindex_gap_from) so an
%% index left PARTIAL by an off period is reported unsynced by getindexinfo
%% instead of silently answering for some txids and not others.
-spec txindex_enabled() -> boolean().
txindex_enabled() ->
    case os:getenv("BEAMCHAIN_TXINDEX") of
        false -> txindex_conf_value(get(txindex, "0"));
        V -> txindex_conf_value(V)
    end.

%% @doc Core `-fallbackfee` (BTC/kvB, DEFAULT_FALLBACK_FEE = 0 = disabled),
%% returned as sat/vB. Env BEAMCHAIN_FALLBACKFEE overrides config `fallbackfee=`.
%% An unparsable value is refused at startup (check_fallbackfee/0 from init/1),
%% so reaching the error clause here means the startup gate was bypassed.
-spec fallbackfee_satvb() -> number().
fallbackfee_satvb() ->
    case fallbackfee_sat_kvb() of
        {ok, SatKvb} -> SatKvb / 1000;
        {error, Msg} -> error({invalid_fallbackfee, Msg})
    end.

%% {ok, sat/kvB} | {error, Core's startup error text}.
fallbackfee_sat_kvb() ->
    Raw = case os:getenv("BEAMCHAIN_FALLBACKFEE") of
        false -> get(fallbackfee, undefined);
        V -> V
    end,
    case Raw of
        undefined -> {ok, 0};
        _ ->
            case parse_money(Raw) of
                {ok, Sat} -> {ok, Sat};
                error ->
                    {error, iolist_to_binary(
                              io_lib:format("Invalid amount for -fallbackfee=<amount>: '~ts'",
                                            [Raw]))}
            end
    end.

%% @doc Core wallet.cpp startup handling of -fallbackfee: an amount ParseMoney
%% refuses stops startup; one above HIGH_TX_FEE_PER_KB (0.01 BTC/kvB) is kept
%% and only warned about.
-spec check_fallbackfee() -> ok | {warning, binary()} | {error, binary()}.
check_fallbackfee() ->
    case fallbackfee_sat_kvb() of
        {error, _} = E -> E;
        {ok, Sat} when Sat > ?HIGH_TX_FEE_PER_KB ->
            {warning, <<"-fallbackfee is set very high! This is the transaction "
                        "fee you may pay when fee estimates are not available.">>};
        {ok, _} -> ok
    end.

%% @doc Core ParseMoney (util/moneystr.cpp): BTC string -> satoshis. Trims
%% " \f\n\r\t\v"; then only digits with at most one '.', at most 8 decimals,
%% at most 10 whole digits, and a result inside MoneyRange (0..21e6 BTC).
%% No sign, no exponent, no internal space. "." / "1." / ".5" are accepted.
-spec parse_money(string() | binary()) -> {ok, non_neg_integer()} | error.
parse_money(B) when is_binary(B) -> parse_money(binary_to_list(B));
parse_money(S) when is_list(S) ->
    case lists:member(0, S) of
        true -> error;
        false ->
            case money_trim(S) of
                "" -> error;
                T -> money_whole(T, [])
            end
    end;
parse_money(_) -> error.

money_trim(S) ->
    IsWs = fun(C) -> lists:member(C, " \f\n\r\t\v") end,
    lists:reverse(lists:dropwhile(IsWs,
                                  lists:reverse(lists:dropwhile(IsWs, S)))).

money_whole([$. | T], W) -> money_frac(T, W, 0, 10000000);
money_whole([C | T], W) when C >= $0, C =< $9 -> money_whole(T, [C | W]);
money_whole([_ | _], _) -> error;
money_whole([], W) -> money_finish(lists:reverse(W), 0).

money_frac([C | T], W, U, M) when C >= $0, C =< $9, M > 0 ->
    money_frac(T, W, U + M * (C - $0), M div 10);
money_frac([], W, U, _) -> money_finish(lists:reverse(W), U);
money_frac(_, _, _, _) -> error.

money_finish(W, _) when length(W) > 10 -> error;
money_finish(W, U) ->
    Whole = case W of [] -> 0; _ -> list_to_integer(W) end,
    V = Whole * 100000000 + U,
    case V =< 21000000 * 100000000 of
        true -> {ok, V};
        false -> error
    end.

txindex_conf_value(V) when V =:= "1"; V =:= "true"; V =:= 1; V =:= true ->
    true;
txindex_conf_value(_) ->
    false.

%% @doc Check if pruning is enabled (manual or automatic).
%% Reads from config file (prune=<mb>) or env var (BEAMCHAIN_PRUNE=<mb>).
%% Set to 1 for manual-only pruning (only `pruneblockchain` RPC fires
%% prunes), to a value >=550 for automatic pruning at that MB target,
%% or to 0 to disable. Mirrors `bitcoin-core/src/init.cpp:524`.
-spec prune_enabled() -> boolean().
prune_enabled() ->
    prune_target_raw() > 0.

%% @doc Check if pruning is in manual-only mode (-prune=1).
%% In manual mode, automatic pruning never fires after block-connect;
%% the operator must call the `pruneblockchain` RPC explicitly.
-spec prune_manual_mode() -> boolean().
prune_manual_mode() ->
    prune_target_raw() =:= 1.

%% @doc Get effective prune target in MB.
%% Returns 0 if pruning is disabled or in manual-only mode (manual mode
%% has no automatic target — only the RPC handler triggers prunes).
%% Returns the (550-floored) MB target for automatic mode.
-spec prune_target() -> non_neg_integer().
prune_target() ->
    case prune_target_raw() of
        0 -> 0;
        1 -> 0;                       %% manual-only mode: no auto target
        N when N < 550 -> 550;        %% snap small auto values to 550 floor
        N -> N
    end.

%% @doc Raw -prune value as given by the operator (no floor enforcement).
%% Used internally to distinguish 0 (off) / 1 (manual) / >=550 (auto).
-spec prune_target_raw() -> non_neg_integer().
prune_target_raw() ->
    case os:getenv("BEAMCHAIN_PRUNE") of
        false ->
            case get(prune, "0") of
                S when is_list(S) ->
                    case catch list_to_integer(S) of
                        N when is_integer(N), N >= 0 -> N;
                        _ -> 0
                    end;
                N when is_integer(N), N >= 0 -> N;
                _ -> 0
            end;
        S ->
            case catch list_to_integer(S) of
                N when is_integer(N), N >= 0 -> N;
                _ -> 0
            end
    end.

%% Core MIN_DB_CACHE (node/caches.h:16), DEFAULT_KERNEL_CACHE (kernel/caches.h:13),
%% and beamchain's default IBD budget when --dbcache is omitted.
-define(MIN_DBCACHE_MB, 4).
-define(DEFAULT_DBCACHE_MB, 450).
-define(IBD_DBCACHE_MB, 4096).
-define(IBD_ROCKSDB_DEFAULT_MB, 256).

%% @doc Operator-requested total UTXO + RocksDB dbcache budget in MiB, clamped
%% up to Core's 4 MiB MIN_DB_CACHE floor, or `undefined` when unset (caller
%% then uses phase defaults via dbcache_split_mb/1). Precedence:
%% BEAMCHAIN_DBCACHE env var (set by --dbcache / -dbcache via
%% beamchain_cli:apply_opts/1) > config-file `dbcache=<mb>` > undefined.
-spec dbcache_mb() -> pos_integer() | undefined.
dbcache_mb() ->
    Parse = fun(S) ->
        case catch list_to_integer(string:trim(S)) of
            N when is_integer(N) -> max(?MIN_DBCACHE_MB, N);
            _ -> undefined
        end
    end,
    case os:getenv("BEAMCHAIN_DBCACHE") of
        false ->
            case get(dbcache, undefined) of
                undefined -> undefined;
                S when is_list(S) -> Parse(S);
                B when is_binary(B) -> Parse(binary_to_list(B));
                N when is_integer(N) -> max(?MIN_DBCACHE_MB, N);
                _ -> undefined
            end;
        S ->
            Parse(S)
    end.

%% @doc Split the effective total dbcache budget (in MiB) between the ETS UTXO
%% cache and the shared RocksDB LRU block cache for `Phase` (`ibd` or `steady`).
%% Guarantees `ets_mb + rocksdb_mb =:= total_mb` for every configured value and
%% for both omitted-flag defaults (4096 MiB during IBD, 450 MiB post-IBD).
-spec dbcache_split_mb(ibd | steady) ->
    #{total_mb := pos_integer(),
      ets_mb := pos_integer(),
      rocksdb_mb := pos_integer(),
      configured := boolean()}.
dbcache_split_mb(Phase) when Phase =:= ibd; Phase =:= steady ->
    case {dbcache_mb(), Phase} of
        {undefined, ibd} ->
            Total = ?IBD_DBCACHE_MB,
            Rocks = ?IBD_ROCKSDB_DEFAULT_MB,
            #{total_mb => Total,
              ets_mb => Total - Rocks,
              rocksdb_mb => Rocks,
              configured => false};
        {undefined, steady} ->
            split_total_dbcache_mb(?DEFAULT_DBCACHE_MB, false);
        {N, _} ->
            split_total_dbcache_mb(N, true)
    end.

split_total_dbcache_mb(Total0, Configured) ->
    Total = max(?MIN_DBCACHE_MB, Total0),
    Rocks = min(1024, max(1, Total div 4)),
    #{total_mb => Total,
      ets_mb => Total - Rocks,
      rocksdb_mb => Rocks,
      configured => Configured}.

%% @doc Core `-maxmempool=<MB>` as bytes. Core node/mempool_args.cpp:
%% max_size_bytes = MB * 1'000'000 (DEFAULT_MAX_MEMPOOL_SIZE_MB = 300).
%% Env BEAMCHAIN_MAXMEMPOOL (set by --maxmempool) > config `maxmempool=` >
%% default. A non-integer or negative value falls back to the default.
-spec maxmempool_bytes() -> non_neg_integer().
maxmempool_bytes() ->
    Parse = fun(S) ->
        case catch list_to_integer(string:trim(S)) of
            N when is_integer(N), N >= 0 -> N * 1000000;
            _ -> 300 * 1000000
        end
    end,
    case os:getenv("BEAMCHAIN_MAXMEMPOOL") of
        false ->
            case get(maxmempool, undefined) of
                S when is_list(S) -> Parse(S);
                B when is_binary(B) -> Parse(binary_to_list(B));
                N when is_integer(N), N >= 0 -> N * 1000000;
                _ -> 300 * 1000000
            end;
        S -> Parse(S)
    end.

%% @doc Check if full RBF is enabled.
%% Reads from config file (mempoolfullrbf=1) or env var (BEAMCHAIN_FULLRBF=1).
%% Defaults to true (enabled) since Bitcoin Core 28.0 behavior.
-spec mempool_full_rbf() -> boolean().
mempool_full_rbf() ->
    case os:getenv("BEAMCHAIN_FULLRBF") of
        "0" -> false;
        "false" -> false;
        false ->
            %% No env var, check config
            case get(mempoolfullrbf, "1") of
                "0" -> false;
                "false" -> false;
                0 -> false;
                false -> false;
                _ -> true  %% Default to enabled (Bitcoin Core 28.0+)
            end;
        _ -> true
    end.

%% @doc Whether BIP-330 transaction reconciliation (Erlay) is enabled.
%% Mirrors Bitcoin Core `-txreconciliation` (init.cpp:574), which defaults
%% to DEFAULT_TXRECONCILIATION_ENABLE == false (net_processing.h:40). Core
%% constructs its TxReconciliationTracker — and thus only sends SENDTXRCNCL
%% during the handshake — when this is explicitly enabled. We therefore
%% default OFF and only send sendtxrcncl when the operator opts in via
%% `txreconciliation=1` in the config file or BEAMCHAIN_TXRECONCILIATION=1.
-spec txreconciliation() -> boolean().
txreconciliation() ->
    case os:getenv("BEAMCHAIN_TXRECONCILIATION") of
        "1" -> true;
        "true" -> true;
        false ->
            %% No env var; check config file. Default OFF (Core default).
            case get(txreconciliation, "0") of
                "1" -> true;
                "true" -> true;
                1 -> true;
                true -> true;
                _ -> false
            end;
        _ -> false
    end.

%% @doc Check if any ZMQ notification topic is configured.
%% Returns true if any zmqpub* env var or config option is set.
-spec zmq_enabled() -> boolean().
zmq_enabled() ->
    ZmqEnvVars = [
        "BEAMCHAIN_ZMQPUBHASHBLOCK",
        "BEAMCHAIN_ZMQPUBHASHTX",
        "BEAMCHAIN_ZMQPUBRAWBLOCK",
        "BEAMCHAIN_ZMQPUBRAWTX",
        "BEAMCHAIN_ZMQPUBSEQUENCE"
    ],
    ZmqConfigKeys = [
        zmqpubhashblock,
        zmqpubhashtx,
        zmqpubrawblock,
        zmqpubrawtx,
        zmqpubsequence
    ],
    %% Check env vars first
    EnvEnabled = lists:any(fun(V) -> os:getenv(V) =/= false end, ZmqEnvVars),
    case EnvEnabled of
        true -> true;
        false ->
            %% Check config file
            lists:any(fun(K) -> get(K) =/= undefined end, ZmqConfigKeys)
    end.

%% @doc Check if NODE_BLOOM service is advertised to peers.
%% Reads from config file (peerbloomfilters=1) or env var
%% (BEAMCHAIN_PEERBLOOMFILTERS=1). Defaults to false (disabled), matching
%% Bitcoin Core's `DEFAULT_PEERBLOOMFILTERS = false` in
%% net_processing.h. When true, beamchain advertises NODE_BLOOM in its
%% version handshake services flag and honors BIP35 mempool requests;
%% when false, BIP35 mempool messages are rejected and peers sending
%% them are disconnected (mirrors net_processing.cpp::ProcessMessage's
%% NetMsgType::MEMPOOL gate).
-spec node_bloom_enabled() -> boolean().
node_bloom_enabled() ->
    case os:getenv("BEAMCHAIN_PEERBLOOMFILTERS") of
        "0" -> false;
        "false" -> false;
        false ->
            case get(peerbloomfilters, "0") of
                "1" -> true;
                "true" -> true;
                1 -> true;
                true -> true;
                _ -> false  %% Default to disabled (Core DEFAULT_PEERBLOOMFILTERS)
            end;
        _ -> true
    end.

%% @doc Check if the BIP-157/158 compact block filter index is enabled.
%% Reads from config file (blockfilterindex=1) or env var
%% (BEAMCHAIN_BLOCKFILTERINDEX=1).  Defaults to false (disabled),
%% matching Bitcoin Core's `-blockfilterindex` default.  When enabled,
%% beamchain advertises NODE_COMPACT_FILTERS in its version handshake
%% services flag and answers BIP-157 getcfilters/getcfheaders/
%% getcfcheckpt P2P queries from the persistent filter index.
-spec blockfilterindex_enabled() -> boolean().
blockfilterindex_enabled() ->
    case os:getenv("BEAMCHAIN_BLOCKFILTERINDEX") of
        "0" -> false;
        "false" -> false;
        false ->
            case get(blockfilterindex, "0") of
                "1" -> true;
                "true" -> true;
                "basic" -> true;
                1 -> true;
                true -> true;
                _ -> false
            end;
        _ -> true
    end.

%% @doc Check if the coinstatsindex is enabled.
%% Reads from the env var (BEAMCHAIN_COINSTATSINDEX=1) first, then the
%% config file (coinstatsindex=1). Defaults to false (disabled), matching
%% Bitcoin Core's DEFAULT_COINSTATSINDEX = false
%% (index/coinstatsindex.h:25, init.cpp:1919). When enabled, beamchain
%% maintains a per-height running UTXO-set MuHash3072 commitment + scalar
%% tallies on every block connect/disconnect, persisted in its own
%% RocksDB at <datadir>/indexes/coinstats, so gettxoutsetinfo can answer a
%% historical hash_or_height byte-exactly vs Core. When OFF the index
%% gen_server stays mounted but inert (no RocksDB, every add/remove a
%% no-op) so normal validation/sync is unchanged.
-spec coinstatsindex_enabled() -> boolean().
coinstatsindex_enabled() ->
    case os:getenv("BEAMCHAIN_COINSTATSINDEX") of
        "0" -> false;
        "false" -> false;
        false ->
            case get(coinstatsindex, "0") of
                "1" -> true;
                "true" -> true;
                1 -> true;
                true -> true;
                _ -> false
            end;
        _ -> true
    end.

%% @doc Check if the txospenderindex is enabled.
%% Reads from the env var (BEAMCHAIN_TXOSPENDERINDEX=1) first, then the
%% config file (txospenderindex=1). Defaults to false (disabled), matching
%% Bitcoin Core's DEFAULT_TXOSPENDERINDEX = false
%% (index/txospenderindex.h:24, init.cpp). When enabled, beamchain
%% maintains an outpoint -> spending-tx index on every block
%% connect/disconnect, persisted in its own RocksDB at
%% <datadir>/indexes/txospender, so the gettxspendingprevout RPC can answer
%% the CONFIRMED-spend path. When OFF the index gen_server is NOT started
%% (no RocksDB, every add/remove a no-op) so normal validation/sync is
%% unchanged and gettxspendingprevout falls back to the mempool-only path.
-spec txospenderindex_enabled() -> boolean().
txospenderindex_enabled() ->
    case os:getenv("BEAMCHAIN_TXOSPENDERINDEX") of
        "0" -> false;
        "false" -> false;
        false ->
            case get(txospenderindex, "0") of
                "1" -> true;
                "true" -> true;
                1 -> true;
                true -> true;
                _ -> false
            end;
        _ -> true
    end.

%% @doc Check if the REST HTTP server is enabled.
%% Reads from config file (rest=1) or env var (BEAMCHAIN_REST=1).
%% Defaults to false (disabled), matching Bitcoin Core's
%% `DEFAULT_REST_ENABLE = false` in init.cpp / httpserver.cpp.  When
%% enabled, beamchain binds the REST HTTP listener
%% (default RPC_PORT + 10) and serves the GET-only `/rest/*` endpoints
%% documented in `bitcoin-core/doc/REST-interface.md`.  When disabled,
%% the listener is never started and `/rest/*` requests are refused at
%% the TCP layer.
-spec rest_enabled() -> boolean().
rest_enabled() ->
    case os:getenv("BEAMCHAIN_REST") of
        "0" -> false;
        "false" -> false;
        false ->
            case get(rest, "0") of
                "1" -> true;
                "true" -> true;
                1 -> true;
                true -> true;
                _ -> false  %% Default to disabled (Core DEFAULT_REST_ENABLE)
            end;
        _ -> true
    end.

%% @doc One-shot batch mode: true when the VM was started to run a single
%% offline job to completion (today: `beamchain import-utxo`) rather than
%% to serve as a daemon.
%%
%% A batch job needs the storage + validation core (db, sig cache,
%% chainstate) and nothing that talks to the outside world.  Booting the
%% full node supervision tree for a one-shot import bound the RPC listener
%% on the network's default RPC port, which is both pointless (nobody can
%% usefully call a process that halts when the import finishes) and
%% actively harmful: on a host already running a node on that port the
%% import aborts with `{listener_bind_failed, rpc, 8332, eaddrinuse}`
%% before a single coin is read.  beamchain_node_sup consults this to
%% build the reduced child list.
%%
%% Set by beamchain_cli via the `batch_mode` application env BEFORE
%% application:ensure_all_started/1, so it is readable from
%% beamchain_node_sup:init/1.  Deliberately NOT a beamchain.conf key or a
%% BEAMCHAIN_* env var: this is a property of the command being run, not
%% of the node's configuration, and a daemon must never be able to
%% inherit it (that would silently start a node with no RPC).
-spec batch_mode() -> boolean().
batch_mode() ->
    application:get_env(beamchain, batch_mode, false) =:= true.

%% @doc Get SOCKS5 proxy configuration for general outbound connections.
%% Format: "socks5://host:port" or "host:port" (default port 9050).
%% Set via BEAMCHAIN_PROXY env var or proxy= config option.
-spec proxy() -> undefined | #{host := string(), port := inet:port_number()}.
proxy() ->
    case os:getenv("BEAMCHAIN_PROXY") of
        false ->
            case get(proxy) of
                undefined -> undefined;
                Addr -> parse_proxy_addr(Addr, 9050)
            end;
        Addr ->
            parse_proxy_addr(Addr, 9050)
    end.

%% @doc Get Tor SOCKS5 proxy configuration for .onion addresses.
%% Format: "host:port" (default 127.0.0.1:9050).
%% Set via BEAMCHAIN_ONION env var or onion= config option.
%% Falls back to general proxy if not set.
-spec onion_proxy() -> undefined | #{host := string(), port := inet:port_number()}.
onion_proxy() ->
    case os:getenv("BEAMCHAIN_ONION") of
        false ->
            case get(onion) of
                undefined -> proxy();  %% Fall back to general proxy
                Addr -> parse_proxy_addr(Addr, 9050)
            end;
        Addr ->
            parse_proxy_addr(Addr, 9050)
    end.

%% @doc Get I2P SAM bridge configuration.
%% Format: "host:port" (default 127.0.0.1:7656).
%% Set via BEAMCHAIN_I2PSAM env var or i2psam= config option.
-spec i2p_sam() -> undefined | #{host := string(), port := inet:port_number()}.
i2p_sam() ->
    case os:getenv("BEAMCHAIN_I2PSAM") of
        false ->
            case get(i2psam) of
                undefined -> undefined;
                Addr -> parse_proxy_addr(Addr, 7656)
            end;
        Addr ->
            parse_proxy_addr(Addr, 7656)
    end.

%% @doc Check if listening for inbound Tor connections is enabled.
%% When enabled, the node will generate a Tor hidden service.
%% Set via BEAMCHAIN_LISTENONION=1 env var or listenonion=1 config option.
-spec listen_onion() -> boolean().
listen_onion() ->
    case os:getenv("BEAMCHAIN_LISTENONION") of
        "1" -> true;
        "true" -> true;
        false ->
            case get(listenonion) of
                "1" -> true;
                "true" -> true;
                1 -> true;
                true -> true;
                _ -> false
            end;
        _ -> false
    end.

%% @doc Get the Tor control port address.
%% Format: "host:port" (default 127.0.0.1:9051).
%% Set via BEAMCHAIN_TORCONTROL env var or torcontrol= config option.
%% Returns undefined if listen_onion is disabled.
%%
%% Bitcoin Core reference: torcontrol.cpp DEFAULT_TOR_CONTROL.
-spec torcontrol_addr() -> undefined | #{host := string(), port := inet:port_number()}.
torcontrol_addr() ->
    case os:getenv("BEAMCHAIN_TORCONTROL") of
        false ->
            case get(torcontrol) of
                undefined -> #{host => "127.0.0.1", port => 9051};
                Addr -> parse_proxy_addr(Addr, 9051)
            end;
        Addr ->
            parse_proxy_addr(Addr, 9051)
    end.

%% @doc Get the Tor control password for HASHEDPASSWORD authentication.
%% Set via BEAMCHAIN_TORPASSWORD env var or torpassword= config option.
%% Returns undefined if no password is configured (NULL/SAFECOOKIE used instead).
%%
%% Bitcoin Core reference: torcontrol.cpp gArgs.GetArg("-torpassword").
-spec torcontrol_password() -> undefined | string().
torcontrol_password() ->
    case os:getenv("BEAMCHAIN_TORPASSWORD") of
        false ->
            case get(torpassword) of
                undefined -> undefined;
                "" -> undefined;
                P when is_list(P) -> P;
                P when is_binary(P) -> binary_to_list(P)
            end;
        "" -> undefined;
        P -> P
    end.

%% @doc Get the path to the ASMap file, or undefined if not configured.
%% Set via -asmap=<path> in the config file or BEAMCHAIN_ASMAP env var.
%% A relative path is resolved relative to the datadir.
%% Returns the path as a string, or undefined if no asmap is configured.
%%
%% Bitcoin Core reference: init.cpp "-asmap=<file>" AddArg.
-spec asmap_path() -> string() | undefined.
asmap_path() ->
    RawPath = case os:getenv("BEAMCHAIN_ASMAP") of
        false -> get(asmap, undefined);
        Val   -> Val
    end,
    case RawPath of
        undefined -> undefined;
        "" -> undefined;
        P when is_list(P) ->
            %% Resolve relative paths against the datadir
            case filename:pathtype(P) of
                relative ->
                    DataDir = case get(datadir) of
                        undefined -> ".";
                        D -> D
                    end,
                    filename:join(DataDir, P);
                _ ->
                    P
            end;
        P when is_binary(P) ->
            asmap_path_helper(binary_to_list(P))
    end.

asmap_path_helper(P) ->
    case filename:pathtype(P) of
        relative ->
            DataDir = case get(datadir) of
                undefined -> ".";
                D -> D
            end,
            filename:join(DataDir, P);
        _ ->
            P
    end.

%% Parse proxy address string into map.
%% Supports formats: "host:port", "socks5://host:port", "host"
parse_proxy_addr(Addr, DefaultPort) when is_list(Addr) ->
    %% Strip protocol prefix if present
    Addr2 = case lists:prefix("socks5://", Addr) of
        true -> lists:nthtail(9, Addr);
        false -> Addr
    end,
    case string:split(Addr2, ":") of
        [Host, PortStr] ->
            case catch list_to_integer(PortStr) of
                Port when is_integer(Port), Port > 0, Port < 65536 ->
                    #{host => Host, port => Port};
                _ ->
                    #{host => Addr2, port => DefaultPort}
            end;
        [Host] ->
            #{host => Host, port => DefaultPort}
    end;
parse_proxy_addr(Addr, DefaultPort) when is_binary(Addr) ->
    parse_proxy_addr(binary_to_list(Addr), DefaultPort);
parse_proxy_addr(_, _) ->
    undefined.

%%% ===================================================================
%%% PayJoin (W119 FIX-67)
%%% ===================================================================

%% G18 — per-request wall-clock budget in milliseconds. Default 25_000
%% (set inside beamchain_payjoin_server; the config hook here lets
%% deployments override without code changes). Returns undefined to
%% leave the server module's default in force.
-spec payjoin_budget_ms() -> pos_integer() | undefined.
payjoin_budget_ms() ->
    case get(payjoin_budget_ms, undefined) of
        undefined -> undefined;
        N when is_integer(N), N > 0 -> N;
        _ -> undefined
    end.

%% G30 — when true, the receiver REQUIRES a `?token=<hex>` query
%% parameter on every POST /payjoin and rejects requests without one.
%% Defaults to false (lenient mode) for backwards compatibility with
%% FIX-65 round-trip clients that pre-date the token scheme.
%% The conf parser stores every value as a string, so
%% `payjoin_require_token=1` arrives here as "1"; accept it (and "true")
%% the way the other conf booleans in this module do.
-spec payjoin_require_token() -> boolean().
payjoin_require_token() ->
    case get(payjoin_require_token, false) of
        true   -> true;
        1      -> true;
        "1"    -> true;
        "true" -> true;
        <<"1">>    -> true;
        <<"true">> -> true;
        _      -> false
    end.

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

init([]) ->
    %% Create ETS table for fast config reads from any process.
    %%
    %% Guarded, exactly as beamchain_db:805 and beamchain_wallet:628 already
    %% guard their named tables. ?CONFIG_TABLE is `public', so anything in the
    %% VM may have created it first -- under eunit several test fixtures stand
    %% one up to seed a datadir before the server exists. An unguarded ets:new/2
    %% then raises badarg *inside gen_server init/1*, which kills the calling
    %% eunit test process; eunit treats that as an unexpected termination and
    %% CANCELS the entire remaining run. That single crash is why 97 of
    %% beamchain's 140 test modules never executed.
    case ets:info(?CONFIG_TABLE) of
        undefined ->
            ets:new(?CONFIG_TABLE,
                    [named_table, set, public, {read_concurrency, true}]);
        _ -> ok
    end,

    Network = determine_network(),
    DataDir = determine_datadir(Network),
    ConfigFile = determine_conffile(DataDir),

    %% Ensure data directory exists
    ok = filelib:ensure_dir(filename:join(DataDir, "dummy")),

    %% Load config from file if it exists
    ConfigMap = load_config_file(ConfigFile),

    %% Build network params
    Params = network_params(Network),

    %% Store everything in ETS for fast reads
    ets:insert(?CONFIG_TABLE, {network, Network}),
    ets:insert(?CONFIG_TABLE, {datadir, DataDir}),
    ets:insert(?CONFIG_TABLE, {network_params, Params}),

    %% Store all config file values
    maps:foreach(fun(K, V) ->
        ets:insert(?CONFIG_TABLE, {K, V})
    end, ConfigMap),

    %% Store port overrides.  Priority: env var > application env > config file.
    case os:getenv("BEAMCHAIN_P2P_PORT") of
        false ->
            case application:get_env(beamchain, p2pport) of
                {ok, P2PPort} when is_integer(P2PPort) ->
                    ets:insert(?CONFIG_TABLE, {p2pport, P2PPort});
                _ -> ok
            end;
        P2PStr ->
            case catch list_to_integer(P2PStr) of
                P2PPort when is_integer(P2PPort) ->
                    ets:insert(?CONFIG_TABLE, {p2pport, P2PPort});
                _ -> ok
            end
    end,
    case os:getenv("BEAMCHAIN_RPC_PORT") of
        false ->
            case application:get_env(beamchain, rpcport) of
                {ok, RPCPort} when is_integer(RPCPort) ->
                    ets:insert(?CONFIG_TABLE, {rpcport, RPCPort});
                _ -> ok
            end;
        RPCStr ->
            case catch list_to_integer(RPCStr) of
                RPCPort when is_integer(RPCPort) ->
                    ets:insert(?CONFIG_TABLE, {rpcport, RPCPort});
                _ -> ok
            end
    end,

    %% --rpcbind=<addr> (CLI, via application env) overrides rpcbind= from
    %% the config file. Unset in both = loopback (beamchain_rpc:rpc_bind_ip/1).
    case application:get_env(beamchain, rpcbind) of
        {ok, RPCBind} when is_list(RPCBind), RPCBind =/= "" ->
            ets:insert(?CONFIG_TABLE, {rpcbind, RPCBind});
        _ -> ok
    end,

    %% --metricsbind=<addr> (CLI, via application env) overrides
    %% metricsbind= from the config file. Unset in both = loopback
    %% (beamchain_metrics:metrics_bind_ip/1).
    case application:get_env(beamchain, metricsbind) of
        {ok, MetricsBind} when is_list(MetricsBind), MetricsBind =/= "" ->
            ets:insert(?CONFIG_TABLE, {metricsbind, MetricsBind});
        _ -> ok
    end,

    %% W119 FIX-64: RPC HTTPS termination cert+key paths.
    %% CLI (apply_opts via application:set_env) overrides config file.
    case application:get_env(beamchain, rpc_tls_cert) of
        {ok, CertPath} when is_list(CertPath), CertPath =/= "" ->
            ets:insert(?CONFIG_TABLE, {rpc_tls_cert, CertPath});
        _ -> ok
    end,
    case application:get_env(beamchain, rpc_tls_key) of
        {ok, KeyPath} when is_list(KeyPath), KeyPath =/= "" ->
            ets:insert(?CONFIG_TABLE, {rpc_tls_key, KeyPath});
        _ -> ok
    end,

    State = #state{
        network = Network,
        datadir = DataDir,
        config_map = ConfigMap
    },
    %% Core wallet.cpp refuses to start on an unparsable -fallbackfee.
    case check_fallbackfee() of
        ok -> {ok, State};
        {warning, Warn} ->
            logger:warning("~ts", [Warn]),
            io:format(standard_error, "Warning: ~ts~n", [Warn]),
            {ok, State};
        {error, Msg} ->
            io:format(standard_error, "Error: ~ts~n", [Msg]),
            {stop, {invalid_fallbackfee, Msg}}
    end.

handle_call({get, Key, Default}, _From, State) ->
    Value = case ets:lookup(?CONFIG_TABLE, Key) of
        [{Key, V}] -> V;
        [] -> Default
    end,
    {reply, Value, State};

handle_call(_Request, _From, State) ->
    {reply, {error, unknown_request}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

%%% ===================================================================
%%% Internal functions
%%% ===================================================================

%% @doc Determine which network to use.
%% Priority: env var > application env > default (mainnet)
determine_network() ->
    case os:getenv("BEAMCHAIN_NETWORK") of
        false ->
            case application:get_env(beamchain, network) of
                {ok, Net} -> validate_network(Net);
                undefined -> mainnet
            end;
        NetStr ->
            validate_network(list_to_atom(string:lowercase(NetStr)))
    end.

%% @doc Determine data directory.
%% Priority: env var > application env > default (~/.beamchain)
determine_datadir(Network) ->
    BaseDir = case os:getenv("BEAMCHAIN_DATADIR") of
        false ->
            case application:get_env(beamchain, datadir) of
                {ok, Dir} when Dir =/= undefined -> Dir;
                _ -> default_datadir()
            end;
        Dir -> Dir
    end,
    %% Append network subdirectory for non-mainnet
    case Network of
        mainnet -> BaseDir;
        _ -> filename:join(BaseDir, atom_to_list(Network))
    end.

default_datadir() ->
    Home = os:getenv("HOME", "/tmp"),
    filename:join(Home, ".beamchain").

%% @doc Resolve the path of beamchain.conf.
%% Priority: env var (BEAMCHAIN_CONF) > application env (conffile,
%% set by --conf=) > legacy fixed path under datadir.
%% Mirrors bitcoind's GetConfigFile() / -conf= handling in init.cpp.
determine_conffile(DataDir) ->
    case os:getenv("BEAMCHAIN_CONF") of
        false ->
            case application:get_env(beamchain, conffile) of
                {ok, Path} when is_list(Path), Path =/= "" -> Path;
                _ -> filename:join(DataDir, "beamchain.conf")
            end;
        Path -> Path
    end.

validate_network(mainnet)  -> mainnet;
validate_network(testnet)  -> testnet;
validate_network(testnet4) -> testnet4;
validate_network(regtest)  -> regtest;
validate_network(signet)   -> signet;
validate_network(Other)    -> error({unknown_network, Other}).

%% @doc Load config from a Bitcoin Core-style INI file
load_config_file(Path) ->
    case file:read_file(Path) of
        {ok, Binary} ->
            parse_config(binary_to_list(Binary));
        {error, enoent} ->
            #{};
        {error, Reason} ->
            logger:warning("Failed to read config file ~s: ~p", [Path, Reason]),
            #{}
    end.

parse_config(Content) ->
    Lines = string:split(Content, "\n", all),
    lists:foldl(fun parse_config_line/2, #{}, Lines).

parse_config_line(Line, Acc) ->
    Trimmed = string:trim(Line),
    case Trimmed of
        "" -> Acc;
        [$# | _] -> Acc;      %% comment
        [$; | _] -> Acc;      %% comment
        [$[ | _] -> Acc;      %% section header, ignore for now
        _ ->
            case string:split(Trimmed, "=") of
                [Key, Value] ->
                    K = list_to_atom(string:trim(Key)),
                    V = string:trim(Value),
                    Acc#{K => V};
                _ ->
                    Acc
            end
    end.

%% @doc Return network parameters for the given network
-spec network_params(atom()) -> #network_params{}.
network_params(mainnet) ->
    #network_params{
        name = mainnet,
        magic = ?MAINNET_MAGIC,
        default_port = 8333,
        rpc_port = 8332,
        genesis_hash = hexstr_to_bin(
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
        dns_seeds = [
            "seed.bitcoin.sipa.be",
            "dnsseed.bluematt.me",
            "dnsseed.bitcoin.dashjr-list-of-p2p-nodes.us",
            "seed.bitcoinstats.com",
            "seed.bitcoin.jonasschnelli.ch",
            "seed.btc.petertodd.net",
            "seed.bitcoin.sprovoost.nl",
            "dnsseed.emzy.de",
            "seed.bitcoin.wiz.biz"
        ],
        %% Fixed-seed fallback (Core vFixedSeeds, IPv4-only routable set).
        %% Dialled only when DNS seeding is empty/failed AND the address book
        %% is still empty (see maybe_add_fixed_seeds/1 in the peer manager).
        fixed_seeds = [
            "2.121.116.198:8333",
            "3.86.179.235:8333",
            "4.2.51.251:8333",
            "5.2.23.226:8333",
            "12.11.29.34:8333",
            "14.49.142.41:8333",
            "18.27.125.103:8333",
            "23.93.18.82:8333",
            "24.16.202.74:8333",
            "27.83.109.113:8333",
            "31.41.23.249:8333",
            "34.65.45.157:8333",
            "35.78.97.86:8333",
            "37.15.61.236:8333",
            "38.52.3.192:8333",
            "40.160.1.232:8333",
            "44.223.26.178:8333",
            "45.19.130.200:8333",
            "46.126.216.3:8333",
            "47.90.137.13:8333",
            "50.4.123.66:8333",
            "51.154.0.142:8333",
            "52.182.185.242:8333",
            "60.241.1.72:8333",
            "62.34.57.141:8333",
            "63.247.147.166:8333",
            "64.23.97.128:8333",
            "65.94.134.253:8333",
            "66.35.84.14:8333",
            "67.4.139.122:8333",
            "68.61.69.53:8333",
            "69.4.94.226:8333",
            "70.44.20.24:8333",
            "71.56.178.136:8333",
            "72.88.192.74:8333",
            "73.42.33.255:8333",
            "74.48.195.218:8333",
            "75.80.3.4:8333",
            "76.124.35.108:8333",
            "77.38.72.37:8333"
        ],
        bip34_height = 227931,
        bip65_height = 388381,
        bip66_height = 363725,
        segwit_height = 481824,
        taproot_height = 709632,
        pow_limit = hexstr_to_bin(
            "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        pow_allow_min_diff = false,
        subsidy_halving = ?SUBSIDY_HALVING_INTERVAL,
        bech32_hrp = "bc"
    };

network_params(testnet) ->
    #network_params{
        name = testnet,
        magic = ?TESTNET_MAGIC,
        default_port = 18333,
        rpc_port = 18332,
        genesis_hash = hexstr_to_bin(
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"),
        dns_seeds = [
            "testnet-seed.bitcoin.jonasschnelli.ch",
            "seed.tbtc.petertodd.net",
            "seed.testnet.bitcoin.sprovoost.nl",
            "testnet-seed.bluematt.me"
        ],
        fixed_seeds = [],
        bip34_height = 21111,
        bip65_height = 581885,
        bip66_height = 330776,
        segwit_height = 834624,
        taproot_height = 0,   %% active from genesis on testnet3
        pow_limit = hexstr_to_bin(
            "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        pow_allow_min_diff = true,
        subsidy_halving = ?SUBSIDY_HALVING_INTERVAL,
        bech32_hrp = "tb"
    };

network_params(testnet4) ->
    #network_params{
        name = testnet4,
        magic = ?TESTNET4_MAGIC,
        default_port = 48333,
        rpc_port = 48332,
        genesis_hash = hexstr_to_bin(
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"),
        dns_seeds = [
            "seed.testnet4.bitcoin.sprovoost.nl",
            "seed.testnet4.wiz.biz"
        ],
        fixed_seeds = [],
        bip34_height = 1,
        bip65_height = 1,
        bip66_height = 1,
        segwit_height = 1,
        taproot_height = 1,
        pow_limit = hexstr_to_bin(
            "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        pow_allow_min_diff = true,
        subsidy_halving = ?SUBSIDY_HALVING_INTERVAL,
        bech32_hrp = "tb"
    };

network_params(regtest) ->
    #network_params{
        name = regtest,
        magic = ?REGTEST_MAGIC,
        default_port = 18444,
        rpc_port = 18443,
        genesis_hash = hexstr_to_bin(
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"),
        dns_seeds = [],
        %% Regtest MUST carry an empty fixed-seed list (Core clears
        %% vFixedSeeds for regtest) so the fallback can never fire there.
        fixed_seeds = [],
        bip34_height = 1,
        bip65_height = 1,
        bip66_height = 1,
        segwit_height = 1,
        taproot_height = 1,
        pow_limit = hexstr_to_bin(
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        pow_allow_min_diff = true,
        subsidy_halving = 150,
        bech32_hrp = "bcrt"
    };

network_params(signet) ->
    #network_params{
        name = signet,
        magic = ?SIGNET_MAGIC,
        default_port = 38333,
        rpc_port = 38332,
        genesis_hash = hexstr_to_bin(
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"),
        dns_seeds = [
            "seed.signet.bitcoin.sprovoost.nl"
        ],
        fixed_seeds = [],
        bip34_height = 1,
        bip65_height = 1,
        bip66_height = 1,
        segwit_height = 1,
        taproot_height = 1,
        pow_limit = hexstr_to_bin(
            "00000377ae000000000000000000000000000000000000000000000000000000"),
        pow_allow_min_diff = false,
        subsidy_halving = ?SUBSIDY_HALVING_INTERVAL,
        bech32_hrp = "tb"
    }.

%% @doc Convert a hex string to binary (assumes even-length, lowercase or upper)
hexstr_to_bin(HexStr) ->
    hexstr_to_bin(HexStr, <<>>).

hexstr_to_bin([], Acc) ->
    Acc;
hexstr_to_bin([H1, H2 | Rest], Acc) ->
    Byte = (hex_digit(H1) bsl 4) bor hex_digit(H2),
    hexstr_to_bin(Rest, <<Acc/binary, Byte>>).

hex_digit(C) when C >= $0, C =< $9 -> C - $0;
hex_digit(C) when C >= $a, C =< $f -> C - $a + 10;
hex_digit(C) when C >= $A, C =< $F -> C - $A + 10.
