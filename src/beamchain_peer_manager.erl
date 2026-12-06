-module(beamchain_peer_manager).
-behaviour(gen_server).

%% Manages the pool of peer connections.
%%
%% Maintains an ETS table of active peers indexed by pid and address.
%% Monitors all peer processes and cleans up on exit. Acts as the
%% handler for peer callbacks (peer_connected, peer_disconnected, etc).
%%
%% Eclipse attack protections (Bitcoin Core parity):
%% - Strict outbound netgroup diversity: max 1 outbound per netgroup
%% - Anchor connections: persist 2 block-relay-only peers across restarts
%% - Inbound eviction: evict least-useful peer when at capacity

-include("beamchain.hrl").
-include("beamchain_protocol.hrl").
%% Required for the ets:fun2ms/1 parse transform used by find_peer_by_address/1.
%% Without this include, ets:fun2ms is a stub function that throws badarg at
%% runtime (see commit 45dc51f4, which added the fun2ms call but forgot the
%% transform header — peer_manager crashed on every connect_tick as a result).
-include_lib("stdlib/include/ms_transform.hrl").

%% Dialyzer suppressions for false positives:
%% try_anchor_connections/1, attempt_connection/3: can_connect returns boolean()
%%   but dialyzer flags the true branch after our ets:select fix; the eviction
%%   functions are called transitively through check_inbound_internal.
%% Eviction functions (select_peer_to_evict, select_eviction_victim, etc.):
%%   called from check_inbound_internal which dialyzer may still flag as dead
%%   because it cascades from the find_peer_by_address analysis.
-dialyzer({nowarn_function, [try_anchor_connections/1,
                              connect_pinned_peers/2,
                              attempt_connection/3,
                              check_inbound_internal/2,
                              has_netgroup_diversity/2,
                              do_connect/3,
                              select_peer_to_evict/0,
                              select_eviction_victim/1,
                              protect_by_netgroup/2,
                              protect_by_ping/2,
                              compare_ping/2,
                              protect_by_tx_time/2,
                              protect_by_block_time/2,
                              drop_first_n/2,
                              evict_from_largest_netgroup/1]}).

%% API
-export([start_link/0,
         connect_to/2,
         %% Self-address advertisement (Core mapLocalHost / MaybeSendAddr):
         %% getnetworkinfo.localaddresses.
         local_addresses/0,
         get_peers/0,
         get_peer/1,
         peer_count/0,
         outbound_count/0,
         inbound_count/0,
         disconnect_peer/1,
         resolve_dns_seeds/0,
         is_banned/1,
         is_whitelisted/1,
         check_inbound/1,
         %% Node-global P2P-active flag (Core CConnman fNetworkActive /
         %% setnetworkactive RPC). Surfaced read-only as getnetworkinfo.networkactive.
         set_network_active/1,
         get_network_active/0,
         broadcast/2,
         broadcast/3,
         announce_block/2,
         announce_tx/1,
         request_addresses/1,
         %% addnode added-node list (Core m_added_nodes parity)
         add_added_node/1,
         remove_added_node/1,
         get_added_nodes/0,
         %% Misbehavior and banning
         misbehaving/3,
         get_ban_list/0,
         set_ban/3,
         clear_ban/1,
         %% Stale peer tracking
         update_peer_height/2,
         mark_getheaders_sent/1,
         mark_headers_received/1,
         update_ping_latency/2,
         notify_tip_updated/0,
         %% ASMap
         get_mapped_as/1,
         asmap_health_check/0]).

%% Exposed for testing (BIP35 mempool inv chunking; BIP-339 inv type selection)
-export([chunk_inv_items/2, inv_items_from_pairs/2, getheaders_limit/2]).

%% Exposed for testing (getdata per-inv-type serving decision)
-export([getdata_tx_msg/4, getdata_block_msg/2, getdata_cmpct_msg/3,
         handle_getdata_msg/2]).
%% Data requests are served in the requesting peer's process (BC-S).
-export([serve_peer_request/3, serve_getdata_item/2, getdata_items/1]).

%% Exposed for testing (BIP-130 announce branching)
-export([pick_announce_msg/3]).

%% Exposed for testing (fixed-seed fallback: Core vFixedSeeds parity)
-export([parse_fixed_seeds/2, fixed_seed_addrs/0,
         should_fire_fixed_seeds/6]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2]).

%% W104 anti-eclipse (P2P feeler + getaddr guards): test-only entry points so
%% beamchain_w104_feeler_tests can drive the real guard code rather than a copy.
-ifdef(TEST).
-export([getaddr_cap/1,
         spend_addr_tokens/5,
         count_outbound_for_budget/0,
         maybe_open_feeler/1,
         test_ensure_peer_table/0,
         test_insert_peer/4,
         test_send_periodic_getheaders/0,
         test_check_stale_peers/1,
         test_peer_message/3,
         test_stale_tip_detected/1,
         test_stale_peer_pass/2,
         test_outbound_target/1,
         test_set_peer_info/2,
         test_get_token_bucket/1,
         test_set_token_bucket/3,
         test_handle_addr/3,
         test_handle_addrv2/3,
         test_handle_getaddr/2,
         test_peer_field/2,
         load_bans/1,
         clamp_addr_timestamp/2]).
-endif.

-define(SERVER, ?MODULE).
-define(PEER_TABLE, beamchain_peers).
-define(BANNED_PEERS_TABLE, banned_peers).
%% addnode added-node list (Bitcoin Core CConnman::m_added_nodes /
%% m_added_node_params, net.cpp). The persistent operator INTENT to keep a
%% peer connected, distinct from the live ?PEER_TABLE of currently-connected
%% peers. `addnode add` records the normalized "host:port" string here and
%% `addnode remove` deletes it; the dedup / absent checks back the -23 / -24
%% RPC error codes. Public + owned by the manager so it survives peer churn,
%% mirroring ?BANNED_PEERS_TABLE.
-define(ADDED_NODES_TABLE, beamchain_added_nodes).
-define(MISBEHAVIOR_TABLE, peer_misbehavior).

%% Misbehavior scoring thresholds
-define(BAN_THRESHOLD, 100).
-define(DEFAULT_BAN_DURATION, 86400).  %% 24 hours in seconds
%% Misbehaviour discouragements are bounded the way Core bounds them:
%% BanMan::m_discouraged is a CRollingBloomFilter{50000, 0.000001}
%% (banman.h), so once 50000 addresses are discouraged the oldest ones roll
%% out.  ?DISCOURAGED_INDEX is an ordered_set of {BanExpiry, IP} holding
%% only the misbehaviour-originated rows of ?BANNED_PEERS_TABLE, oldest
%% expiry first, so eviction is ets:first/1 and never touches an
%% operator's setban rows (Core's m_banned is a separate, unbounded map).
-define(MAX_DISCOURAGED, 50000).
-define(DISCOURAGED_INDEX, banned_peers_discouraged_idx).
%% banned.json is dumped at most once per ?BAN_DUMP_DELAY_MS, never
%% synchronously per event (Core: DUMP_BANS_INTERVAL in net.h schedules
%% BanMan::DumpBanlist).  Leading edge: the first change after a quiet
%% period dumps on the next message, so an isolated discouragement is on
%% disk as promptly as before; a burst is coalesced into one dump per
%% interval.  A failed dump is logged and retried instead of crashing the
%% shared peer manager.
-define(BAN_DUMP_DELAY_MS, 60000).

%% Connection limits (matches Bitcoin Core)
-define(MAX_INBOUND_DEFAULT, 125).
-define(MAX_ANCHOR_CONNECTIONS, 2).

%% Misbehavior score values (Bitcoin Core compatible)
-define(MISBEHAVIOR_INVALID_BLOCK, 100).       %% instant ban
-define(MISBEHAVIOR_INVALID_TX, 10).
-define(MISBEHAVIOR_UNCONNECTING_HEADERS, 20).
-define(MISBEHAVIOR_INVALID_COMPACT_BLOCK, 100).
-define(MISBEHAVIOR_BLOCK_DOWNLOAD_STALL, 50).
-define(MISBEHAVIOR_UNREQUESTED_DATA, 5).

%% Connection loop intervals
-define(CONNECT_INTERVAL, 500).        %% 500ms between connection attempts
-define(CONNECT_INTERVAL_SLOW, 10000). %% 10s when at target count
-define(CONNECT_INTERVAL_FAST, 3000).  %% 3s when below minimum

%% Inbound eviction: number of peers to protect per category
-define(EVICTION_PROTECT_BY_NETGROUP, 4).
-define(EVICTION_PROTECT_BY_PING, 8).
-define(EVICTION_PROTECT_BY_TX_TIME, 4).
-define(EVICTION_PROTECT_BY_BLOCK_TIME, 4).

%% Stale peer eviction (Bitcoin Core parity)
-define(STALE_CHECK_INTERVAL, 45000).        %% 45 seconds
-define(STALE_TIP_THRESHOLD, 1800).          %% 30 minutes in seconds
-define(HEADERS_RESPONSE_TIMEOUT, 120000).   %% 2 minutes in milliseconds
-define(PING_TIMEOUT, 1200000).              %% 20 minutes in milliseconds
-define(MIN_CONNECT_TIME_FOR_EVICTION, 30).  %% 30 seconds
%% Core net_processing.cpp ConsiderEviction timers (seconds): an outbound
%% peer may stay behind our tip CHAIN_SYNC_TIMEOUT, then gets one getheaders
%% and HEADERS_RESPONSE_TIME to answer before it is disconnected.
-define(CHAIN_SYNC_TIMEOUT, (20 * 60)).                %% Core CHAIN_SYNC_TIMEOUT
-define(HEADERS_RESPONSE_TIME, (2 * 60)).              %% Core HEADERS_RESPONSE_TIME
-define(MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT, 4).

%% Stale tip detection (Bitcoin Core: TipMayBeStale / CheckForStaleTipAndEvictPeers)
-define(STALE_TIP_CHECK_INTERVAL, 600000).   %% 10 minutes in milliseconds
-define(STALE_TIP_AGE_THRESHOLD, 1800).      %% 30 minutes: 3 * nPowTargetSpacing
-define(PERIODIC_HEADER_INTERVAL, 300000).   %% 5 minutes: periodic getheaders

%% ASMap health-check interval: 3600 s (Bitcoin Core does not have a
%% strict equivalent; this mirrors the once-per-hour cadence used by
%% the Core diagnostic log line "Loaded asmap with N unique ASNs").
-define(ASMAP_HEALTH_CHECK_INTERVAL, 3600000). %% 1 hour in milliseconds
%% Top-N ASNs reported in the health log.
-define(ASMAP_HEALTH_TOP_N, 10).

%% Cold-start DNS warm-up: hold the connect_tick loop for up to this long on
%% startup so that DNS seed resolution has a chance to populate addrman /
%% discovered before we start burning through stale peers.dets entries at the
%% 500ms fast-connect cadence. First completed DNS resolution (or this
%% deadline, whichever fires first) releases the connect_tick loop.
-define(DNS_WARMUP_TIMEOUT, 30000).          %% 30 seconds

%% Fixed-seed fallback grace (Bitcoin Core net.cpp:2614,
%% `GetTime() > start + 1min`): give DNS / -addnode / -seednode 60s to
%% populate the address book before falling back on the hard-coded seeds.
%% When DNS is disabled and there is no other peer source, the fallback
%% fires immediately instead (net.cpp:2620 `!dnsseed && !use_seednodes`).
-define(FIXED_SEED_GRACE, 60).               %% 60 seconds (in seconds)

%% Self-address advertisement timer (Core MaybeSendAddr runs every
%% SendMessages pass; we check once a minute, which is fine against the 24h
%% Poisson mean and bounds the post-IBD first-send delay to ~1 min).
-define(LOCAL_ADDR_TICK_MS, 60000).

-record(peer_entry, {
    pid         :: pid(),
    address     :: {inet:ip_address(), inet:port_number()},
    direction   :: inbound | outbound,
    %% full_relay | block_relay for the persistent outbound peers; `feeler`
    %% for the short-lived anti-eclipse probe (Core ConnectionType::FEELER,
    %% which is OFF the full-relay/block-relay slot budget — see
    %% count_outbound_for_budget/0).
    conn_type   :: full_relay | block_relay | feeler,
    mon_ref     :: reference(),
    connected   :: boolean(),    %% true after handshake complete
    connect_time :: non_neg_integer(),  %% connection start time
    info = #{}  :: map(),        %% version, services, user_agent, etc
    misbehavior_score = 0 :: non_neg_integer(),  %% accumulated misbehavior score
    %% Eviction metrics
    min_ping_time = infinity :: number() | infinity,
    last_block_time = 0 :: non_neg_integer(),
    last_tx_time = 0 :: non_neg_integer(),
    keyed_netgroup = 0 :: non_neg_integer(),  %% hash of netgroup
    %% Stale peer tracking
    best_height = 0 :: non_neg_integer(),     %% peer's best known height
    %% Last block hash this peer announced (headers / inv / cmpctblock /
    %% block) that has not yet been resolved to a height. Core
    %% CNodeState::hashLastUnknownBlock, set by UpdateBlockAvailability and
    %% resolved by ProcessBlockAvailability once the hash is in our block
    %% index (net_processing.cpp). Resolution happens in the stale-peer pass,
    %% never on the message path.
    announced_hash = undefined :: binary() | undefined,
    %% Core CNodeState::m_chain_sync (net_processing.cpp ConsiderEviction):
    %%   chain_sync_timeout  — unix second at which the peer must have caught
    %%                         up (0 = not tracking);
    %%   chain_sync_work_height — our tip height when the timeout was armed
    %%                         (m_work_header);
    %%   chain_sync_sent_getheaders — the one getheaders challenge from
    %%                         m_work_header->pprev has been sent;
    %%   chain_sync_protect  — m_protect: up to 4 outbound full-relay peers
    %%                         that have shown our tip are never evicted for
    %%                         chain sync.
    chain_sync_timeout = 0 :: non_neg_integer(),
    chain_sync_work_height = undefined :: non_neg_integer() | undefined,
    chain_sync_sent_getheaders = false :: boolean(),
    chain_sync_protect = false :: boolean(),
    last_headers_time = 0 :: non_neg_integer(), %% last headers response time
    pending_getheaders = false :: boolean(),  %% waiting for headers response
    getheaders_sent_at = 0 :: non_neg_integer(), %% when getheaders was sent
    ping_latency = 0 :: non_neg_integer(),    %% last measured ping latency (ms)
    network_type = ipv4 :: ipv4 | ipv6 | tor | i2p | cjdns,  %% network type
    %% BIP-130: peer signaled sendheaders → announce new tips with the
    %% `headers` message rather than `inv`. Mirrors Core
    %% net_processing.cpp::CNodeState::fPreferHeaders. Updated by the
    %% {peer_sendheaders, Pid} message dispatched from beamchain_peer.
    wants_headers = false :: boolean(),
    %% W99 G2: ban-exemption flags mirroring Bitcoin Core
    %% net_processing.cpp:5083-5088.
    %%   noban  — peer was granted NoBan permission (whitelist/config);
    %%            never ban, never discourage.
    %%   manual — peer was added via addnode / connect_to API;
    %%            never ban, never discourage.
    noban  = false :: boolean(),
    manual = false :: boolean(),
    %% W104 anti-eclipse: inbound addr/addrv2 rate-limit token bucket
    %% (Bitcoin Core Peer::m_addr_token_bucket / m_addr_token_timestamp,
    %% net_processing.cpp ProcessAddrs:5644). One token is spent per
    %% processed address; the bucket refills at MAX_ADDR_RATE_PER_SECOND
    %% (0.1/s) capped at MAX_ADDR_PROCESSING_TOKEN_BUCKET (1000). The same
    %% per-peer bucket is shared by the addr AND addrv2 handlers so a flood
    %% cannot bypass the limit by switching message type.
    %%
    %% Core initialises the bucket to 1.0 and tops it up by +MAX_ADDR_TO_SEND
    %% (1000) the ONE time WE send the peer a getaddr (net_processing.cpp:3767).
    %% beamchain sends getaddr exactly once, on the {peer_connected} edge for
    %% outbound peers (handle_info {peer_connected,...} -> send getaddr), so we
    %% mirror Core exactly: bucket starts at the 10x-scaled 1.0 == 10 and is
    %% bumped by 10*1000 == 10000 on that single getaddr-send.
    %%
    %% Stored at 10x integer scale (see MAX_ADDR_RATE_PER_SECOND_NUM/DEN in
    %% beamchain_protocol.hrl) to avoid floats: 10 == 1.0 token, 10000 ==
    %% MAX_ADDR_PROCESSING_TOKEN_BUCKET tokens.
    addr_token_bucket = 10 :: integer(),                %% 1.0 token * 10 scale
    addr_token_ts = 0 :: non_neg_integer(),             %% ms of last refill
    %% W104 anti-eclipse: answer only the FIRST getaddr per connection
    %% (Bitcoin Core Peer::m_getaddr_recvd, net_processing.cpp:4833). A
    %% repeated getaddr from the same peer is ignored — this discourages
    %% "addr stamping" where a peer repeatedly probes our address table.
    getaddr_recvd = false :: boolean()
}).

-record(state, {
    %% Our random nonce for self-connection detection across peers
    our_nonce   :: non_neg_integer(),
    %% Address -> ban_until (erlang:system_time(second))
    banned = #{} :: #{term() => non_neg_integer()},
    %% Addresses discovered from DNS seeds [{IP, Port}]
    discovered = [] :: [{inet:ip_address(), inet:port_number()}],
    %% Whether DNS resolution is in progress
    dns_pending = false :: boolean(),
    %% Connection loop timer reference
    connect_timer :: reference() | undefined,
    %% Set of /16 netgroups we're connected to (for diversity)
    %% For outbound: strict 1 per netgroup
    outbound_netgroups = sets:new([{version, 2}]) :: sets:set(term()),
    %% Listening socket for inbound connections
    listen_socket :: gen_tcp:socket() | undefined,
    %% Acceptor process
    acceptor :: pid() | undefined,
    %% Max inbound connections (default 125, like Bitcoin Core)
    max_inbound :: non_neg_integer(),
    %% Anchor connections: addresses to connect to on startup
    anchors = [] :: [{inet:ip_address(), inet:port_number()}],
    %% Secret for keyed netgroup hashing
    netgroup_secret :: binary(),
    %% Data directory for anchor file
    datadir :: string(),
    %% banned.json is behind the in-memory ban table and a dump_bans
    %% message is scheduled (see ?BAN_DUMP_DELAY_MS).
    bans_dirty = false :: boolean(),
    ban_dump_timer :: reference() | undefined,
    %% erlang:monotonic_time(millisecond) of the last dump attempt.
    last_ban_dump :: integer() | undefined,
    %% Stale peer check timer
    stale_check_timer :: reference() | undefined,
    %% Stale tip detection: when our chain tip last advanced (erlang:system_time(second))
    last_tip_update :: non_neg_integer(),
    %% Timer for periodic stale tip check
    stale_tip_timer :: reference() | undefined,
    %% Timer for periodic getheaders to random peer
    periodic_header_timer :: reference() | undefined,
    %% Cold-start DNS warm-up: true once the first DNS resolution has
    %% completed, or the warm-up deadline has elapsed. While false,
    %% connect_tick is not scheduled — anchors and inbound accepts still
    %% operate normally.
    dns_warmup_done = false :: boolean(),
    %% Timer for periodic ASMap health check (every 3600 s)
    asmap_health_timer :: reference() | undefined,
    %% -connect peer pinning (Bitcoin Core -connect / clearbit --connect).
    %% When non-empty the node connects to ONLY these addresses and:
    %%   * DNS seed resolution is skipped (bootstrap + connect_tick fallback),
    %%   * the addrman/auto-outbound fill loop is disabled
    %%     (maybe_open_connection is a no-op; only the pinned peers are
    %%     (re)dialed). Mirrors clearbit's connect_address==null gate
    %%     (peer.zig:7050). Empty list = normal discovery behavior.
    connect_addrs = [] :: [{inet:ip_address(), inet:port_number()}],
    %% -nodnsseed / -dnsseed=0: suppress DNS seed resolution independently
    %% of -connect (Core -dnsseed=0 / clearbit --nodnsseed). Implied true
    %% whenever connect_addrs is non-empty.
    no_dns_seed = false :: boolean(),
    %% -nofixedseeds / -fixedseeds=0: suppress the fixed-seed fallback
    %% (Core -fixedseeds=0). Implied true whenever connect_addrs is
    %% non-empty (Core -connect bypasses ThreadOpenConnections fixed-seed
    %% logic). Default false (fallback enabled), matching Core net.cpp.
    no_fixed_seed = false :: boolean(),
    %% One-shot guard: set true after the fixed-seed fallback has fired
    %% once, so a later connect_tick / deadline cannot double-inject
    %% (Core sets add_fixed_seeds=false after the single injection).
    fixed_seeds_added = false :: boolean(),
    %% Connection-loop start timestamp (erlang:system_time(second)),
    %% anchored at bootstrap BEFORE the first DNS resolve — the Core
    %% `auto start = GetTime()` reference for the 60s fixed-seed grace.
    start_time :: non_neg_integer() | undefined,
    %% Anti-eclipse FEELER connection (Bitcoin Core net.cpp
    %% ThreadOpenConnections FEELER branch). A feeler is a short-lived
    %% probe to ONE NEW-table address, OFF the full-relay/block-relay
    %% slot budget, that promotes the address NEW->TRIED on a SUCCESSFUL
    %% handshake (addrman.Good()) and then disconnects. Keeping TRIED
    %% fresh is Core's primary eclipse-attack mitigation.
    %%   feeler_timer     — the ?FEELER_INTERVAL_MS (120 s) maintenance
    %%                      timer (Core net.h:61).
    %%   feeler_in_flight — pid of the single in-flight feeler probe, or
    %%                      undefined. Enforces MAX_FEELER_CONNECTIONS=1
    %%                      (Core net.h:75): we never open a second feeler
    %%                      while one is outstanding.
    feeler_timer :: reference() | undefined,
    feeler_in_flight = undefined :: pid() | undefined,
    %% Node-global "P2P network active" flag (Bitcoin Core CConnman.fNetworkActive,
    %% net.h:1164 / SetNetworkActive net.cpp:3361, DEFAULT TRUE). Toggled by the
    %% `setnetworkactive` RPC and surfaced read-only as `networkactive` in
    %% getnetworkinfo. When FALSE we suppress establishing NEW connections ONLY —
    %% existing/established peers are NOT force-dropped (Core's contract;
    %% health/stale/disconnect sweeps keep running): (a) inbound accepts are
    %% refused (handle_call check_inbound, Core net.cpp:1786), (b) the outbound
    %% auto-dial refill AND the -connect pinned reconnect are skipped
    %% (maybe_open_connection, Core net.cpp:2351/3022/3219), (c) DNS-seed
    %% resolution and the fixed-seed fallback are held off (resolve_dns_seeds /
    %% maybe_add_fixed_seeds, Core net.cpp:2351). When TRUE (the default) every
    %% gate is a no-op and behavior is byte-identical to before. Not persisted;
    %% resets to enabled on restart.
    network_active = true :: boolean(),
    %% Core PeerManagerImpl::m_try_another_outbound_peer (SetTryNewOutboundPeer):
    %% set while our tip looks stale so the connect loop may open ONE full-relay
    %% outbound peer above the slot budget; EvictExtraOutboundPeers trims back
    %% to the budget afterwards. Cleared when the tip is fresh again.
    try_new_outbound = false :: boolean(),
    %% Self-address advertisement (beamchain_localaddr; Core mapLocalHost,
    %% fDiscover, GetListenPort, Peer::m_next_local_addr_send).
    %%   local_addrs     — our own address table (-externalip + discovery).
    %%   discover        — Core -discover (default on; off with -externalip
    %%                     unless -discover is given explicitly).
    %%   listen_port     — the bound P2P listen port, 0 when not listening.
    %%   local_addr_next — Pid => unix ts of the next self-announcement;
    %%                     absent = never sent (due now).
    local_addrs = #{} :: map(),
    discover = true :: boolean(),
    listen_port = 0 :: non_neg_integer(),
    local_addr_next = #{} :: #{pid() => integer()},
    local_addr_timer :: reference() | undefined
}).

%%% ===================================================================
%%% API
%%% ===================================================================

start_link() ->
    %% Infinity: init does file I/O (anchors, bans, netgroup secret) and
    %% gen_tcp:listen; the 5 s start_link default is the same cliff as
    %% chainstate. The live 2026-09-17 crash was a later connect_tick
    %% call into addrman, but OTP still reports initial call init/1.
    gen_server:start_link({local, ?SERVER}, ?MODULE, [],
                          [{timeout, infinity}]).

%% @doc Connect to a peer at the given address.
-spec connect_to(inet:ip_address(), inet:port_number()) ->
    {ok, pid()} | {error, term()}.
connect_to(IP, Port) ->
    gen_server:call(?SERVER, {connect_to, IP, Port}).

%% @doc Return a list of all connected peer entries.
-spec get_peers() -> [map()].
get_peers() ->
    ets:foldl(fun(#peer_entry{} = E, Acc) ->
        [entry_to_map(E) | Acc]
    end, [], ?PEER_TABLE).

%% @doc Get info about a single peer by pid.
-spec get_peer(pid()) -> {ok, map()} | {error, not_found}.
get_peer(Pid) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{} = E] -> {ok, entry_to_map(E)};
        [] -> {error, not_found}
    end.

%% @doc Total number of connected peers.
-spec peer_count() -> non_neg_integer().
peer_count() ->
    ets:info(?PEER_TABLE, size).

%% @doc Number of outbound peers.
-spec outbound_count() -> non_neg_integer().
outbound_count() ->
    count_by_direction(outbound).

%% @doc Number of inbound peers.
-spec inbound_count() -> non_neg_integer().
inbound_count() ->
    count_by_direction(inbound).

%% @doc Disconnect a specific peer.
-spec disconnect_peer(pid()) -> ok.
disconnect_peer(Pid) ->
    gen_server:cast(?SERVER, {disconnect_peer, Pid}).

%% @doc Resolve DNS seeds and return discovered addresses.
%% Runs asynchronously — spawns one process per seed.
-spec resolve_dns_seeds() -> ok.
resolve_dns_seeds() ->
    gen_server:cast(?SERVER, resolve_dns_seeds).

%% @doc Check if an address is currently banned.
-spec is_banned({inet:ip_address(), inet:port_number()}) -> boolean().
is_banned(Address) ->
    gen_server:call(?SERVER, {is_banned, Address}).

%% @doc Check if an IP is whitelisted.
-spec is_whitelisted(inet:ip_address()) -> boolean().
is_whitelisted(IP) ->
    Whitelist = beamchain_config:get(whitelist, []),
    check_whitelist(IP, Whitelist).

%% @doc Check if an inbound connection should be accepted before handshake.
%% Returns {ok, accept} if the connection can proceed,
%% or {reject, Reason} if it should be rejected immediately.
%% Checks ban list, max inbound limit, and whitelist.
-spec check_inbound({inet:ip_address(), inet:port_number()}) ->
    {ok, accept} | {reject, banned | too_many_inbound | already_connected}.
check_inbound(Address) ->
    gen_server:call(?SERVER, {check_inbound, Address}).

%% @doc Enable/disable all NEW P2P network activity (Bitcoin Core
%% CConnman::SetNetworkActive, net.cpp:3361). Idempotent: if the flag already
%% equals `State` it logs + early-returns the current value with no further
%% effect (Core's `if (fNetworkActive == active) return;`). Otherwise flips the
%% node-global flag. Does NOT disconnect existing/established peers — only
%% suppresses NEW connection establishment (inbound accept, outbound auto-dial
%% refill + -connect pinned reconnect, DNS/fixed-seed re-seeding). Returns the
%% read-back value (Core returns GetNetworkActive(), which absent a race equals
%% `State`). Not persisted; resets to enabled on restart.
-spec set_network_active(boolean()) -> boolean().
set_network_active(State) when is_boolean(State) ->
    gen_server:call(?SERVER, {set_network_active, State}).

%% @doc Read the node-global P2P-active flag (Core CConnman::GetNetworkActive,
%% net.h:1164). Surfaced read-only as getnetworkinfo.networkactive. Degrades to
%% the default `true` if the peer-manager gen_server is not running (unit-test
%% mode / pre-init), mirroring the defensive accessors elsewhere in this module.
-spec get_network_active() -> boolean().
get_network_active() ->
    try gen_server:call(?SERVER, get_network_active)
    catch _:_ -> true
    end.

%% @doc Broadcast a message to all ready peers.
-spec broadcast(atom(), map()) -> ok.
broadcast(Command, Payload) ->
    broadcast(Command, Payload, fun(_) -> true end).

%% @doc Broadcast a message to peers matching a filter function.
%% FilterFun receives a peer entry map and returns true to include.
-spec broadcast(atom(), map(), fun((map()) -> boolean())) -> ok.
broadcast(Command, Payload, FilterFun) ->
    ets:foldl(fun(#peer_entry{pid = Pid, connected = true} = E, _) ->
        case FilterFun(entry_to_map(E)) of
            true  -> beamchain_peer:send_message(Pid, {Command, Payload});
            false -> ok
        end;
    (_, _) -> ok
    end, ok, ?PEER_TABLE).

%% @doc Announce a newly accepted block to all connected peers, branching
%% per BIP-130 on the peer's `sendheaders` flag.
%%   - Peer that sent `sendheaders` → push `headers` with the new header.
%%   - Peer that did NOT             → fall back to `inv` of MSG_BLOCK.
%%
%% Mirrors Bitcoin Core net_processing.cpp::PeerManagerImpl::SendMessages
%% (the m_blocks_for_headers_relay / fPreferHeaders branch). Camlcoin's
%% lib/peer_manager.ml::announce_block is the fleet reference impl.
-spec announce_block(#block_header{}, binary()) -> ok.
announce_block(Header, BlockHash) ->
    ets:foldl(fun(#peer_entry{pid = Pid, connected = true,
                              wants_headers = WantsHeaders}, _) ->
        {Cmd, Payload} = pick_announce_msg(WantsHeaders, Header, BlockHash),
        beamchain_peer:send_message(Pid, {Cmd, Payload});
    (_, _) -> ok
    end, ok, ?PEER_TABLE).

%% @doc Pure decision function for the BIP-130 announce branch. Exposed for
%% EUnit. Returns the {Command, Payload} pair to hand to peer:send_message/2.
-spec pick_announce_msg(boolean(), #block_header{}, binary()) ->
    {atom(), map()}.
pick_announce_msg(true, Header, _BlockHash) ->
    %% BIP-130: peer opted in via sendheaders — push the header directly.
    {headers, #{headers => [Header]}};
pick_announce_msg(false, _Header, BlockHash) ->
    %% Pre-BIP-130 fallback: enumerate via inv, peer round-trips getheaders.
    {inv, #{items => [#{type => ?MSG_BLOCK, hash => BlockHash}]}}.

%% @doc Our local address table for getnetworkinfo.localaddresses:
%% {ListenPort, [{IP, Port, Score}]}.
-spec local_addresses() -> {non_neg_integer(),
                            [{inet:ip_address(), inet:port_number(), integer()}]}.
local_addresses() ->
    gen_server:call(?SERVER, local_addresses, 5000).

%% @doc Send a getaddr to a specific peer.
-spec request_addresses(pid()) -> ok.
request_addresses(Pid) ->
    beamchain_peer:send_message(Pid, {getaddr, #{}}).

%% @doc Report misbehavior by a peer. Increments the peer's score by the
%% given amount and logs the reason. When the score reaches 100, the peer
%% is banned (disconnected and IP added to ban list for 24 hours).
%%
%% Score values follow Bitcoin Core conventions:
%% - invalid_block: 100 (instant ban)
%% - invalid_tx: 10
%% - unconnecting_headers: 20
%% - invalid_compact_block: 100 (instant ban)
-spec misbehaving(pid(), non_neg_integer(), binary() | string()) -> ok.
misbehaving(Pid, Score, Reason) ->
    gen_server:cast(?SERVER, {misbehaving, Pid, Score, Reason}).

%% @doc Get list of all banned IPs with their expiry times.
-spec get_ban_list() -> [{inet:ip_address(), non_neg_integer()}].
get_ban_list() ->
    gen_server:call(?SERVER, get_ban_list).

%% @doc Manually ban an IP address for the specified duration (seconds).
-spec set_ban(inet:ip_address(), non_neg_integer(), binary() | string()) -> ok.
set_ban(IP, Duration, Reason) ->
    gen_server:call(?SERVER, {set_ban, IP, Duration, Reason}).

%% @doc Remove an IP address from the ban list.
-spec clear_ban(inet:ip_address()) -> ok | {error, not_found}.
clear_ban(IP) ->
    gen_server:call(?SERVER, {clear_ban, IP}).

%% @doc Record a node string in the added-node list (addnode "add").
%% Returns `true` if newly added, `false` if it was already present —
%% mirroring Bitcoin Core CConnman::AddNode, which dedups on the node
%% address and returns false on a duplicate (net.cpp). The RPC layer
%% maps `false` to RPC_CLIENT_NODE_ALREADY_ADDED (-23).
%%
%% Pure ETS op on the public ?ADDED_NODES_TABLE; ets:insert_new/2 makes the
%% dedup atomic without a gen_server round-trip.
-spec add_added_node(binary() | string()) -> boolean().
add_added_node(NodeStr) ->
    ensure_added_nodes_table(),
    Key = added_node_key(NodeStr),
    ets:insert_new(?ADDED_NODES_TABLE, {Key}).

%% @doc Remove a node string from the added-node list (addnode "remove").
%% Returns `true` if it was present and removed, `false` if it was not in
%% the list — mirroring Bitcoin Core CConnman::RemoveAddedNode, which
%% returns false when the node was never added (net.cpp). The RPC layer
%% maps `false` to RPC_CLIENT_NODE_NOT_ADDED (-24).
-spec remove_added_node(binary() | string()) -> boolean().
remove_added_node(NodeStr) ->
    ensure_added_nodes_table(),
    Key = added_node_key(NodeStr),
    case ets:lookup(?ADDED_NODES_TABLE, Key) of
        [{Key}] ->
            ets:delete(?ADDED_NODES_TABLE, Key),
            true;
        [] ->
            false
    end.

%% @doc Return the current added-node list as a list of node strings.
-spec get_added_nodes() -> [binary()].
get_added_nodes() ->
    ensure_added_nodes_table(),
    [K || {K} <- ets:tab2list(?ADDED_NODES_TABLE)].

%% Normalize a node string to a stable binary key. The added-node list is
%% keyed on the literal node string (Core keys on the AddedNodeParams
%% address string), so we only normalize the Erlang term type to binary.
added_node_key(NodeStr) when is_list(NodeStr) ->
    list_to_binary(NodeStr);
added_node_key(NodeStr) when is_binary(NodeStr) ->
    NodeStr.

%% Lazily create the public added-node ETS table if the owning manager
%% hasn't started yet (mirrors the ?BANNED_PEERS_TABLE "already exists"
%% guard in init/1, and lets the eunit suite drive the helpers offline).
ensure_added_nodes_table() ->
    case ets:info(?ADDED_NODES_TABLE) of
        undefined ->
            try
                ets:new(?ADDED_NODES_TABLE,
                        [named_table, set, public,
                         {read_concurrency, true}])
            catch
                error:badarg -> ?ADDED_NODES_TABLE  %% lost a create race
            end;
        _ ->
            ?ADDED_NODES_TABLE
    end.

%% @doc Update a peer's best known block height.
%% Called when we receive headers or block announcements from a peer.
-spec update_peer_height(pid(), non_neg_integer()) -> ok.
update_peer_height(Pid, Height) ->
    Now = erlang:system_time(second),
    %% update_element, not lookup+insert: this runs in header_sync's process
    %% and must not overwrite the manager's concurrent chain-sync fields.
    catch ets:update_element(?PEER_TABLE, Pid,
                             [{#peer_entry.best_height, Height},
                              {#peer_entry.last_block_time, Now}]),
    ok.

%% @doc Mark that we sent a getheaders request to this peer.
%% Starts the headers response timeout tracking.
-spec mark_getheaders_sent(pid()) -> ok.
mark_getheaders_sent(Pid) ->
    Now = erlang:system_time(millisecond),
    %% update_element: called from header_sync's process; must not overwrite
    %% the manager's concurrent writes to other fields.
    catch ets:update_element(?PEER_TABLE, Pid,
                             [{#peer_entry.pending_getheaders, true},
                              {#peer_entry.getheaders_sent_at, Now}]),
    ok.

%% @doc Mark that we received a headers response from this peer.
%% Clears the pending headers flag.
-spec mark_headers_received(pid()) -> ok.
mark_headers_received(Pid) ->
    Now = erlang:system_time(second),
    catch ets:update_element(?PEER_TABLE, Pid,
                             [{#peer_entry.pending_getheaders, false},
                              {#peer_entry.getheaders_sent_at, 0},
                              {#peer_entry.last_headers_time, Now}]),
    ok.

%% @doc Update a peer's ping latency.
%% Called when we receive a pong response.
-spec update_ping_latency(pid(), non_neg_integer()) -> ok.
update_ping_latency(Pid, LatencyMs) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [Entry] ->
            ets:insert(?PEER_TABLE, Entry#peer_entry{ping_latency = LatencyMs});
        [] ->
            ok
    end.

%% @doc Notify that our chain tip has been updated (new block connected).
%% Resets the stale tip timer so we don't falsely detect stale tip.
-spec notify_tip_updated() -> ok.
notify_tip_updated() ->
    gen_server:cast(?SERVER, tip_updated).

%% @doc Look up the ASN for an IP address using the loaded asmap.
%% Returns the ASN as a non-negative integer, or 0 if:
%%   - no asmap is configured / loaded,
%%   - the address is not in the trie (unmapped),
%%   - the address is a non-IP type (Tor, I2P, CJDNS).
%%
%% IP may be an IPv4 tuple {A,B,C,D}, IPv6 tuple, or raw binary.
%% Mirrors Bitcoin Core NetGroupManager::GetMappedAS() called from
%% CAddress::GetMappedAS() in net.h and net_processing.cpp.
-spec get_mapped_as(term()) -> non_neg_integer().
get_mapped_as(IP) ->
    case beamchain_config:asmap_path() of
        undefined ->
            0;
        Path ->
            case persistent_term:get({beamchain_asmap, Path}, undefined) of
                undefined ->
                    %% Try to load the asmap on-demand (cached in persistent_term)
                    case beamchain_asmap:load_asmap(Path) of
                        {ok, Asmap} ->
                            persistent_term:put({beamchain_asmap, Path}, Asmap),
                            beamchain_asmap:get_mapped_as(Asmap, IP);
                        {error, _} ->
                            0
                    end;
                Asmap ->
                    beamchain_asmap:get_mapped_as(Asmap, IP)
            end
    end.

%% @doc Run an ASMap health-check snapshot and log the results.
%%
%% Counts unique ASNs across all currently connected peers and all
%% addresses in AddrMan, split into mapped (ASN > 0) and unmapped
%% (ASN = 0). Logs a summary line and the top-N ASNs by peer count.
%%
%% Called at startup (once) and then every ASMAP_HEALTH_CHECK_INTERVAL
%% seconds via the asmap_health_check timer.
%%
%% Returns the health map for introspection / testing:
%%   #{peer_count       => N,
%%     peer_mapped      => M,
%%     peer_unmapped    => U,
%%     peer_asn_counts  => #{ASN => Count},
%%     addrman_total    => T,
%%     addrman_mapped   => AM,
%%     addrman_unmapped => AU,
%%     asmap_loaded     => boolean()}
-spec asmap_health_check() -> map().
asmap_health_check() ->
    Asmap = get_asmap_binary(),
    AsmapLoaded = Asmap =/= undefined,

    %% ── 1. Connected peers ─────────────────────────────────────────────
    %% Guard with try/catch: PEER_TABLE may not exist in unit-test mode
    %% (gen_server not started), so degrade gracefully to zero counts.
    {PeerCount, PeerMapped, PeerUnmapped, PeerAsnCounts} =
        try
            ets:foldl(fun
                (#peer_entry{connected = true, address = {IP, _Port}}, Acc)
                  when is_tuple(IP) ->
                    asmap_acc_ip(IP, Asmap, Acc);
                (_, Acc) ->
                    Acc
            end, {0, 0, 0, #{}}, ?PEER_TABLE)
        catch
            _:_ -> {0, 0, 0, #{}}
        end,

    %% ── 2. AddrMan addresses ───────────────────────────────────────────
    {AddrTotal, AddrMapped, AddrUnmapped} =
        try
            {New, Tried} = beamchain_addrman:count(),
            Total = New + Tried,
            case AsmapLoaded of
                false ->
                    {Total, 0, Total};
                true ->
                    %% Walk all addresses via get_addresses/1; use a large N
                    %% to get everything (addrman caps at MAX_NEW + MAX_TRIED).
                    Addrs = beamchain_addrman:get_addresses(65536),
                    lists:foldl(fun
                        ({IP, _Port}, {T, M, U}) when is_tuple(IP) ->
                            case beamchain_asmap:get_mapped_as(Asmap, IP) of
                                0 -> {T + 1, M, U + 1};
                                _ -> {T + 1, M + 1, U}
                            end;
                        (_, {T, M, U}) ->
                            {T + 1, M, U + 1}
                    end, {0, 0, 0}, Addrs)
            end
        catch
            _:_ -> {0, 0, 0}
        end,

    %% ── 3. Top-N ASNs ──────────────────────────────────────────────────
    TopN = top_n_asns(PeerAsnCounts, ?ASMAP_HEALTH_TOP_N),

    %% ── 4. Log ─────────────────────────────────────────────────────────
    case AsmapLoaded of
        false ->
            logger:info("asmap health: no asmap loaded — "
                        "peers=~B addrman=~B (all unmapped)",
                        [PeerCount, AddrTotal]);
        true ->
            logger:info("asmap health: peers=~B mapped=~B unmapped=~B | "
                        "addrman=~B mapped=~B unmapped=~B | "
                        "unique_peer_asns=~B top~B=~p",
                        [PeerCount, PeerMapped, PeerUnmapped,
                         AddrTotal, AddrMapped, AddrUnmapped,
                         map_size(PeerAsnCounts), ?ASMAP_HEALTH_TOP_N, TopN])
    end,

    #{peer_count       => PeerCount,
      peer_mapped      => PeerMapped,
      peer_unmapped    => PeerUnmapped,
      peer_asn_counts  => PeerAsnCounts,
      addrman_total    => AddrTotal,
      addrman_mapped   => AddrMapped,
      addrman_unmapped => AddrUnmapped,
      asmap_loaded     => AsmapLoaded}.

%%% ===================================================================
%%% gen_server callbacks
%%% ===================================================================

init([]) ->
    %% Create ETS table for peer registry — set with pid as key,
    %% public reads so other processes can look up peers quickly
    case ets:info(?PEER_TABLE) of
        undefined ->
            ets:new(?PEER_TABLE, [named_table, set, public,
                                  {keypos, #peer_entry.pid},
                                  {read_concurrency, true}]);
        _ ->
            ok  %% table already exists (e.g., from tests)
    end,
    %% Create ETS table for banned peers: {IP, BanExpiry}
    %% Using IP only (not port) for banning as that matches Bitcoin Core
    case ets:info(?BANNED_PEERS_TABLE) of
        undefined ->
            ets:new(?BANNED_PEERS_TABLE, [named_table, set, public,
                                           {read_concurrency, true}]);
        _ ->
            ok  %% table already exists (e.g., from tests)
    end,
    ensure_discouraged_index(),
    %% Create the addnode added-node list table (Core m_added_nodes). Owned by
    %% the manager so the operator's keep-connected intent survives peer churn.
    ensure_added_nodes_table(),
    %% Seed the BIP-324 v2 per-address v1-only fallback cache here so the
    %% long-lived manager OWNS it.  ETS tables die with their owning
    %% process; if a short-lived dialing peer created it, a v1-only mark
    %% set on a v2-probe disconnect would vanish when that peer stops and
    %% the re-dial would re-probe v2 forever.  Owning it on the manager
    %% makes the mark survive across peer-process churn (Core
    %% ShouldReconnectV1 fallback parity).
    beamchain_peer:ensure_v1_only_table(),
    Nonce = generate_nonce(),
    DataDir = beamchain_config:datadir(),
    %% Generate or load netgroup secret
    NetgroupSecret = load_or_generate_netgroup_secret(DataDir),
    %% Load anchor connections
    Anchors = load_anchors(DataDir),
    %% Start listening for inbound connections
    {ListenSock, Acceptor} = start_listener(),
    ListenPort = bound_listen_port(ListenSock),
    {Discover, LocalAddrs} = init_local_addrs(ListenPort),
    LocalAddrTimer = erlang:send_after(?LOCAL_ADDR_TICK_MS, self(),
                                       local_addr_tick),
    %% Kick off DNS seed resolution and anchor connects
    self() ! bootstrap,
    %% Connection maintenance loop is NOT scheduled yet — the first
    %% connect_tick is fired from the {dns_seeds_resolved,_} handler (or
    %% from dns_warmup_deadline if DNS never returns). This prevents the
    %% 500ms fast-connect cadence from chewing through stale peers.dets
    %% entries while DNS is still in flight on cold start.
    Timer = undefined,
    erlang:send_after(?DNS_WARMUP_TIMEOUT, self(), dns_warmup_deadline),
    %% Load persisted bans from disk
    load_bans(DataDir),
    %% Schedule periodic cleanup of expired bans
    erlang:send_after(60000, self(), cleanup_expired_bans),
    %% Schedule stale peer check
    StaleTimer = erlang:send_after(?STALE_CHECK_INTERVAL, self(), check_stale_peers),
    %% Schedule stale tip detection (Bitcoin Core: CheckForStaleTipAndEvictPeers)
    StaleTipTimer = erlang:send_after(?STALE_TIP_CHECK_INTERVAL, self(), check_stale_tip),
    %% Schedule periodic getheaders to random peer
    PeriodicHdrTimer = erlang:send_after(?PERIODIC_HEADER_INTERVAL, self(), periodic_getheaders),
    %% Run initial ASMap health check at startup, then schedule periodic runs.
    %% Mirrors the once-per-hour diagnostic log in Bitcoin Core init.cpp.
    self() ! asmap_health_check,
    AsmapHealthTimer = erlang:send_after(?ASMAP_HEALTH_CHECK_INTERVAL, self(),
                                         asmap_health_check),
    %% Anti-eclipse FEELER probe (Bitcoin Core net.cpp ThreadOpenConnections
    %% FEELER branch). Fire one feeler attempt every ?FEELER_INTERVAL_MS
    %% (120 s, Core net.h:61). Each tick opens at most ONE short-lived probe
    %% (MAX_FEELER_CONNECTIONS=1, Core net.h:75) to a NEW-table address.
    FeelerTimer = erlang:send_after(?FEELER_INTERVAL_MS, self(), feeler_tick),
    Now = erlang:system_time(second),
    MaxInbound = beamchain_config:get(max_inbound, ?MAX_INBOUND_DEFAULT),
    %% -connect / -nodnsseed (Core peer-pinning). Read straight from the
    %% application env, the same path beamchain_cli:apply_opts/1 writes to.
    ConnectAddrs = load_connect_addrs(),
    NoDnsSeed0 = application:get_env(beamchain, nodnsseed, false) =:= true,
    %% -connect implies -dnsseed=0 (Core init.cpp). Force DNS off whenever
    %% the connect list is non-empty.
    NoDnsSeed = NoDnsSeed0 orelse ConnectAddrs =/= [],
    %% -nofixedseeds / -fixedseeds=0 (Core -fixedseeds default true). Read
    %% from the same application env that beamchain_cli:apply_opts/1 writes.
    %% -connect bypasses ThreadOpenConnections fixed-seed logic entirely, so
    %% force the fallback off whenever the connect list is non-empty.
    NoFixedSeed0 = application:get_env(beamchain, nofixedseeds, false) =:= true,
    NoFixedSeed = NoFixedSeed0 orelse ConnectAddrs =/= [],
    case ConnectAddrs of
        [] when NoDnsSeed -> logger:info("peer manager: DNS seeds disabled (-nodnsseed)");
        [] -> ok;
        _  -> logger:info("peer manager: -connect pinning to ~B peer(s); "
                          "DNS seeds + addrman auto-outbound disabled: ~p",
                          [length(ConnectAddrs), ConnectAddrs])
    end,
    {ok, #state{our_nonce = Nonce, connect_timer = Timer,
                listen_socket = ListenSock, acceptor = Acceptor,
                max_inbound = MaxInbound, anchors = Anchors,
                netgroup_secret = NetgroupSecret, datadir = DataDir,
                stale_check_timer = StaleTimer,
                last_tip_update = Now,
                stale_tip_timer = StaleTipTimer,
                periodic_header_timer = PeriodicHdrTimer,
                asmap_health_timer = AsmapHealthTimer,
                feeler_timer = FeelerTimer,
                connect_addrs = ConnectAddrs,
                no_dns_seed = NoDnsSeed,
                no_fixed_seed = NoFixedSeed,
                start_time = Now,
                local_addrs = LocalAddrs,
                discover = Discover,
                listen_port = ListenPort,
                local_addr_timer = LocalAddrTimer}}.

handle_call({connect_to, IP, Port}, _From, State) ->
    Address = {IP, Port},
    case is_banned_internal(Address, State) of
        true ->
            {reply, {error, banned}, State};
        false ->
            case find_peer_by_address(Address) of
                {ok, _Pid} ->
                    {reply, {error, already_connected}, State};
                error ->
                    case do_connect(Address, full_relay, true, State) of
                        {ok, Pid, State2} ->
                            {reply, {ok, Pid}, State2};
                        {error, Reason} ->
                            {reply, {error, Reason}, State}
                    end
            end
    end;

handle_call({is_banned, Address}, _From, State) ->
    {reply, is_banned_internal(Address, State), State};

handle_call({check_inbound, {_IP, _Port}}, _From,
            #state{network_active = false} = State) ->
    %% Network-active gate (Bitcoin Core net.cpp:1786): while networking is
    %% disabled (`setnetworkactive false`) refuse NEW inbound connections.
    %% Existing peers are untouched — only new establishment is suppressed.
    %% Reuse the `banned` reject reason so the acceptor closes the socket via
    %% its existing rejection path (no new code path needed downstream).
    {reply, {reject, banned}, State};
handle_call({check_inbound, {IP, _Port} = Address}, _From, State) ->
    %% Pre-handshake rejection check following Bitcoin Core AcceptConnection logic:
    %% 1. Check if banned (unless whitelisted)
    %% 2. Check if already connected
    %% 3. Check max inbound limit (with eviction)
    Whitelisted = is_whitelisted(IP),
    Result = case Whitelisted of
        true ->
            %% Whitelisted IPs bypass ban check
            check_inbound_internal(Address, State);
        false ->
            case is_banned_internal(Address, State) of
                true ->
                    {reject, banned};
                false ->
                    check_inbound_internal(Address, State)
            end
    end,
    {reply, Result, State};

%% setnetworkactive setter (Core CConnman::SetNetworkActive, net.cpp:3361).
%% Idempotent no-op when the flag is already `Active` (logs + early-return,
%% no notification); otherwise flips the node-global flag. Returns the
%% read-back value (Core GetNetworkActive()). NEVER disconnects existing
%% peers — the downstream gates only suppress NEW establishment.
handle_call({set_network_active, Active}, _From,
            #state{network_active = Active} = State) ->
    logger:info("peer manager: SetNetworkActive: ~p (unchanged)", [Active]),
    {reply, Active, State};
handle_call({set_network_active, Active}, _From, State) ->
    logger:info("peer manager: SetNetworkActive: ~p", [Active]),
    {reply, Active, State#state{network_active = Active}};

%% getnetworkinfo.networkactive read (Core CConnman::GetNetworkActive, net.h:1164).
handle_call(get_network_active, _From,
            #state{network_active = Active} = State) ->
    {reply, Active, State};

handle_call(get_ban_list, _From, State) ->
    BanList = get_ban_list_internal(),
    {reply, BanList, State};

handle_call({set_ban, IP, Duration, Reason}, _From, State) ->
    BanExpiry = erlang:system_time(second) + Duration,
    unindex_discouraged(IP),
    ets:insert(?BANNED_PEERS_TABLE, {IP, BanExpiry}),
    logger:info("peer manager: manually banned ~p for ~B seconds: ~s",
                [IP, Duration, Reason]),
    %% Disconnect any connected peers from this IP
    disconnect_peers_by_ip(IP),
    {reply, ok, State};

handle_call({clear_ban, IP}, _From, State) ->
    case ets:lookup(?BANNED_PEERS_TABLE, IP) of
        [{IP, _}] ->
            unindex_discouraged(IP),
            ets:delete(?BANNED_PEERS_TABLE, IP),
            logger:info("peer manager: unbanned ~p", [IP]),
            {reply, ok, State};
        [] ->
            {reply, {error, not_found}, State}
    end;

handle_call(get_state, _From, State) ->
    {reply, State, State};

%% getnetworkinfo.localaddresses (Core rpc/net.cpp: mapLocalHost rows).
handle_call(local_addresses, _From,
            #state{local_addrs = T, listen_port = LP} = State) ->
    {reply, {LP, beamchain_localaddr:list(T, erlang:system_time(second))},
     State};

handle_call(_Request, _From, State) ->
    {reply, {error, unknown_request}, State}.

handle_cast({disconnect_peer, Pid}, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [_] -> beamchain_peer:disconnect(Pid);
        []  -> ok
    end,
    {noreply, State};

handle_cast(resolve_dns_seeds, #state{network_active = false} = State) ->
    %% Network-active gate (Bitcoin Core net.cpp:2351): while networking is
    %% disabled (`setnetworkactive false`) hold off DNS-seed re-seeding until
    %% reactivated. Existing peers are untouched.
    {noreply, State};
handle_cast(resolve_dns_seeds, #state{no_dns_seed = true} = State) ->
    %% DNS seeds suppressed by -nodnsseed / -connect. Defense-in-depth: any
    %% caller (bootstrap, connect_tick fallback, low-peers re-trigger) is a
    %% no-op so we never resolve seeds in pinned/no-DNS mode.
    {noreply, State};
handle_cast(resolve_dns_seeds, #state{dns_pending = true} = State) ->
    %% Already resolving, skip
    {noreply, State};
handle_cast(resolve_dns_seeds, State) ->
    Self = self(),
    Params = beamchain_config:network_params(),
    Seeds = Params#network_params.dns_seeds,
    Port = Params#network_params.default_port,
    %% Spawn a process to resolve all seeds concurrently
    spawn(fun() ->
        Addrs = resolve_seeds(Seeds, Port),
        Self ! {dns_seeds_resolved, Addrs}
    end),
    {noreply, State#state{dns_pending = true}};

handle_cast({misbehaving, Pid, Score, Reason}, State) ->
    handle_misbehaving(Pid, Score, Reason, State);

%% Chain tip updated — reset stale tip timer
handle_cast(tip_updated, State) ->
    Now = erlang:system_time(second),
    {noreply, State#state{last_tip_update = Now}};

handle_cast(_Msg, State) ->
    {noreply, State}.

%% FEELER handshake completed (anti-eclipse). The whole point of a feeler
%% is reached HERE: a successful handshake means the NEW-table address is
%% alive, so we promote it NEW->TRIED (beamchain_addrman:mark_tried/1 ==
%% Core addrman.Good()) and immediately disconnect — we do NOT keep the
%% peer, do NOT add its netgroup to the outbound set, and do NOT send it a
%% getaddr (Core net.cpp: the feeler disconnects right after the probe;
%% net_processing only requests addresses from full-relay outbounds).
%% Critically: promotion happens ONLY on this success edge. A dial-fail or
%% handshake-fail never reaches {peer_connected}, so it never promotes.
handle_info({peer_connected, Pid, FInfo},
            #state{feeler_in_flight = FPid} = State)
  when Pid =:= FPid ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = Addr, conn_type = feeler}] ->
            %% A feeler's VERSION addr_recv is as good a discovery sample
            %% as any other outbound peer's (blockbrew parity).
            self() ! {local_addr_note, Addr, outbound, FInfo},
            beamchain_addrman:mark_tried(Addr),  %% promote NEW->TRIED
            logger:debug("peer manager: feeler probe to ~p succeeded, "
                         "promoted NEW->TRIED, disconnecting", [Addr]),
            beamchain_peer:disconnect(Pid);
        _ ->
            ok
    end,
    %% Clear the in-flight slot now; the actual ETS cleanup + monitor
    %% teardown happens when the {peer_disconnected}/'DOWN' arrives.
    {noreply, State#state{feeler_in_flight = undefined}};

%% Peer handshake completed
handle_info({peer_connected, Pid, Info}, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = Addr, direction = Dir} = Entry] ->
            Entry2 = Entry#peer_entry{
                connected = true,
                info = Info,
                keyed_netgroup = calculate_keyed_netgroup(Addr, State)
            },
            ets:insert(?PEER_TABLE, Entry2),
            %% Mark as tried in addrman -- OUTBOUND ONLY. Bitcoin Core calls
            %% m_addrman.Good(pfrom.addr) only `if (!pfrom.IsInboundConn())`
            %% (net_processing.cpp, VERSION handling). An inbound peer's
            %% address is its ephemeral SOURCE port, which nobody listens on;
            %% promoting it filled the tried table with undialable entries
            %% (mainnet 2026-11-08: 13,198 of 13,460 tried entries were
            %% inbound crawler source ports) and starved the outbound slots.
            case Dir of
                outbound -> beamchain_addrman:mark_tried(Addr);
                inbound  -> ok
            end,
            %% Track outbound netgroup.
            %% Use asmap-aware netgroup for consistency with
            %% has_netgroup_diversity/2 (BUG-9 fix).
            State2 = case Dir of
                outbound ->
                    Asmap = get_asmap_binary(),
                    NG = beamchain_addrman:netgroup(Addr, Asmap),
                    NGs = sets:add_element(NG, State#state.outbound_netgroups),
                    State#state{outbound_netgroups = NGs};
                inbound ->
                    State
            end,
            logger:info("peer manager: ~p connected (~s)",
                        [Addr, maps:get(user_agent, Info, <<"unknown">>)]),
            %% Self-address discovery from VERSION addr_recv, then the
            %% initial self-announcement (Core MaybeSendAddr, first
            %% SendMessages pass after the handshake).
            State2b = maybe_send_local_addr(
                        Pid, note_version_addr_recv(Addr, Dir, Info, State2)),
            %% Notify sync coordinator about the new peer
            beamchain_sync:notify_peer_connected(Pid, Info),
            %% Request addresses from new outbound peers.
            case Dir of
                outbound ->
                    beamchain_peer:send_message(Pid, {getaddr, #{}}),
                    %% W104 anti-eclipse: when WE send a getaddr, top up the
                    %% peer's token bucket by +MAX_ADDR_TO_SEND so the (large)
                    %% one-shot getaddr RESPONSE is not rate-limited. Mirrors
                    %% Core net_processing.cpp:3767
                    %% (peer.m_addr_token_bucket += MAX_ADDR_TO_SEND). beamchain
                    %% sends getaddr exactly once per connection (here, on the
                    %% connected edge), so this top-up is Core-exact: bucket
                    %% starts at 1.0 (== 10 at 10x scale, the peer_entry default)
                    %% and gains +1000 (== 10000) once. We also stamp the refill
                    %% timestamp so the inbound-addr refill starts from now.
                    NowMs = erlang:monotonic_time(millisecond),
                    case ets:lookup(?PEER_TABLE, Pid) of
                        [#peer_entry{addr_token_bucket = B} = E] ->
                            %% Core does NOT cap this top-up (the comment at
                            %% net_processing.cpp:3766 says it deliberately
                            %% "bypass[es] the MAX_ADDR_PROCESSING_TOKEN_BUCKET
                            %% limit"); the cap is re-applied only on the next
                            %% refill in ProcessAddrs. So just add +1000.
                            Topped = B + ?MAX_ADDR_TO_SEND * 10,
                            ets:insert(?PEER_TABLE,
                                       E#peer_entry{addr_token_bucket = Topped,
                                                    addr_token_ts = NowMs});
                        [] ->
                            ok
                    end;
                inbound ->
                    ok
            end,
            {noreply, State2b};
        [] ->
            %% Unknown peer, ignore
            {noreply, State}
    end;

%% Peer disconnected gracefully
handle_info({peer_disconnected, Pid, Reason}, State) ->
    logger:debug("peer manager: ~p disconnected: ~p",
                 [Pid, Reason]),
    State2 = finalize_peer(Pid, State),
    {noreply, State2};

%% Peer banned due to misbehavior
handle_info({peer_banned, Pid, Address}, State) ->
    logger:info("peer manager: banning ~p", [Address]),
    %% A ban is a non-graceful removal: it does NOT flow through the
    %% {peer_disconnected,_,_} path, so without finalize_peer/2 the sync
    %% coordinator (and block_sync's in-flight map / header_sync's
    %% peer_heights+sync_peer) would keep a zombie entry for this pid and
    %% any blocks it had in flight would never be re-queued. Mirror Core,
    %% where CConnman::DisconnectNodes funnels EVERY disconnect (graceful
    %% or forced) through PeerManagerImpl::FinalizeNode exactly once.
    State2 = finalize_peer(Pid, State),
    %% Ban for 24 hours
    BanUntil = erlang:system_time(second) + 86400,
    Banned2 = maps:put(Address, BanUntil, State2#state.banned),
    {noreply, State2#state{banned = Banned2}};

%% Bootstrap: -connect mode — dial ONLY the pinned peers, no DNS, no
%% anchors, no addrman discovery. Mirrors clearbit's dedicated connect
%% branch (peer.zig:7009) which skips dnsSeeds() entirely.
handle_info(bootstrap, #state{connect_addrs = [_ | _] = Pinned} = State) ->
    State2 = connect_pinned_peers(Pinned, State),
    %% Release the connect_tick loop immediately so dropped pinned peers
    %% get re-dialed (maybe_open_connection is gated to redial-only below).
    Timer = erlang:send_after(?CONNECT_INTERVAL_FAST, self(), connect_tick),
    {noreply, State2#state{dns_warmup_done = true, connect_timer = Timer}};

%% Bootstrap: resolve DNS seeds and load from addrman on first start
handle_info(bootstrap, State) ->
    %% First try anchor connections
    State2 = try_anchor_connections(State),
    %% Trigger DNS seed resolution on startup unless suppressed by
    %% -nodnsseed / -dnsseed=0. A stale-but-large peers.dets can mask the
    %% fact that none of the persisted addresses still accept connections,
    %% so we warm the pool with fresh seeds on every cold start and gate
    %% the connect_tick loop on the first resolution completing.
    case State2#state.no_dns_seed of
        true ->
            %% No DNS: there is no other peer source to wait on, so the
            %% fixed-seed fallback fires immediately when the address book
            %% is empty (Core net.cpp:2620 `!dnsseed && !use_seednodes`
            %% cheap shortcut). maybe_add_fixed_seeds/1 is a no-op when the
            %% fallback is disabled, already fired, or the book is populated.
            State3 = maybe_add_fixed_seeds(State2),
            %% No DNS: release the connect_tick loop now so addrman /
            %% anchors / persisted peers can still be dialed.
            Timer = erlang:send_after(?CONNECT_INTERVAL, self(), connect_tick),
            {noreply, State3#state{dns_warmup_done = true, connect_timer = Timer}};
        false ->
            gen_server:cast(self(), resolve_dns_seeds),
            {noreply, State2}
    end;

%% Connection maintenance tick
handle_info(connect_tick, State0) ->
    %% Core ThreadOpenConnections checks the fixed-seed fallback on every
    %% loop iteration (net.cpp:2607): fire once the 60s grace has elapsed
    %% and the address book is still empty (DNS returned nothing usable).
    %% One-shot — guarded inside maybe_add_fixed_seeds/1.
    State = maybe_add_fixed_seeds(State0),
    State2 = maybe_open_connection(State),
    %% Schedule next tick based on how many outbounds we need (feelers are
    %% excluded — they are off the relay slot budget).
    Outbound = count_outbound_for_budget(),
    Target = outbound_target(State2),
    Interval = case Outbound of
        N when N >= Target -> ?CONNECT_INTERVAL_SLOW;
        N when N < 4       -> ?CONNECT_INTERVAL;
        _                  -> ?CONNECT_INTERVAL_FAST
    end,
    Timer = erlang:send_after(Interval, self(), connect_tick),
    {noreply, State2#state{connect_timer = Timer}};

%% Anti-eclipse FEELER maintenance tick (Bitcoin Core net.cpp
%% ThreadOpenConnections FEELER branch, fired off the exp-jittered
%% next_feeler timer). Once every ?FEELER_INTERVAL_MS (120 s, Core
%% net.h:61) attempt ONE short-lived probe to a NEW-table address. The
%% probe is OFF the full-relay/block-relay slot budget and, on a
%% successful handshake, promotes the address NEW->TRIED (addrman.Good())
%% then disconnects — keeping the TRIED table fresh, Core's primary
%% eclipse-attack mitigation.
%% Self-address re-announcement tick (Core MaybeSendAddr timer): every
%% connected peer whose Poisson deadline passed gets our address again; a
%% peer held back by IBD gets its FIRST announcement on the first tick after
%% IBD ends.
handle_info(local_addr_tick, State0) ->
    Pids = ets:foldl(fun(#peer_entry{pid = P, connected = true}, Acc) -> [P | Acc];
                        (_, Acc) -> Acc
                     end, [], ?PEER_TABLE),
    State = lists:foldl(fun maybe_send_local_addr/2, State0, Pids),
    Timer = erlang:send_after(?LOCAL_ADDR_TICK_MS, self(), local_addr_tick),
    {noreply, State#state{local_addr_timer = Timer}};

handle_info({local_addr_note, Addr, Dir, Info}, State) ->
    {noreply, note_version_addr_recv(Addr, Dir, Info, State)};

handle_info(feeler_tick, State0) ->
    State = maybe_open_feeler(State0),
    Timer = erlang:send_after(?FEELER_INTERVAL_MS, self(), feeler_tick),
    {noreply, State#state{feeler_timer = Timer}};

%% DNS warm-up deadline: release the connect_tick loop even if DNS never
%% returned (broken resolver, offline testnet seeds, etc.).
handle_info(dns_warmup_deadline, #state{dns_warmup_done = true} = State) ->
    %% DNS already completed — deadline is a no-op.
    {noreply, State};
handle_info(dns_warmup_deadline, State) ->
    logger:warning("peer manager: DNS warm-up timed out after ~Bs, "
                   "starting connect_tick with whatever addresses are available",
                   [?DNS_WARMUP_TIMEOUT div 1000]),
    %% DNS never returned within the warm-up window. Attempt the fixed-seed
    %% fallback now (no-op until the 60s grace has elapsed and only when the
    %% address book is still empty); the connect_tick loop re-checks too.
    State2 = maybe_add_fixed_seeds(State),
    Timer = erlang:send_after(?CONNECT_INTERVAL, self(), connect_tick),
    {noreply, State2#state{dns_warmup_done = true, connect_timer = Timer}};

%% DNS seed resolution completed
handle_info({dns_seeds_resolved, Addrs}, State) ->
    logger:info("dns seeds: discovered ~B addresses", [length(Addrs)]),
    %% Shuffle to avoid always connecting in the same order
    Shuffled = shuffle(Addrs),
    %% Merge with existing discovered addresses, dedup
    Existing = State#state.discovered,
    Merged = lists:usort(Shuffled ++ Existing),
    %% If this is the first DNS completion, release the connect_tick loop.
    State2 = State#state{discovered = Merged, dns_pending = false},
    State3 = case State2#state.dns_warmup_done of
        false ->
            Timer = erlang:send_after(?CONNECT_INTERVAL, self(), connect_tick),
            State2#state{dns_warmup_done = true, connect_timer = Timer};
        true ->
            State2
    end,
    {noreply, State3};

%% Peer messages (forwarded from peer process)
handle_info({peer_message, Pid, Command, Payload}, State) ->
    handle_peer_message(Pid, Command, Payload, State);

%% Update peer metrics
handle_info({peer_ping, Pid, PingTime}, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{min_ping_time = OldMin} = Entry] ->
            NewMin = case OldMin of
                infinity -> PingTime;
                _ -> min(OldMin, PingTime)
            end,
            ets:insert(?PEER_TABLE, Entry#peer_entry{min_ping_time = NewMin});
        [] ->
            ok
    end,
    {noreply, State};

handle_info({peer_block, Pid}, State) ->
    Now = erlang:system_time(second),
    case ets:lookup(?PEER_TABLE, Pid) of
        [Entry] ->
            ets:insert(?PEER_TABLE, Entry#peer_entry{last_block_time = Now});
        [] ->
            ok
    end,
    {noreply, State};

handle_info({peer_tx, Pid}, State) ->
    Now = erlang:system_time(second),
    case ets:lookup(?PEER_TABLE, Pid) of
        [Entry] ->
            ets:insert(?PEER_TABLE, Entry#peer_entry{last_tx_time = Now});
        [] ->
            ok
    end,
    {noreply, State};

%% BIP-130: peer signaled sendheaders. Persist on the peer_entry so
%% announce_block/2 can branch headers vs inv per peer.
handle_info({peer_sendheaders, Pid}, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [Entry] ->
            ets:insert(?PEER_TABLE, Entry#peer_entry{wants_headers = true});
        [] ->
            ok
    end,
    {noreply, State};

%% Inbound connection accepted
handle_info({accepted, Socket, Address}, State) ->
    %% accept_loop/2 keeps looping after it hands us a socket, so the
    %% acceptor is still alive here and must not be replaced. Spawning a new
    %% one per connection (as this handler used to) left one extra
    %% accept_loop process behind for every inbound connection. A new
    %% acceptor is spawned only on the acceptor's 'DOWN' below, matching
    %% Core's single accept thread (net.cpp AcceptConnection).
    {noreply, handle_inbound(Socket, Address, State)};

%% Acceptor process died (maybe listen socket closed)
handle_info({'DOWN', _MonRef, process, Pid, Reason},
            #state{acceptor = Pid} = State) ->
    logger:warning("acceptor died: ~p", [Reason]),
    %% Restart acceptor if we still have a listen socket
    case State#state.listen_socket of
        undefined ->
            {noreply, State#state{acceptor = undefined}};
        LSock ->
            Acceptor = spawn_acceptor(LSock),
            {noreply, State#state{acceptor = Acceptor}}
    end;

%% Monitored peer process died
handle_info({'DOWN', _MonRef, process, Pid, Reason}, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = Addr}] ->
            logger:debug("peer ~p (~p) process down: ~p",
                         [Addr, Pid, Reason]),
            %% Non-graceful death (peer process crashed / TCP reset /
            %% kill) reaches us only via this monitor 'DOWN', NOT via
            %% {peer_disconnected,_,_}. It must finalize the peer the
            %% same way the graceful path does, or the sync coordinator
            %% retains a zombie peer entry and block_sync leaves this
            %% peer's in-flight blocks pinned forever (they are only
            %% re-queued by block_sync:handle_peer_disconnect/2, which
            %% runs off notify_peer_disconnected). Core funnels every
            %% disconnect through FinalizeNode exactly once regardless of
            %% cause; finalize_peer/2 is our single equivalent.
            State2 = finalize_peer(Pid, State),
            {noreply, State2};
        [] ->
            {noreply, State}
    end;

%% Debounced banned.json dump (scheduled by mark_bans_dirty/1).
handle_info(dump_bans, State) ->
    State1 = State#state{ban_dump_timer = undefined,
                         last_ban_dump = erlang:monotonic_time(millisecond)},
    case save_bans(State1#state.datadir) of
        ok ->
            {noreply, State1#state{bans_dirty = false}};
        {error, Reason} ->
            logger:warning("peer manager: failed to write banned.json: ~p; "
                           "keeping bans in memory, retrying in ~B ms",
                           [Reason, ?BAN_DUMP_DELAY_MS]),
            {noreply, mark_bans_dirty(State1)}
    end;

%% Periodic cleanup of expired bans
handle_info(cleanup_expired_bans, State) ->
    cleanup_expired_bans(),
    erlang:send_after(60000, self(), cleanup_expired_bans),
    {noreply, State};

%% Periodic stale peer check
handle_info(check_stale_peers, State) ->
    State2 = after_stale_peer_pass(check_stale_peers(), State),
    Timer = erlang:send_after(?STALE_CHECK_INTERVAL, self(), check_stale_peers),
    {noreply, State2#state{stale_check_timer = Timer}};

%% Evict a stale peer (called from check_stale_peers or peer process)
handle_info({evict_peer, Pid, Reason}, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = Addr}] ->
            logger:info("peer manager: evicting stale peer ~p: ~s", [Addr, Reason]),
            beamchain_peer:disconnect(Pid);
        [] ->
            ok
    end,
    {noreply, State};

%% Stale tip detection: check if our chain tip hasn't advanced
%% Reference: Bitcoin Core TipMayBeStale() + CheckForStaleTipAndEvictPeers()
handle_info(check_stale_tip, #state{last_tip_update = LastUpdate} = State) ->
    Now = erlang:system_time(second),
    StaleDuration = Now - LastUpdate,
    State2 = case StaleDuration > ?STALE_TIP_AGE_THRESHOLD of
        true ->
            %% Our tip is stale — send getheaders to best peer and allow one
            %% extra outbound peer (never disconnect one to make room)
            logger:warning("peer_manager: potential stale tip detected "
                           "(last tip update: ~B seconds ago)", [StaleDuration]),
            %% Self-heal block download: if headers are ahead of the tip,
            %% block_sync rebuilds its frontier from chain state (a no-op
            %% when there is no gap). The 2026-10-07 wedges sat 87 and 45
            %% minutes in a state only a restart cleared.
            catch beamchain_block_sync:stale_tip_rearm(),
            handle_stale_tip_detected(State);
        false ->
            %% Core CheckForStaleTipAndEvictPeers: !TipMayBeStale() ->
            %% SetTryNewOutboundPeer(false).
            State#state{try_new_outbound = false}
    end,
    Timer = erlang:send_after(?STALE_TIP_CHECK_INTERVAL, self(), check_stale_tip),
    {noreply, State2#state{stale_tip_timer = Timer}};

%% Periodic getheaders to random peer to discover new blocks
%% Reference: Bitcoin Core SendMessages() periodic header fetch
handle_info(periodic_getheaders, State) ->
    send_periodic_getheaders(),
    Timer = erlang:send_after(?PERIODIC_HEADER_INTERVAL, self(), periodic_getheaders),
    {noreply, State#state{periodic_header_timer = Timer}};

%% ASMap health check — runs at startup and then every 3600 s.
%% Logs unique-ASN diversity across connected peers + addrman.
handle_info(asmap_health_check, State) ->
    catch asmap_health_check(),
    Timer = erlang:send_after(?ASMAP_HEALTH_CHECK_INTERVAL, self(), asmap_health_check),
    {noreply, State#state{asmap_health_timer = Timer}};

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    %% Save anchor connections (block-relay-only outbound peers)
    save_anchors(State),
    %% Close listen socket
    case State#state.listen_socket of
        undefined -> ok;
        LSock -> gen_tcp:close(LSock)
    end,
    %% Disconnect all peers
    ets:foldl(fun(#peer_entry{pid = Pid}, _) ->
        catch beamchain_peer:disconnect(Pid)
    end, ok, ?PEER_TABLE),
    ok.

%%% ===================================================================
%%% Internal: anchor connections
%%% ===================================================================

load_anchors(DataDir) ->
    AnchorFile = filename:join(DataDir, "anchors.dat"),
    case file:read_file(AnchorFile) of
        {ok, Bin} ->
            try binary_to_term(Bin) of
                Anchors when is_list(Anchors) ->
                    logger:info("peer manager: loaded ~B anchor connections",
                                [length(Anchors)]),
                    Anchors;
                _ ->
                    []
            catch
                _:_ -> []
            end;
        {error, _} ->
            []
    end.

save_anchors(#state{datadir = DataDir}) ->
    %% Save block-relay-only outbound peers as anchors
    Anchors = ets:foldl(fun
        (#peer_entry{address = Addr, direction = outbound,
                     conn_type = block_relay, connected = true}, Acc) ->
            [Addr | Acc];
        (_, Acc) ->
            Acc
    end, [], ?PEER_TABLE),
    %% Keep at most MAX_ANCHOR_CONNECTIONS
    ToSave = lists:sublist(Anchors, ?MAX_ANCHOR_CONNECTIONS),
    case ToSave of
        [] ->
            ok;
        _ ->
            AnchorFile = filename:join(DataDir, "anchors.dat"),
            ok = filelib:ensure_dir(AnchorFile),
            ok = file:write_file(AnchorFile, term_to_binary(ToSave)),
            logger:info("peer manager: saved ~B anchor connections",
                        [length(ToSave)])
    end.

try_anchor_connections(#state{anchors = []} = State) ->
    State;
try_anchor_connections(#state{anchors = Anchors} = State) ->
    %% Try to connect to anchor addresses first
    lists:foldl(fun(Address, S) ->
        case can_connect(Address, S) of
            true ->
                case do_connect(Address, block_relay, S) of
                    {ok, _Pid, S2} ->
                        logger:info("peer manager: connected to anchor ~p", [Address]),
                        S2;
                    {error, _} ->
                        S
                end;
            false ->
                S
        end
    end, State#state{anchors = []}, Anchors).

%% @doc Read the -connect peer list from the application env (written by
%% beamchain_cli:apply_opts/1) and resolve each "ip:port" / "ip" string to
%% {IP, Port}. Unparseable / unresolvable entries are dropped with a
%% warning. Returns [] when -connect is unset.
load_connect_addrs() ->
    case application:get_env(beamchain, connect, []) of
        [] -> [];
        Specs when is_list(Specs) ->
            Params = beamchain_config:network_params(),
            DefaultPort = Params#network_params.default_port,
            lists:filtermap(
              fun(Spec) -> parse_connect_spec(Spec, DefaultPort) end,
              Specs)
    end.

parse_connect_spec(Spec, DefaultPort) when is_binary(Spec) ->
    parse_connect_spec(binary_to_list(Spec), DefaultPort);
parse_connect_spec(Spec, DefaultPort) when is_list(Spec) ->
    {Host, Port} = case string:split(Spec, ":", trailing) of
        [H, PortStr] ->
            case catch list_to_integer(PortStr) of
                P when is_integer(P), P > 0, P =< 65535 -> {H, P};
                _ -> {Spec, DefaultPort}  %% colon but bad port: treat whole as host
            end;
        [H] ->
            {H, DefaultPort}
    end,
    case inet:parse_address(Host) of
        {ok, IP} ->
            {true, {IP, Port}};
        {error, _} ->
            case inet:getaddr(Host, inet) of
                {ok, IP} -> {true, {IP, Port}};
                {error, _} ->
                    logger:warning("peer manager: -connect cannot resolve ~p; "
                                   "ignoring", [Spec]),
                    false
            end
    end.

%% @doc Dial every pinned -connect peer that is not already connected.
%% Pinned peers are flagged manual=true so the eviction / ban paths never
%% touch them (Core marks -connect peers ConnectionType::MANUAL). Banned
%% pinned addresses are still dialed: -connect is an explicit operator
%% override of discovery, not of consensus bans, so we honor the ban check
%% via can_connect to stay consistent with addnode.
connect_pinned_peers(Pinned, State) ->
    lists:foldl(
      fun(Address, S) ->
          case find_peer_by_address(Address) of
              {ok, _Pid} ->
                  S;  %% already connected — nothing to do
              error ->
                  case can_connect(Address, S) of
                      true ->
                          case do_connect(Address, full_relay, true, S) of
                              {ok, _Pid, S2} ->
                                  logger:info("peer manager: -connect dialing "
                                              "pinned peer ~p", [Address]),
                                  S2;
                              {error, Reason} ->
                                  logger:debug("peer manager: -connect peer ~p "
                                               "dial failed: ~p",
                                               [Address, Reason]),
                                  S
                          end;
                      false ->
                          S
                  end
          end
      end, State, Pinned).

%%% ===================================================================
%%% Internal: netgroup secret and keyed netgroup
%%% ===================================================================

load_or_generate_netgroup_secret(DataDir) ->
    SecretFile = filename:join(DataDir, "netgroup_secret"),
    case file:read_file(SecretFile) of
        {ok, <<Secret:32/binary>>} ->
            Secret;
        _ ->
            Secret = crypto:strong_rand_bytes(32),
            ok = filelib:ensure_dir(SecretFile),
            ok = file:write_file(SecretFile, Secret),
            Secret
    end.

calculate_keyed_netgroup(Address, #state{netgroup_secret = Secret}) ->
    NG = beamchain_addrman:netgroup(Address),
    erlang:phash2({Secret, NG}).

%%% ===================================================================
%%% Internal: outbound connection logic
%%% ===================================================================

%% Network-active gate (Bitcoin Core net.cpp:2351/3022/3219): while networking
%% is disabled (`setnetworkactive false`) the outbound connect loop holds off
%% establishing ANY new connection — the -connect pinned reconnect AND the
%% addrman auto-outbound refill alike. Existing peers stay up (the stale/health
%% sweeps run unconditionally elsewhere); only NEW establishment is suppressed.
%% This clause precedes the -connect clause below so pinned reconnects are
%% suppressed too.
maybe_open_connection(#state{network_active = false} = State) ->
    State;
%% -connect mode: never fill outbound slots from addrman/DNS. Only
%% re-dial pinned peers that are not currently connected. Mirrors
%% clearbit gating maintainOutbound() on connect_address==null
%% (peer.zig:7050) while still reconnecting the manual/pinned peer.
maybe_open_connection(#state{connect_addrs = [_ | _] = Pinned} = State) ->
    connect_pinned_peers(Pinned, State);
maybe_open_connection(State) ->
    %% Use the budget counter that EXCLUDES feelers: a transient feeler probe
    %% must never count against the full-relay/block-relay capacity (Core
    %% ConnectionType::FEELER is off the slot budget).
    Outbound = count_outbound_for_budget(),
    Target = outbound_target(State),
    case Outbound >= Target of
        true ->
            State;   %% at capacity
        false ->
            try_connect_one(State)
    end.

%% @doc Anti-eclipse FEELER probe (Bitcoin Core net.cpp ThreadOpenConnections
%% FEELER branch). Open at most ONE short-lived connection to a NEW-table
%% address, OFF the full-relay/block-relay slot budget. On a SUCCESSFUL
%% handshake the {peer_connected} path promotes the address NEW->TRIED (via
%% addrman:mark_tried/1 == Core addrman.Good()) and immediately disconnects
%% the feeler; a dial-failure or handshake-failure does NOT promote.
%%
%% No-ops when:
%%   * the node is in -connect pinning mode (Core -connect bypasses
%%     ThreadOpenConnections' feeler scheduling entirely);
%%   * a feeler is already in flight (MAX_FEELER_CONNECTIONS=1, Core net.h:75);
%%   * the addrman NEW table is empty (Core's addrman.Select(newOnly=true)
%%     returns an invalid address and the attempt is skipped).
maybe_open_feeler(#state{network_active = false} = State) ->
    %% Network-active gate: a feeler is NEW outbound establishment, so while
    %% networking is disabled (`setnetworkactive false`) no feeler is opened
    %% (Core ThreadOpenConnections is the same loop gated on fNetworkActive).
    State;
maybe_open_feeler(#state{connect_addrs = [_ | _]} = State) ->
    %% -connect mode: feeler scheduling disabled (Core -connect).
    State;
maybe_open_feeler(#state{feeler_in_flight = Pid} = State)
  when is_pid(Pid) ->
    %% Enforce MAX_FEELER_CONNECTIONS=1: a feeler is already outstanding.
    %% Guard against a leaked slot if the probe pid has already died without
    %% the monitor message having been processed yet.
    case is_process_alive(Pid) of
        true  -> State;
        false -> maybe_open_feeler(State#state{feeler_in_flight = undefined})
    end;
maybe_open_feeler(State) ->
    %% Select ONE address from the NEW table only (Core addrman.Select(true)).
    case beamchain_addrman:select_address(#{new_only => true}) of
        {ok, Address} ->
            %% Skip if banned or we already have a live connection to it
            %% (Core AlreadyConnectedToAddress short-circuit in the feeler
            %% loop). We deliberately do NOT apply the outbound netgroup
            %% diversity filter here — a feeler is a transient probe and is
            %% off the outbound-selection accounting.
            case (not is_banned_internal(Address, State)) andalso
                 find_peer_by_address(Address) =:= error of
                true  -> open_feeler(Address, State);
                false -> State
            end;
        empty ->
            %% No NEW-table address to probe — nothing to do.
            State
    end.

%% @doc Open the single feeler probe. Reuses do_connect/4 with conn_type
%% `feeler`, which keeps the feeler OFF the outbound netgroup-diversity set
%% (see do_connect/4) and OFF the slot budget (see count_outbound_for_budget/0).
open_feeler(Address, State) ->
    case do_connect(Address, feeler, false, State) of
        {ok, Pid, State2} ->
            logger:debug("peer manager: opening feeler probe to ~p", [Address]),
            State2#state{feeler_in_flight = Pid};
        {error, Reason} ->
            %% Dial failure: do NOT promote (Core only calls Good() on a
            %% successful handshake). Record the attempt as a failure, exactly
            %% like a normal outbound dial-fail.
            logger:debug("peer manager: feeler dial to ~p failed: ~p",
                         [Address, Reason]),
            beamchain_addrman:mark_failed(Address),
            State
    end.

%% @doc Outbound relay slot budget. Core ThreadOpenConnections: the full-relay
%% + block-relay budget, plus ONE extra full-relay peer while
%% m_try_another_outbound_peer is set (our tip may be stale). The extra peer
%% is trimmed again by EvictExtraOutboundPeers (evict_extra_outbound_peers/2).
outbound_target(#state{try_new_outbound = Extra}) ->
    Base = ?MAX_OUTBOUND_FULL_RELAY + ?MAX_BLOCK_RELAY_ONLY,
    case Extra of
        true  -> Base + 1;
        false -> Base
    end.

%% @doc Outbound slot count for the connection budget, EXCLUDING feelers.
%% Bitcoin Core's full-relay/block-relay budget (ThreadOpenConnections counts
%% IsFullOutboundConn / IsBlockOnlyConn only; ConnectionType::FEELER hits the
%% `break` in that switch, net.cpp:2670) does not count feelers, so a feeler
%% never consumes a relay slot.
count_outbound_for_budget() ->
    ets:foldl(fun
        (#peer_entry{direction = outbound, conn_type = feeler}, C) -> C;
        (#peer_entry{direction = outbound}, C) -> C + 1;
        (_, C) -> C
    end, 0, ?PEER_TABLE).

try_connect_one(State) ->
    %% Determine what type of connection we need
    FullRelayCount = count_outbound_by_type(full_relay),
    BlockRelayCount = count_outbound_by_type(block_relay),
    ConnType = case {FullRelayCount < ?MAX_OUTBOUND_FULL_RELAY,
                     BlockRelayCount < ?MAX_BLOCK_RELAY_ONLY} of
        {true, _} -> full_relay;
        {false, true} -> block_relay;
        {false, false} -> full_relay  %% shouldn't happen
    end,
    %% First try addrman
    case beamchain_addrman:select_address() of
        {ok, Address} ->
            attempt_connection(Address, ConnType, State);
        empty ->
            %% Fall back to discovered DNS addresses
            case State#state.discovered of
                [] ->
                    %% No addresses at all, trigger DNS if needed
                    case State#state.dns_pending of
                        false ->
                            gen_server:cast(self(), resolve_dns_seeds);
                        true ->
                            ok
                    end,
                    State;
                [Address | Rest] ->
                    State2 = State#state{discovered = Rest},
                    attempt_connection(Address, ConnType, State2)
            end
    end.

attempt_connection(Address, ConnType, State) ->
    case can_connect(Address, State) of
        true ->
            case do_connect(Address, ConnType, State) of
                {ok, _Pid, State2} ->
                    %% Also add to addrman so it knows about this addr
                    beamchain_addrman:add_address(Address, 0, dns),
                    State2;
                {error, Reason} ->
                    logger:debug("failed to connect to ~p: ~p",
                                 [Address, Reason]),
                    beamchain_addrman:mark_failed(Address),
                    State
            end;
        false ->
            State
    end.

%% Check if we should connect to this address
can_connect(Address, State) ->
    not is_banned_internal(Address, State)
        andalso find_peer_by_address(Address) =:= error
        andalso has_netgroup_diversity(Address, State).

%% @doc Retrieve the loaded ASMap binary from persistent_term, or undefined.
%%
%% Used by netgroup-diversity checks so that, when an ASMap is configured,
%% two peers in the same /16 but different ASNs are treated as distinct
%% netgroups for outbound eclipse-protection purposes (BUG-9 fix).
%% Mirrors the same caching pattern as get_mapped_as/1.
-spec get_asmap_binary() -> binary() | undefined.
get_asmap_binary() ->
    Path = try beamchain_config:asmap_path()
           catch _:_ -> undefined
           end,
    case Path of
        undefined ->
            undefined;
        _ ->
            case persistent_term:get({beamchain_asmap, Path}, undefined) of
                undefined ->
                    case beamchain_asmap:load_asmap(Path) of
                        {ok, Asmap} ->
                            persistent_term:put({beamchain_asmap, Path}, Asmap),
                            Asmap;
                        {error, _} ->
                            undefined
                    end;
                Asmap ->
                    Asmap
            end
    end.

%% Ensure we don't connect to more than 1 outbound peer per netgroup.
%% When an ASMap is loaded, uses ASN-derived group for eclipse-protection
%% (BUG-9 fix): peers in different ASNs but same /16 are now treated as
%% distinct netgroups, preventing a single AS from filling all outbound slots.
%% Mirrors Bitcoin Core net.cpp CConnman::AttemptToEvictConnection() and
%% OpenNetworkConnection() which both use CAddress::GetGroup() →
%% NetGroupManager::GetGroup() honouring m_asmap when non-empty.
has_netgroup_diversity(Address, #state{outbound_netgroups = NGs}) ->
    Asmap = get_asmap_binary(),
    NG = beamchain_addrman:netgroup(Address, Asmap),
    not sets:is_element(NG, NGs).

count_outbound_by_type(Type) ->
    ets:foldl(fun
        (#peer_entry{direction = outbound, conn_type = T}, C) when T =:= Type ->
            C + 1;
        (_, C) ->
            C
    end, 0, ?PEER_TABLE).

do_connect(Address, ConnType, State) ->
    do_connect(Address, ConnType, false, State).

do_connect({IP, _Port} = Address, ConnType, IsManual, State) ->
    case beamchain_peer:connect(Address, self(), #{}) of
        {ok, Pid} ->
            MonRef = erlang:monitor(process, Pid),
            Now = erlang:system_time(second),
            Entry = #peer_entry{
                pid = Pid,
                address = Address,
                direction = outbound,
                conn_type = ConnType,
                mon_ref = MonRef,
                connected = false,
                connect_time = Now,
                keyed_netgroup = calculate_keyed_netgroup(Address, State),
                network_type = get_network_type(IP),
                manual = IsManual
            },
            ets:insert(?PEER_TABLE, Entry),
            case ConnType of
                feeler ->
                    %% A FEELER is a transient probe and must NOT influence
                    %% outbound peer selection: Core's ThreadOpenConnections
                    %% netgroup-diversity switch hits the `break` for
                    %% ConnectionType::FEELER (net.cpp:2670), so the feeler's
                    %% netgroup is never inserted into outbound_ipv46_peer_netgroups.
                    %% Keep outbound_netgroups untouched here so the feeler never
                    %% blocks a real outbound to the same /16.
                    {ok, Pid, State};
                _ ->
                    %% Track netgroup for diversity (before connection completes).
                    %% Use asmap-aware netgroup so ASN-diversity is enforced when
                    %% an ASMap is loaded (BUG-9 fix: must be consistent with
                    %% has_netgroup_diversity/2 which also uses get_asmap_binary()).
                    Asmap = get_asmap_binary(),
                    NG = beamchain_addrman:netgroup(Address, Asmap),
                    NGs = sets:add_element(NG, State#state.outbound_netgroups),
                    {ok, Pid, State#state{outbound_netgroups = NGs}}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%%% ===================================================================
%%% Internal: inbound eviction (Bitcoin Core parity)
%%% ===================================================================

%% @doc Select a peer to evict when we're at inbound capacity.
%% Returns {ok, Pid} if a peer should be evicted, or none if all are protected.
select_peer_to_evict() ->
    %% Collect all inbound peers as eviction candidates
    Candidates = ets:foldl(fun
        (#peer_entry{direction = inbound, connected = true} = E, Acc) ->
            [E | Acc];
        (_, Acc) ->
            Acc
    end, [], ?PEER_TABLE),

    case Candidates of
        [] ->
            none;
        _ ->
            %% Apply Bitcoin Core's eviction protection algorithm
            select_eviction_victim(Candidates)
    end.

select_eviction_victim(Candidates) ->
    %% Step 1: Protect 4 peers by netgroup (deterministically)
    C1 = protect_by_netgroup(Candidates, ?EVICTION_PROTECT_BY_NETGROUP),

    %% Step 2: Protect 8 peers with lowest ping time
    C2 = protect_by_ping(C1, ?EVICTION_PROTECT_BY_PING),

    %% Step 3: Protect 4 peers that most recently sent transactions
    C3 = protect_by_tx_time(C2, ?EVICTION_PROTECT_BY_TX_TIME),

    %% Step 4: Protect 4 peers that most recently sent blocks
    C4 = protect_by_block_time(C3, ?EVICTION_PROTECT_BY_BLOCK_TIME),

    case C4 of
        [] ->
            none;
        _ ->
            %% Evict from the netgroup with the most connections
            %% Select the newest peer from that netgroup
            evict_from_largest_netgroup(C4)
    end.

protect_by_netgroup(Candidates, N) ->
    %% Sort by keyed netgroup, take first N (protect), return rest
    Sorted = lists:sort(fun(#peer_entry{keyed_netgroup = A},
                            #peer_entry{keyed_netgroup = B}) ->
        A =< B
    end, Candidates),
    drop_first_n(Sorted, N).

protect_by_ping(Candidates, N) ->
    %% Sort by ping time (lowest first), protect first N
    Sorted = lists:sort(fun(#peer_entry{min_ping_time = A},
                            #peer_entry{min_ping_time = B}) ->
        compare_ping(A, B)
    end, Candidates),
    drop_first_n(Sorted, N).

compare_ping(infinity, infinity) -> true;
compare_ping(infinity, _) -> false;
compare_ping(_, infinity) -> true;
compare_ping(A, B) -> A =< B.

protect_by_tx_time(Candidates, N) ->
    %% Sort by last tx time (most recent first), protect first N
    Sorted = lists:sort(fun(#peer_entry{last_tx_time = A},
                            #peer_entry{last_tx_time = B}) ->
        A >= B
    end, Candidates),
    drop_first_n(Sorted, N).

protect_by_block_time(Candidates, N) ->
    %% Sort by last block time (most recent first), protect first N
    Sorted = lists:sort(fun(#peer_entry{last_block_time = A},
                            #peer_entry{last_block_time = B}) ->
        A >= B
    end, Candidates),
    drop_first_n(Sorted, N).

drop_first_n(List, N) when N >= length(List) -> [];
drop_first_n(List, N) -> lists:nthtail(N, List).

evict_from_largest_netgroup(Candidates) ->
    %% Group by keyed netgroup
    Groups = lists:foldl(fun(#peer_entry{keyed_netgroup = NG} = E, Acc) ->
        maps:update_with(NG, fun(L) -> [E | L] end, [E], Acc)
    end, #{}, Candidates),

    %% Find the largest group
    {_LargestNG, LargestGroup} = maps:fold(fun(NG, Peers, {BestNG, BestPeers}) ->
        case length(Peers) > length(BestPeers) of
            true -> {NG, Peers};
            false -> {BestNG, BestPeers}
        end
    end, {undefined, []}, Groups),

    case LargestGroup of
        [] ->
            none;
        _ ->
            %% Evict the newest peer from this group (most recently connected)
            Newest = lists:foldl(fun
                (#peer_entry{connect_time = T} = E, #peer_entry{connect_time = BT}) when T > BT ->
                    E;
                (#peer_entry{} = E, undefined) ->
                    E;
                (_, Best) ->
                    Best
            end, undefined, LargestGroup),
            case Newest of
                undefined -> none;
                #peer_entry{pid = Pid} -> {ok, Pid}
            end
    end.

%%% ===================================================================
%%% Internal: peer registry helpers
%%% ===================================================================

%% @doc Single peer-finalization path, mirroring Bitcoin Core's
%% PeerManagerImpl::FinalizeNode (net_processing.cpp:1675). Every
%% disconnection — graceful ({peer_disconnected,_,_}), forced by a ban
%% ({peer_banned,_,_}), or a non-graceful process death ('DOWN') — MUST
%% funnel through here exactly once so that:
%%   1. the sync coordinator drops the peer from header_sync's
%%      peer_heights / sync_peer and block_sync's peers / peer_stats maps,
%%      and block_sync re-queues any blocks that were in flight from it
%%      (handle_peer_disconnect/2); without this the dead peer becomes a
%%      zombie entry and its in-flight blocks wedge the pipeline forever;
%%   2. the orphan pool is pruned of orphans announced by this peer
%%      (Core TxOrphanage::EraseForPeer);
%%   3. the ETS peer table + outbound netgroup set are updated.
%% Idempotent: if the peer is already gone from the ETS table the sync /
%% orphan notifications are still cheap no-ops downstream.
finalize_peer(Pid, State) ->
    beamchain_sync:notify_peer_disconnected(Pid),
    %% W103 BUG-13 + W125 fix: clean orphans announced by this peer.
    %% Mirrors Bitcoin Core TxOrphanage::EraseForPeer(nodeid) on disconnect.
    %% As of W125 the orphan record carries the peer's pid, so this is now
    %% an actual prune (not the old no-op stub).  Bounded eviction over the
    %% by-peer ordered_set index — O(k log N) where k = orphans-from-peer.
    beamchain_mempool:erase_orphans_for_peer(Pid),
    %% Anti-eclipse: if the disconnecting peer is the in-flight feeler, clear
    %% the slot so the next feeler_tick can open a new probe (MAX_FEELER=1).
    %% This covers the handshake-FAIL path (the feeler process dies before
    %% {peer_connected} ever fires — no promotion happens, exactly as Core),
    %% as well as the normal post-promote disconnect.
    State0 = State#state{local_addr_next =
                             maps:remove(Pid, State#state.local_addr_next)},
    State1 = case State0#state.feeler_in_flight of
        Pid -> State0#state{feeler_in_flight = undefined};
        _   -> State0
    end,
    remove_peer_and_update(Pid, State1).

remove_peer_and_update(Pid, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = Addr, direction = Dir, conn_type = CT,
                     mon_ref = MonRef}] ->
            erlang:demonitor(MonRef, [flush]),
            ets:delete(?PEER_TABLE, Pid),
            %% Update outbound netgroups if needed. A FEELER never inserted its
            %% netgroup into outbound_netgroups (see do_connect/4), so we must
            %% NOT delete it here — doing so could evict the netgroup of a real
            %% outbound peer that happens to share the same /16.
            case {Dir, CT} of
                {outbound, feeler} ->
                    State;
                {outbound, _} ->
                    NG = beamchain_addrman:netgroup(Addr),
                    NGs = sets:del_element(NG, State#state.outbound_netgroups),
                    State#state{outbound_netgroups = NGs};
                {inbound, _} ->
                    State
            end;
        [] ->
            State
    end.

find_peer_by_address(Address) ->
    %% Use ets:select with a match spec to avoid dialyzer complaints about
    %% using '_' wildcards in typed record fields.
    MS = ets:fun2ms(fun(#peer_entry{address = A, pid = P}) when A =:= Address ->
                        P
                    end),
    case ets:select(?PEER_TABLE, MS) of
        [Pid | _] -> {ok, Pid};
        [] -> error
    end.

count_by_direction(Dir) ->
    ets:foldl(fun(#peer_entry{direction = D}, Count) ->
        case D of
            Dir -> Count + 1;
            _   -> Count
        end
    end, 0, ?PEER_TABLE).

entry_to_map(#peer_entry{pid = Pid, address = Addr, direction = Dir,
                         connected = Conn, info = Info, conn_type = ConnType,
                         best_height = BestHeight,
                         announced_hash = AnnouncedHash,
                         last_block_time = LastBlockTime}) ->
    #{pid => Pid, address => Addr, direction => Dir,
      connected => Conn, info => Info, conn_type => ConnType,
      best_height => BestHeight, announced_hash => AnnouncedHash,
      last_block_time => LastBlockTime}.

%%% ===================================================================
%%% Internal: message handling
%%% ===================================================================

%% Data requests (getdata, getheaders, mempool, getcf*, getblocktxn) are NOT served
%% here: they read blocks / headers / the mempool through other gen_servers
%% (beamchain_db calls of up to 30 s under load) and used to block this
%% process -- inbound accepts timed out (check_inbound) and every peer's
%% traffic stalled behind one peer's request. Hand the request back to the
%% requesting peer's own process (beamchain_peer:serve_request/3), which
%% serves it via serve_peer_request/3 below: one request at a time per
%% peer, never in the manager.
handle_peer_message(Pid, Command, Payload, State)
  when Command =:= getdata; Command =:= getheaders; Command =:= mempool;
       Command =:= getcfilters; Command =:= getcfheaders;
       Command =:= getcfcheckpt; Command =:= getblocktxn ->
    beamchain_peer:serve_request(Pid, Command, Payload),
    {noreply, State};
handle_peer_message(Pid, addr, Payload, State) ->
    handle_addr_msg(Pid, Payload, State);
handle_peer_message(Pid, addrv2, Payload, State) ->
    handle_addrv2_msg(Pid, Payload, State);
handle_peer_message(Pid, getaddr, _Payload, State) ->
    handle_getaddr_msg(Pid, State);
%% Sync-related messages: forward to sync coordinator
handle_peer_message(Pid, headers, Payload, State) ->
    note_block_announcement(Pid, headers, Payload),
    beamchain_sync:handle_peer_message(Pid, headers, Payload),
    {noreply, State};
handle_peer_message(Pid, inv, Payload, State) ->
    note_block_announcement(Pid, inv, Payload),
    beamchain_sync:handle_peer_message(Pid, inv, Payload),
    {noreply, State};
handle_peer_message(Pid, block, Payload, State) ->
    note_block_announcement(Pid, block, Payload),
    beamchain_sync:handle_peer_message(Pid, block, Payload),
    {noreply, State};
handle_peer_message(Pid, tx, Payload, State) ->
    beamchain_sync:handle_peer_message(Pid, tx, Payload),
    {noreply, State};
handle_peer_message(Pid, notfound, Payload, State) ->
    beamchain_sync:handle_peer_message(Pid, notfound, Payload),
    {noreply, State};
%% BIP152 compact block messages: forward to sync. Without these, a peer's
%% cmpctblock push (the whole point of sendcmpct announce=true) was caught
%% by peer.erl's dispatch_message catch-all, forwarded here via the
%% {peer_message, ...} mailbox, then silently dropped by the _Command
%% catch-all clause below — never reaching beamchain_sync's
%% route_message/handle_cmpctblock_received pipeline. This was the
%% upstream of the persistent lag=1-2 drift; both the announce=true
%% (peer.erl) and unsolicited-cmpctblock (block_sync.erl) fixes were
%% downstream of this gap and so could not fire.
handle_peer_message(Pid, cmpctblock, Payload, State) ->
    note_block_announcement(Pid, cmpctblock, Payload),
    beamchain_sync:handle_peer_message(Pid, cmpctblock, Payload),
    {noreply, State};
handle_peer_message(Pid, blocktxn, Payload, State) ->
    beamchain_sync:handle_peer_message(Pid, blocktxn, Payload),
    {noreply, State};
handle_peer_message(_Pid, _Command, _Payload, State) ->
    {noreply, State}.

%%% ===================================================================
%%% BIP-157 message handlers
%%% ===================================================================

%% BIP-157 protocol limits — Core disconnects for violations.
%% bitcoin-core/src/net_processing.cpp:183-186 + PrepareBlockFilterRequest.
-define(MAX_GETCFILTERS_SIZE,  1000).
-define(MAX_GETCFHEADERS_SIZE, 2000).

handle_getcfilters_msg(Pid, Payload) ->
    case beamchain_p2p_msg:decode_payload(getcfilters, Payload) of
        {ok, #{filter_type := FT, start_height := Start,
               stop_hash := Stop}} ->
            BasicFT = beamchain_blockfilter:basic_filter_type(),
            case FT of
                BasicFT ->
                    %% BUG-2/BUG-3 fix: enforce MAX_GETCFILTERS_SIZE cap.
                    %% Core disconnects the peer when start > stop or when
                    %% stop_height - start_height >= MAX_GETCFILTERS_SIZE.
                    %% We resolve stop_hash → height to check; if we cannot
                    %% resolve (not yet indexed), silently ignore.
                    %% bitcoin-core/src/net_processing.cpp:3291-3304.
                    case stop_hash_to_height(Stop) of
                        {ok, StopHeight} when Start > StopHeight ->
                            logger:debug(
                                "peer ~p sent invalid getcfilters "
                                "start=~p > stop=~p, disconnecting",
                                [Pid, Start, StopHeight]),
                            beamchain_peer:disconnect(Pid);
                        {ok, StopHeight}
                          when StopHeight - Start >= ?MAX_GETCFILTERS_SIZE ->
                            logger:debug(
                                "peer ~p requested too many cfilters: "
                                "~p / ~p, disconnecting",
                                [Pid, StopHeight - Start + 1,
                                 ?MAX_GETCFILTERS_SIZE]),
                            beamchain_peer:disconnect(Pid);
                        {ok, _StopHeight} ->
                            case beamchain_blockfilter_index:get_filter_range(
                                    Start, Stop) of
                                {ok, Pairs} ->
                                    lists:foreach(
                                        fun({BH, FB}) ->
                                            beamchain_peer:send_message(Pid,
                                                {cfilter,
                                                 #{filter_type => FT,
                                                   block_hash => BH,
                                                   filter => FB}})
                                        end, Pairs);
                                _ -> ok
                            end;
                        _ -> ok
                    end;
                _ ->
                    %% BUG-2 fix: unknown filter type — disconnect per Core.
                    %% bitcoin-core/src/net_processing.cpp:3271-3276
                    %% (PrepareBlockFilterRequest sets fDisconnect=true).
                    logger:debug(
                        "peer ~p requested unsupported filter type ~p "
                        "(getcfilters), disconnecting", [Pid, FT]),
                    beamchain_peer:disconnect(Pid)
            end;
        _ -> ok
    end.

handle_getcfheaders_msg(Pid, Payload) ->
    case beamchain_p2p_msg:decode_payload(getcfheaders, Payload) of
        {ok, #{filter_type := FT, start_height := Start,
               stop_hash := Stop}} ->
            BasicFT = beamchain_blockfilter:basic_filter_type(),
            case FT of
                BasicFT ->
                    %% BUG-2/BUG-3 fix: enforce MAX_GETCFHEADERS_SIZE cap.
                    %% bitcoin-core/src/net_processing.cpp:3291-3304.
                    case stop_hash_to_height(Stop) of
                        {ok, StopHeight} when Start > StopHeight ->
                            logger:debug(
                                "peer ~p sent invalid getcfheaders "
                                "start=~p > stop=~p, disconnecting",
                                [Pid, Start, StopHeight]),
                            beamchain_peer:disconnect(Pid);
                        {ok, StopHeight}
                          when StopHeight - Start >= ?MAX_GETCFHEADERS_SIZE ->
                            logger:debug(
                                "peer ~p requested too many cfheaders: "
                                "~p / ~p, disconnecting",
                                [Pid, StopHeight - Start + 1,
                                 ?MAX_GETCFHEADERS_SIZE]),
                            beamchain_peer:disconnect(Pid);
                        {ok, _StopHeight} ->
                            case beamchain_blockfilter_index:get_header_range(
                                    Start, Stop) of
                                {ok, {PrevHeader, FilterHashes}} ->
                                    beamchain_peer:send_message(Pid,
                                        {cfheaders,
                                         #{filter_type => FT,
                                           stop_hash => Stop,
                                           prev_header => PrevHeader,
                                           filter_hashes => FilterHashes}});
                                _ -> ok
                            end;
                        _ -> ok
                    end;
                _ ->
                    %% BUG-2 fix: unknown filter type — disconnect per Core.
                    logger:debug(
                        "peer ~p requested unsupported filter type ~p "
                        "(getcfheaders), disconnecting", [Pid, FT]),
                    beamchain_peer:disconnect(Pid)
            end;
        _ -> ok
    end.

handle_getcfcheckpt_msg(Pid, Payload) ->
    case beamchain_p2p_msg:decode_payload(getcfcheckpt, Payload) of
        {ok, #{filter_type := FT, stop_hash := Stop}} ->
            BasicFT = beamchain_blockfilter:basic_filter_type(),
            case FT of
                BasicFT ->
                    %% Resolve stop_hash → height.  Use the index's own
                    %% height index; if the stop block isn't indexed
                    %% (e.g. on a fork) we silently drop the request.
                    case stop_hash_to_height(Stop) of
                        {ok, StopHeight} ->
                            case beamchain_blockfilter_index:get_checkpoints(
                                    StopHeight, Stop) of
                                {ok, Headers} ->
                                    beamchain_peer:send_message(Pid,
                                        {cfcheckpt,
                                         #{filter_type => FT,
                                           stop_hash => Stop,
                                           headers => Headers}});
                                _ -> ok
                            end;
                        _ -> ok
                    end;
                _ ->
                    %% BUG-2 fix: unknown filter type — disconnect per Core.
                    logger:debug(
                        "peer ~p requested unsupported filter type ~p "
                        "(getcfcheckpt), disconnecting", [Pid, FT]),
                    beamchain_peer:disconnect(Pid)
            end;
        _ -> ok
    end.

%% BUG-5 fix: O(1) stop_hash → height resolution via the reverse index.
%% The previous implementation was O(tip) and exposed a DoS vector:
%% a peer could send a stop_hash not in the index and force beamchain to
%% scan the entire height→hash table.  The index now maintains a reverse
%% hash→height entry (prefix 'r') that is kept in sync with add_block /
%% remove_block.  This is analogous to Core's O(1) LookupBlockIndex.
%% bitcoin-core/src/net_processing.cpp:3280.
stop_hash_to_height(Stop) ->
    beamchain_blockfilter_index:get_height_by_hash(Stop).

handle_addr_msg(Pid, Payload, State) ->
    case beamchain_p2p_msg:decode_payload(addr, Payload) of
        {ok, #{addrs := Addrs}} when length(Addrs) =< 1000 ->
            %% W104 anti-eclipse: rate-limit the inbound addresses through the
            %% per-peer token bucket BEFORE storing them (Core ProcessAddrs,
            %% net_processing.cpp:5644). The SAME bucket is shared with the
            %% addrv2 handler below so an attacker cannot bypass the limit by
            %% switching message type.
            {Admitted, Dropped} = apply_addr_rate_limit(Pid, Addrs),
            %% Core net_processing.cpp:5678-5680: clamp timestamps that are
            %% pre-2001 (nTime <= 100000000) OR more than 10 minutes in the
            %% future before storing or relaying. Both conditions replace nTime
            %% with (now - 5 days). Applied AFTER rate-limiting so the clamped
            %% value is what reaches addrman and any relay recipients.
            Now = erlang:system_time(second),
            Clamped = [clamp_addr_timestamp(E, Now) || E <- Admitted],
            %% Feed clamped addresses to addrman, sourced from this peer.
            store_relayed_addrs(Pid, Clamped),
            logger:debug("received ~B addresses from ~p (~B admitted, ~B "
                         "rate-limited)",
                         [length(Addrs), Pid, length(Clamped), Dropped]),
            %% Relay to 2 random peers (BIP155)
            relay_addr_to_random_peers(Pid, {addr, #{addrs => Clamped}}, State),
            {noreply, State};
        {ok, #{addrs := Addrs}} when length(Addrs) > 1000 ->
            %% Too many addresses, misbehaving
            beamchain_peer:add_misbehavior(Pid, 20),
            {noreply, State};
        _ ->
            {noreply, State}
    end.

%% @doc Handle addrv2 messages (BIP155).
handle_addrv2_msg(Pid, Payload, State) ->
    case beamchain_p2p_msg:decode_payload(addrv2, Payload) of
        {ok, #{addrs := Addrs}} when length(Addrs) =< 1000 ->
            %% W104 anti-eclipse: addrv2 is routed through the SAME per-peer
            %% token bucket as addr (Core ProcessAddrs handles both ADDR and
            %% ADDRV2, net_processing.cpp:4022). Without this an attacker could
            %% flood addrv2 to bypass an addr-only rate limit.
            {Admitted, Dropped} = apply_addr_rate_limit(Pid, Addrs),
            %% Core net_processing.cpp:5678-5680: clamp timestamps (same rule
            %% as addr handler above — shared ProcessAddrs path in Core).
            Now = erlang:system_time(second),
            Clamped = [clamp_addr_timestamp(E, Now) || E <- Admitted],
            %% Add the IP entries to addrman, sourced from this peer
            %% (non-IP networks are not stored yet, as before).
            store_relayed_addrs(Pid, [E || #{ip := _} = E <- Clamped]),
            logger:debug("received ~B addrv2 entries from ~p (~B admitted, ~B "
                         "rate-limited)",
                         [length(Addrs), Pid, length(Clamped), Dropped]),
            %% Relay to 2 random peers
            relay_addr_to_random_peers(Pid, {addr, #{addrs => Clamped}}, State),
            {noreply, State};
        _ ->
            {noreply, State}
    end.

%% @doc Hand a peer's relayed addresses to addrman with that peer's address as
%% the source, as Core does (ProcessAddrs: m_addrman.Add(vAddrOk, pfrom.addr,
%% 2h)). The source picks the source group, which caps the new buckets one
%% relaying network can fill at 64 of 1024. Passing the pid instead (as this
%% used to) mapped every peer to one group, so all gossip shared <=64 buckets.
%% Entries keep their clamped nTime; addrman applies the 2h penalty.
store_relayed_addrs(_Pid, []) ->
    ok;
store_relayed_addrs(Pid, Entries) ->
    Source = case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = {_, _} = Addr}] -> Addr;
        _ -> Pid
    end,
    beamchain_addrman:add_addresses(Entries, Source).

%% @doc Apply the inbound-addr token bucket to a batch of addresses, returning
%% {Admitted, NumDropped} and persisting the updated bucket back to the peer's
%% ETS row. Mirrors Bitcoin Core PeerManagerImpl::ProcessAddrs
%% (net_processing.cpp:5639-5668):
%%   * refill = max(0, now - last_ts) * MAX_ADDR_RATE_PER_SECOND, capped at
%%     MAX_ADDR_PROCESSING_TOKEN_BUCKET (1000);
%%   * spend one token per address; when the bucket drops below one token a
%%     RATE-LIMITED peer's remaining addresses are silently dropped;
%%   * NoBan / manual peers (Core NetPermissionFlags::Addr) are NOT
%%     rate-limited and keep every address.
%% The bucket is stored at 10x integer scale (see beamchain_protocol.hrl):
%% 10 == 1.0 token. Both addr and addrv2 call this, sharing the one bucket.
-spec apply_addr_rate_limit(pid(), [map()]) ->
          {[map()], non_neg_integer()}.
apply_addr_rate_limit(Pid, Addrs) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{addr_token_bucket = Bucket0, addr_token_ts = TsOld,
                     noban = NoBan, manual = Manual} = Entry] ->
            NowMs = erlang:monotonic_time(millisecond),
            %% First message on the connection: anchor the timestamp without
            %% crediting a huge refill from ts=0.
            Ts = case TsOld of 0 -> NowMs; _ -> TsOld end,
            %% refill (10x scale) = elapsed_ms * rate_num / (rate_den * 1000)
            %% = elapsed_ms * 1 / (10 * 1000) * 10  ==  elapsed_ms / 1000.
            ElapsedMs = max(0, NowMs - Ts),
            Refill = (ElapsedMs * ?MAX_ADDR_RATE_PER_SECOND_NUM * 10)
                       div (?MAX_ADDR_RATE_PER_SECOND_DEN * 1000),
            Cap = ?MAX_ADDR_PROCESSING_TOKEN_BUCKET * 10,
            Bucket1 = min(Cap, Bucket0 + Refill),
            RateLimited = not (NoBan orelse Manual),
            {Admitted, BucketN, Dropped} =
                spend_addr_tokens(Addrs, Bucket1, RateLimited, [], 0),
            ets:insert(?PEER_TABLE,
                       Entry#peer_entry{addr_token_bucket = BucketN,
                                        addr_token_ts = NowMs}),
            {lists:reverse(Admitted), Dropped};
        [] ->
            %% Unknown peer (not registered): admit nothing, treat as dropped.
            {[], length(Addrs)}
    end.

%% Spend one token (10 units at 10x scale) per address. When the bucket falls
%% below one token, a rate-limited peer's remaining addresses are dropped; an
%% unlimited (NoBan/manual) peer keeps them all (Core ProcessAddrs:5658-5663).
spend_addr_tokens([], Bucket, _RateLimited, Acc, Dropped) ->
    {Acc, Bucket, Dropped};
spend_addr_tokens([Addr | Rest], Bucket, RateLimited, Acc, Dropped) ->
    case Bucket < 10 of
        true when RateLimited ->
            %% Out of tokens: drop the remaining addresses for this peer.
            spend_addr_tokens(Rest, Bucket, RateLimited, Acc, Dropped + 1);
        true ->
            %% Unlimited peer: keep the address, do not go below zero.
            spend_addr_tokens(Rest, Bucket, RateLimited, [Addr | Acc], Dropped);
        false ->
            spend_addr_tokens(Rest, Bucket - 10, RateLimited,
                              [Addr | Acc], Dropped)
    end.

%% @doc Clamp a peer-supplied addr/addrv2 timestamp to a sane range.
%%
%% Mirrors Bitcoin Core net_processing.cpp ProcessAddrs:5678-5680:
%%   if (addr.nTime <= NodeSeconds{100000000s} || addr.nTime > current_time + 10min)
%%       addr.nTime = current_time - 5*24h;
%%
%% Two conditions that trigger a clamp to (now - 5 days):
%%   1. Timestamp is pre-2001 (<=100000000 seconds since epoch) — clearly
%%      bogus or unset; Core treats anything this old as stale.
%%   2. Timestamp is more than 10 minutes in the future — the peer's clock is
%%      wrong or it is lying; accept the address but use a conservative age.
%%
%% The clamped value (now - 432000) ensures addrman ages out the entry
%% naturally while not rejecting the address outright. This prevents a peer
%% from poisoning addrman with either ancient garbage or far-future timestamps
%% that would suppress normal eviction.
-spec clamp_addr_timestamp(map(), non_neg_integer()) -> map().
clamp_addr_timestamp(#{timestamp := T} = Entry, Now) ->
    %% 100_000_000 s = 2001-09-08T21:46:40Z (Core's pre-2001 guard)
    %% 600 s = 10 minutes (Core's future guard)
    %% 432000 s = 5 * 24 * 3600 (Core's fallback age: current_time - 5*24h)
    case T =< 100000000 orelse T > Now + 600 of
        true  -> Entry#{timestamp => Now - 432000};
        false -> Entry
    end;
clamp_addr_timestamp(Entry, _Now) ->
    %% No timestamp field — leave the entry untouched.
    Entry.

%% @doc Answer a getaddr (Bitcoin Core net_processing.cpp GETADDR handler,
%% ~line 4816). Three anti-eclipse / anti-fingerprinting guards:
%%
%%   1. Ignore getaddr from OUTBOUND peers (Core: `if (!pfrom.IsInboundConn())
%%      return;`, net_processing.cpp:4821). An attacker that seeds our addrman
%%      with fake addresses and later requests them via getaddr can fingerprint
%%      a NAT'd node that can only make outbound connections — so we never
%%      answer getaddr on a connection WE opened.
%%   2. Answer only the FIRST getaddr per connection (Core m_getaddr_recvd,
%%      net_processing.cpp:4833). Repeats are silently dropped.
%%   3. Cap the response at min(MAX_ADDR_TO_SEND, floor(0.23 * addrman_size))
%%      (Core GetAddresses(..., MAX_ADDR_TO_SEND=1000, MAX_PCT_ADDR_TO_SEND=23),
%%      net_processing.cpp:4842 -> addrman.cpp:800, integer floor). Returning
%%      the whole table is a privacy / bandwidth-amplification vector.
handle_getaddr_msg(Pid, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{direction = outbound}] ->
            %% Guard 1: never answer getaddr from a peer we dialed.
            logger:debug("peer manager: ignoring getaddr from outbound ~p", [Pid]),
            {noreply, State};
        [#peer_entry{getaddr_recvd = true}] ->
            %% Guard 2: already answered one getaddr on this connection.
            logger:debug("peer manager: ignoring repeated getaddr from ~p", [Pid]),
            {noreply, State};
        [#peer_entry{direction = inbound} = Entry] ->
            %% Mark this connection as having received its one getaddr.
            ets:insert(?PEER_TABLE, Entry#peer_entry{getaddr_recvd = true}),
            %% Guard 3: 23% cap. addrman_size = new + tried.
            {New, Tried} = beamchain_addrman:count(),
            Size = New + Tried,
            Cap = getaddr_cap(Size),
            Addrs = beamchain_addrman:get_addresses(Cap),
            Now = erlang:system_time(second),
            Entries = [#{timestamp => Now, services => 0,
                         ip => IP, port => Port} || {IP, Port} <- Addrs],
            case Entries of
                [] -> ok;
                _  -> beamchain_peer:send_message(Pid, {addr, #{addrs => Entries}})
            end,
            {noreply, State};
        [] ->
            %% Unknown / not-yet-registered peer: ignore.
            {noreply, State}
    end.

%% @doc Compute the getaddr response cap. Mirrors Bitcoin Core
%% AddrManImpl::GetAddr_ (addrman.cpp:800): nNodes = max_pct * nNodes / 100
%% — INTEGER DIVISION (FLOOR), not ceil — then min with max_addresses
%% (MAX_ADDR_TO_SEND=1000). max_pct == MAX_PCT_ADDR_TO_SEND == 23
%% (net_processing.cpp:188). Core does NOT clamp the floor up to 1: a tiny
%% addrman where 23*Size < 100 yields 0 (e.g. Size=1..4 -> 0), so we must
%% NOT add a max(1, _) — that would over-disclose addresses Core withholds.
-spec getaddr_cap(non_neg_integer()) -> non_neg_integer().
getaddr_cap(0) -> 0;
getaddr_cap(Size) ->
    %% floor(0.23 * Size) == (Size * 23) div 100
    Pct = (Size * ?MAX_PCT_ADDR_TO_SEND) div 100,
    min(?MAX_ADDR_TO_SEND, Pct).

%% @doc Relay an addr message to up to 2 random connected peers (not the source).
relay_addr_to_random_peers(SourcePid, Msg, _State) ->
    AllPeers = ets:foldl(fun(#peer_entry{} = E, Acc) -> [E | Acc] end,
                         [], ?PEER_TABLE),
    Candidates = [P || P <- AllPeers,
                       P#peer_entry.pid =/= SourcePid,
                       P#peer_entry.connected =:= true],
    case Candidates of
        [] -> ok;
        _ ->
            Shuffled = [X || {_, X} <- lists:sort(
                [{rand:uniform(), C} || C <- Candidates])],
            Targets = lists:sublist(Shuffled, 2),
            lists:foreach(fun(#peer_entry{pid = TargetPid}) ->
                beamchain_peer:send_message(TargetPid, Msg)
            end, Targets)
    end.

%% @doc Serve one data request for peer Pid. Called in the PEER's process
%% (beamchain_peer ready/3 {serve, ...}), never in this gen_server.
-spec serve_peer_request(pid(), atom(), binary()) -> term().
serve_peer_request(Pid, getdata, Payload) ->
    handle_getdata_msg(Pid, Payload);
serve_peer_request(Pid, getheaders, Payload) ->
    handle_getheaders_msg(Pid, Payload);
%% BIP152 getblocktxn: a block read, so it is served here under the serve
%% slot like getdata, not in beamchain_sync (beamchain_sync:serve_getblocktxn/2).
serve_peer_request(Pid, getblocktxn, Payload) ->
    beamchain_sync:serve_getblocktxn(Pid, Payload);
%% BIP35: peer requested our complete mempool. Respond with one or more inv
%% messages enumerating every txid (or wtxid, if peer signaled wtxidrelay)
%% currently in the mempool, chunked at MAX_INV_SIZE. Decode + the message
%% type registry were wired in beamchain_p2p_msg, but no handler existed
%% here — the message hit the catch-all below and was silently dropped,
%% which the Category B (P2P) parity audit (2026-04-27) flagged as the
%% beamchain BIP35 PARTIAL gap.
%%
%% Gating mirrors Bitcoin Core net_processing.cpp's NetMsgType::MEMPOOL:
%% if we did NOT advertise NODE_BLOOM in our version handshake, ignore
%% the request and disconnect the peer. Beamchain has no per-peer
%% permission system yet, so the gate reduces to a single config flag
%% (`peerbloomfilters`, default-true).
serve_peer_request(Pid, mempool, _Payload) ->
    case beamchain_config:node_bloom_enabled() of
        true ->
            handle_mempool_msg(Pid);
        false ->
            logger:debug("peer ~p sent mempool with bloom filters disabled, "
                         "disconnecting", [Pid]),
            beamchain_peer:disconnect(Pid)
    end;
%% -- BIP157 compact block filter requests --------------------------------
%%
%% Per BIP-157, peers that did NOT advertise NODE_COMPACT_FILTERS in
%% their version handshake services bit are not obligated to answer
%% these messages.  We gate on local advertisement (via the index
%% being enabled) and silently ignore the message when the index is
%% off.  When enabled, we forward to the per-message handler which
%% queries beamchain_blockfilter_index.
serve_peer_request(Pid, getcfilters, Payload) ->
    case beamchain_blockfilter_index:is_enabled() of
        true  -> handle_getcfilters_msg(Pid, Payload);
        false -> ok
    end;
serve_peer_request(Pid, getcfheaders, Payload) ->
    case beamchain_blockfilter_index:is_enabled() of
        true  -> handle_getcfheaders_msg(Pid, Payload);
        false -> ok
    end;
serve_peer_request(Pid, getcfcheckpt, Payload) ->
    case beamchain_blockfilter_index:is_enabled() of
        true  -> handle_getcfcheckpt_msg(Pid, Payload);
        false -> ok
    end.

%% @doc Decode a getdata and hand its items to the peer's own queue
%% (beamchain_peer:queue_getdata/2).  Nothing is read or sent here: the
%% peer serves the queue one item per event (serve_getdata_item/2), taking
%% the serve slot per item and pausing while its send queue is non-empty,
%% as Core ProcessGetData does (one item per pass, stop on fPauseSend).
%% Serving the whole list here used to read every block under one serve
%% slot and cast every reply into the peer's mailbox at once: one getdata
%% of 50,000 x MSG_WITNESS_BLOCK held 50,000 decoded blocks in memory and
%% starved every other peer of the (single) slot.
-spec handle_getdata_msg(pid(), binary()) -> ok.
handle_getdata_msg(Pid, Payload) ->
    case getdata_items(Payload) of
        {ok, Items} -> beamchain_peer:queue_getdata(Pid, Items);
        error -> ok
    end.

%% @doc Decode a getdata payload into its items, dropping repeats of the
%% same (type, hash): serving one block twice in one request only
%% amplifies the request.
-spec getdata_items(binary()) -> {ok, [map()]} | error.
getdata_items(Payload) ->
    case beamchain_p2p_msg:decode_payload(getdata, Payload) of
        {ok, #{items := Items}} -> {ok, dedupe_getdata_items(Items)};
        _ -> error
    end.

dedupe_getdata_items(Items) ->
    {Rev, _} = lists:foldl(
        fun(#{type := T, hash := H} = I, {Acc, Seen}) ->
                case maps:is_key({T, H}, Seen) of
                    true -> {Acc, Seen};
                    false -> {[I | Acc], Seen#{{T, H} => true}}
                end;
           (_, AccSeen) -> AccSeen
        end, {[], #{}}, Items),
    lists:reverse(Rev).

%% @doc Serve ONE getdata item to peer Pid: read it holding a serve slot,
%% then send the reply.  Returns {notfound, Item} for an item we cannot
%% serve; the caller batches those into one notfound.
-spec serve_getdata_item(pid(), map()) -> ok | {notfound, map()}.
serve_getdata_item(Pid, #{type := Type, hash := Hash}) ->
    NF = #{type => Type, hash => Hash},
    case beamchain_serve_limiter:with_slot(
           fun() -> getdata_item_reply(Type, Hash) end) of
        {ok, Msg} ->
            beamchain_peer:send_message(Pid, Msg),
            ok;
        {ok_tx, Msg} ->
            beamchain_peer:send_message(Pid, Msg),
            %% Core ProcessGetData: serving a tx ->
            %% mempool.RemoveUnbroadcastTx (a peer has it).
            note_tx_served(Msg),
            ok;
        notfound ->
            {notfound, NF}
    end.

getdata_item_reply(Type, Hash) ->
    case Type of
        %% MSG_CMPCT_BLOCK: how a Core peer fetches a single
        %% directly-announced tip from a peer that sent sendcmpct
        %% (HeadersDirectFetchBlocks).  It used to fall to the
        %% tx branch and get notfound, so the peer never got the
        %% block (regtest relay test 2026-09-26).  Answered with
        %% the full witness block -- getdata_block_msg/2.
        T when T =:= ?MSG_BLOCK; T =:= ?MSG_WITNESS_BLOCK;
               T =:= ?MSG_CMPCT_BLOCK ->
            %% BIP-159 peer-served-blocks gate.  When prune mode is on,
            %% refuse to serve blocks below tip - 288.  Mirrors Core's
            %% net_processing.cpp short-circuit; emits notfound rather
            %% than reading a possibly-deleted block file.
            case below_prune_horizon(Hash) of
                true ->
                    notfound;
                false ->
                    case beamchain_db:get_block(Hash) of
                        {ok, Block} ->
                            {ok, getdata_reply(Type, Hash, Block)};
                        %% not_found, or {error, block_pruned} after a prune
                        %% sweep deleted the block file but left the index
                        %% entry: notfound so peers move on instead of
                        %% hanging the request.
                        _ ->
                            notfound
                    end
            end;
        _ ->
            %% Every non-block item (MSG_TX / MSG_WITNESS_TX /
            %% MSG_WTX, and unknown types → notfound) is decided
            %% by getdata_tx_msg/4 alone.
            case getdata_tx_msg(Type, Hash,
                                fun beamchain_mempool:get_tx/1,
                                fun beamchain_mempool:get_tx_by_wtxid/1) of
                {ok, Msg} -> {ok_tx, Msg};
                notfound -> notfound
            end
    end.

below_prune_horizon(Hash) ->
    case beamchain_config:prune_enabled() of
        true ->
            case beamchain_chainstate:get_tip_height() of
                {ok, TipH} when TipH > 288 ->
                    case beamchain_db:get_block_index_by_hash(Hash) of
                        {ok, #{height := BH}} -> BH < TipH - 288;
                        _ -> false
                    end;
                _ ->
                    false
            end;
        false ->
            false
    end.

%% A peer fetched this tx: it is no longer in the unbroadcast set.
note_tx_served({tx, {no_witness, Tx}}) -> note_tx_served({tx, Tx});
note_tx_served({tx, Tx}) ->
    catch beamchain_mempool:remove_unbroadcast(beamchain_serialize:tx_hash(Tx)),
    ok.

%% @doc Decide the reply to one getdata tx item.  Mirrors Core
%% net_processing.cpp ProcessGetData + FindTxForGetData:
%%   MSG_WTX (5)          — hash is a WTXID; look up by wtxid, serve WITH witness
%%   MSG_WITNESS_TX       — hash is a txid; serve WITH witness
%%   MSG_TX (1)           — hash is a txid; serve WITHOUT witness
%%                          (`inv.IsMsgTx() ? TX_NO_WITNESS : TX_WITH_WITNESS`)
%% Anything not found → notfound (the caller batches it into a NOTFOUND).
%% Lookups are injected so the decision is unit-testable without a mempool.
-spec getdata_tx_msg(non_neg_integer(), binary(),
                     fun((binary()) -> {ok, term()} | not_found),
                     fun((binary()) -> {ok, term()} | not_found)) ->
          {ok, {tx, term()}} | notfound.
getdata_tx_msg(Type, Hash, ByTxid, ByWtxid) ->
    {Lookup, Wrap} =
        case Type of
            ?MSG_WTX         -> {ByWtxid, fun(Tx) -> Tx end};
            ?MSG_WITNESS_TX  -> {ByTxid,  fun(Tx) -> Tx end};
            ?MSG_TX          -> {ByTxid,  fun(Tx) -> {no_witness, Tx} end};
            _                -> {fun(_) -> not_found end, undefined}
        end,
    case Lookup(Hash) of
        {ok, Tx} -> {ok, {tx, Wrap(Tx)}};
        _        -> notfound
    end.

%% Reply for one found block item.  MSG_CMPCT_BLOCK needs the block's height
%% and the tip height to pick cmpctblock vs full block.
getdata_reply(?MSG_CMPCT_BLOCK, Hash, Block) ->
    TipH = case beamchain_chainstate:get_tip_height() of
        {ok, H} -> H;
        _ -> -1
    end,
    BlockH = case beamchain_db:get_block_index_by_hash(Hash) of
        {ok, #{height := BH}} -> BH;
        _ -> -1
    end,
    getdata_cmpct_msg(Block, BlockH, TipH);
getdata_reply(Type, _Hash, Block) ->
    getdata_block_msg(Type, Block).

%% @doc MSG_CMPCT_BLOCK reply.  Core ProcessGetBlockData: a block within
%% MAX_CMPCTBLOCK_DEPTH (5) of the tip is sent as a BIP-152 cmpctblock; a
%% deeper one as the full witness block.
-spec getdata_cmpct_msg(term(), integer(), integer()) -> {atom(), term()}.
getdata_cmpct_msg(Block, BlockH, TipH) ->
    beamchain_compact_block:getdata_reply(Block, BlockH, TipH).

%% @doc The block message for a getdata block item.  Core
%% ProcessGetBlockData: MSG_BLOCK → TX_NO_WITNESS, MSG_WITNESS_BLOCK and
%% MSG_CMPCT_BLOCK → TX_WITH_WITNESS.
-spec getdata_block_msg(non_neg_integer(), term()) -> {block, term()}.
getdata_block_msg(?MSG_WITNESS_BLOCK, Block) -> {block, Block};
%% MSG_CMPCT_BLOCK: Core sends the full witness block itself when it will not
%% build a compact block (ProcessGetBlockData, IsMsgCmpctBlk arm, outside
%% MAX_CMPCTBLOCK_DEPTH); a full block always satisfies the in-flight request.
getdata_block_msg(?MSG_CMPCT_BLOCK, Block)   -> {block, Block};
getdata_block_msg(?MSG_BLOCK, Block)         -> {block, {no_witness, Block}}.

%% @doc Announce a newly accepted mempool tx to every connected peer,
%% choosing the inv type per peer (BIP-339): a wtxidrelay peer gets
%% MSG_WTX + wtxid, any other peer MSG_TX + txid.  Core never sends MSG_TX
%% invs to a wtxidrelay peer — it silently ignores them
%% (net_processing.cpp INV: `if (peer.m_wtxid_relay) { if (inv.IsMsgTx())
%% continue; }`), so a txid-only broadcast never reaches a modern Core node.
-spec announce_tx(binary()) -> ok.
announce_tx(Txid) ->
    case beamchain_mempool:get_wtxid(Txid) of
        {ok, Wtxid} ->
            ets:foldl(fun(#peer_entry{pid = Pid, connected = true}, _) ->
                Items = inv_items_from_pairs([{Txid, Wtxid}],
                                             peer_uses_wtxid(Pid)),
                beamchain_peer:send_message(Pid, {inv, #{items => Items}});
            (_, _) -> ok
            end, ok, ?PEER_TABLE);
        not_found ->
            ok
    end.

%% Respond to a getheaders request from a peer.
%% Walk our chain from the best matching locator hash and send up to
%% 2000 headers (the Bitcoin protocol limit).
handle_getheaders_msg(Pid, Payload) ->
    case beamchain_p2p_msg:decode_payload(getheaders, Payload) of
        {ok, #{locators := Locators, stop_hash := StopHash}} ->
            %% Find the best locator hash we have
            StartHeight = find_locator_intersection(Locators),
            %% Collect up to 2000 headers starting after the intersection,
            %% never past our CONNECTED tip.  Core serves getheaders from its
            %% active chain only (ActiveChain().Next, net_processing.cpp
            %% GETHEADERS handler).  The height index also holds header-only
            %% entries ahead of the tip during sync; serving those made a peer
            %% request bodies we did not have, get notfound, and stall on the
            %% missing blocks until its download timeout (regtest relay test
            %% 2026-09-26: Core B stuck at height 2).
            Limit = getheaders_limit(StartHeight, tip_height_or_zero()),
            Headers = collect_headers(StartHeight + 1, StopHash, Limit, []),
            %% Always answer, with an EMPTY headers message when the peer is
            %% already at our tip.  Core's GETHEADERS handler
            %% (net_processing.cpp:4306-4385) always pushes HEADERS; staying
            %% silent leaves the requester's m_last_getheaders_timestamp set,
            %% so MaybeSendGetHeaders (:2829) suppresses its next getheaders
            %% for HEADERS_RESPONSE_TIME (2 min) and every inv announcement in
            %% that window is ignored (regtest relay test 2026-09-26).
            beamchain_peer:send_message(Pid, {headers, #{headers => Headers}});
        _ ->
            ok
    end.

tip_height_or_zero() ->
    case beamchain_chainstate:get_tip() of
        {ok, {_Hash, H}} -> H;
        _ -> 0
    end.

%% @doc Number of headers to serve for a getheaders whose locator forks at
%% StartHeight: at most MAX_HEADERS_RESULTS (2000), and never beyond the
%% connected tip TipHeight.
-spec getheaders_limit(integer(), non_neg_integer()) -> non_neg_integer().
getheaders_limit(StartHeight, TipHeight) ->
    max(0, min(2000, TipHeight - StartHeight)).

%% Find the height of the best (first matching) locator hash.
%% Returns -1 if none match (will start from genesis).
find_locator_intersection([]) -> -1;
find_locator_intersection([Hash | Rest]) ->
    case beamchain_db:get_block_index_by_hash(Hash) of
        {ok, #{height := Height}} -> Height;
        not_found -> find_locator_intersection(Rest)
    end.

%% Collect headers from StartHeight up to 2000 or until StopHash is reached.
collect_headers(_Height, _StopHash, 0, Acc) ->
    lists:reverse(Acc);
collect_headers(Height, StopHash, Remaining, Acc) ->
    case beamchain_db:get_block_index(Height) of
        {ok, #{header := Header, hash := Hash}} ->
            NewAcc = [Header | Acc],
            case Hash =:= StopHash of
                true  -> lists:reverse(NewAcc);
                false -> collect_headers(Height + 1, StopHash,
                                         Remaining - 1, NewAcc)
            end;
        not_found ->
            lists:reverse(Acc)
    end.

%% BIP35: serve a "mempool" request from a peer by sending one or more
%% inv messages enumerating mempool transactions. Models the Bitcoin Core
%% behavior in net_processing.cpp's MEMPOOL handler:
%%
%%   - The peer flag wtxidrelay (BIP339) decides whether each inv entry
%%     uses MSG_TX (txid) or MSG_WTX (wtxid). Beamchain advertises
%%     NODE_WITNESS, so we always populate witness-aware ids.
%%   - Inv messages are chunked at MAX_INV_SIZE (50000), the network limit.
%%   - The NODE_BLOOM gate (matching net_processing.cpp's
%%     `peer.m_our_services & NODE_BLOOM` check) is applied upstream in
%%     handle_peer_message/4 before this function is invoked, so by the
%%     time we get here we have committed to answering. The advertised
%%     services flag is set in beamchain_peer:do_send_version/1 from
%%     beamchain_config:node_bloom_enabled/0 (default true).
%%
%% Lookups are done via the peer_entry ETS row populated at handshake;
%% wtxidrelay was added to peer info in beamchain_peer.erl's build_info/1.
handle_mempool_msg(Pid) ->
    case beamchain_mempool:get_all_id_pairs() of
        [] ->
            ok;
        Pairs ->
            UseWtxid = peer_uses_wtxid(Pid),
            Items = inv_items_from_pairs(Pairs, UseWtxid),
            send_inv_chunks(Pid, Items)
    end.

peer_uses_wtxid(Pid) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{info = Info}] ->
            maps:get(wtxidrelay, Info, false) =:= true;
        _ ->
            false
    end.

inv_items_from_pairs(Pairs, UseWtxid) ->
    %% BIP-339: MSG_WTX (5) is the correct inv type for wtxid announcements.
    %% MSG_WITNESS_TX (0x40000001) is a BIP-144 getdata flag — NOT a valid
    %% inv type; Core peers receiving it silently discard the inv.
    Type = case UseWtxid of
        true  -> ?MSG_WTX;
        false -> ?MSG_TX
    end,
    [#{type => Type, hash => select_inv_hash(P, UseWtxid)} || P <- Pairs].

select_inv_hash({Txid, _Wtxid}, false) -> Txid;
select_inv_hash({_Txid, Wtxid}, true)  -> Wtxid.

send_inv_chunks(Pid, Items) ->
    Chunks = chunk_inv_items(Items, ?MAX_INV_SIZE),
    lists:foreach(fun(Chunk) ->
        beamchain_peer:send_message(Pid, {inv, #{items => Chunk}})
    end, Chunks).

%% @doc Split a list of inv items into chunks of at most ChunkSize entries.
%% Pure function — exported only for unit testing.
%% MAX_INV_SIZE is 50000 in the Bitcoin protocol; sending more in a single
%% inv message is a protocol violation that triggers a misbehavior score
%% bump on the receiving Core node.
-spec chunk_inv_items([map()], pos_integer()) -> [[map()]].
chunk_inv_items([], _ChunkSize) ->
    [];
chunk_inv_items(Items, ChunkSize) when ChunkSize > 0 ->
    chunk_inv_items_loop(Items, ChunkSize, []).

chunk_inv_items_loop([], _ChunkSize, Acc) ->
    lists:reverse(Acc);
chunk_inv_items_loop(Items, ChunkSize, Acc) ->
    {Head, Tail} = take_n(Items, ChunkSize, []),
    chunk_inv_items_loop(Tail, ChunkSize, [Head | Acc]).

take_n([], _N, Acc) ->
    {lists:reverse(Acc), []};
take_n(Rest, 0, Acc) ->
    {lists:reverse(Acc), Rest};
take_n([H | T], N, Acc) ->
    take_n(T, N - 1, [H | Acc]).

%%% ===================================================================
%%% Internal: ban management
%%% ===================================================================

is_banned_internal({IP, _Port}, _State) ->
    %% Check the ETS ban table by IP (ignoring port, like Bitcoin Core)
    is_ip_banned(IP);
is_banned_internal(IP, _State) when is_tuple(IP) ->
    is_ip_banned(IP).

%% Check if an IP is banned in the ETS table
is_ip_banned(IP) ->
    case ets:lookup(?BANNED_PEERS_TABLE, IP) of
        [{IP, BanExpiry}] ->
            Now = erlang:system_time(second),
            case Now < BanExpiry of
                true -> true;
                false ->
                    %% Ban has expired, remove it
                    unindex_discouraged(IP),
                    ets:delete(?BANNED_PEERS_TABLE, IP),
                    false
            end;
        [] ->
            false
    end.

%% Get all currently banned IPs
get_ban_list_internal() ->
    Now = erlang:system_time(second),
    ets:foldl(fun({IP, BanExpiry}, Acc) ->
        case BanExpiry > Now of
            true -> [{IP, BanExpiry} | Acc];
            false -> Acc
        end
    end, [], ?BANNED_PEERS_TABLE).

%% Cleanup expired bans from the ETS table
cleanup_expired_bans() ->
    Now = erlang:system_time(second),
    ets:foldl(fun({IP, BanExpiry}, _) ->
        case BanExpiry =< Now of
            true ->
                unindex_discouraged(IP),
                ets:delete(?BANNED_PEERS_TABLE, IP),
                logger:debug("peer manager: ban expired for ~p", [IP]);
            false ->
                ok
        end
    end, ok, ?BANNED_PEERS_TABLE).

%% Persist ban list to banned.json in the data directory.
%% Returns ok | {error, Reason}; never raises, so a full or failing disk
%% cannot take the peer manager down.
save_bans(DataDir) ->
    try
        BanList = get_ban_list_internal(),
        Entries = lists:map(fun({IP, BanExpiry}) ->
            IPStr = inet:ntoa(IP),
            Base = #{<<"ip">> => list_to_binary(IPStr),
                     <<"until_timestamp">> => BanExpiry},
            %% Mark discouragements so load_bans/1 re-indexes them under the
            %% cap; rows without the key load as operator bans.
            case is_indexed_discouragement(IP, BanExpiry) of
                true -> Base#{<<"discouraged">> => true};
                false -> Base
            end
        end, BanList),
        Json = jsx:encode(Entries),
        Path = filename:join(DataDir, "banned.json"),
        file:write_file(Path, Json)
    catch
        Class:Err -> {error, {Class, Err}}
    end.

is_indexed_discouragement(IP, BanExpiry) ->
    ets:info(?DISCOURAGED_INDEX) =/= undefined andalso
        ets:member(?DISCOURAGED_INDEX, {BanExpiry, IP}).

%% Schedule one banned.json dump if none is pending: immediately when the
%% last dump attempt is at least ?BAN_DUMP_DELAY_MS old, otherwise when it
%% will be.
mark_bans_dirty(#state{ban_dump_timer = undefined,
                       last_ban_dump = Last} = State) ->
    Delay = case Last of
        undefined -> 0;
        _ -> max(0, Last + ?BAN_DUMP_DELAY_MS
                    - erlang:monotonic_time(millisecond))
    end,
    T = erlang:send_after(Delay, self(), dump_bans),
    State#state{bans_dirty = true, ban_dump_timer = T};
mark_bans_dirty(State) ->
    State#state{bans_dirty = true}.

ensure_discouraged_index() ->
    case ets:info(?DISCOURAGED_INDEX) of
        undefined ->
            ets:new(?DISCOURAGED_INDEX, [named_table, ordered_set, public]),
            ok;
        _ ->
            ok
    end.

%% Drop IP's discouragement-index row, if its current ban row is one.
unindex_discouraged(IP) ->
    case ets:info(?DISCOURAGED_INDEX) of
        undefined -> ok;
        _ ->
            case ets:lookup(?BANNED_PEERS_TABLE, IP) of
                [{IP, Expiry}] -> ets:delete(?DISCOURAGED_INDEX, {Expiry, IP});
                [] -> ok
            end,
            ok
    end.

%% Record a misbehaviour discouragement of IP until BanExpiry, keeping at
%% most ?MAX_DISCOURAGED of them (oldest expiry rolls out first, like
%% Core's rolling filter).  An operator ban on IP (an unindexed row) is
%% left exactly as it is, whatever its expiry: Core's Discourage() only
%% inserts into m_discouraged and never writes m_banned, so a setban's
%% bantime is neither shortened nor extended, and the row is never made
%% evictable by being indexed.
discourage_ip(IP, BanExpiry) ->
    ensure_discouraged_index(),
    Existing = ets:lookup(?BANNED_PEERS_TABLE, IP),
    IsDiscouraged = case Existing of
        [{IP, E}] -> ets:member(?DISCOURAGED_INDEX, {E, IP});
        [] -> false
    end,
    case Existing of
        [{IP, _OperatorExpiry}] when not IsDiscouraged ->
            ok;
        _ ->
            unindex_discouraged(IP),
            ets:insert(?BANNED_PEERS_TABLE, {IP, BanExpiry}),
            ets:insert(?DISCOURAGED_INDEX, {{BanExpiry, IP}}),
            evict_discouraged(ets:info(?DISCOURAGED_INDEX, size)
                              - ?MAX_DISCOURAGED)
    end.

evict_discouraged(N) when N =< 0 ->
    ok;
evict_discouraged(N) ->
    case ets:first(?DISCOURAGED_INDEX) of
        '$end_of_table' ->
            ok;
        {Expiry, IP} = Key ->
            ets:delete(?DISCOURAGED_INDEX, Key),
            %% Only drop the ban row if it is still this discouragement.
            _ = ets:delete_object(?BANNED_PEERS_TABLE, {IP, Expiry}),
            evict_discouraged(N - 1)
    end.

%% Load ban list from banned.json on startup.
load_bans(DataDir) ->
    Path = filename:join(DataDir, "banned.json"),
    case file:read_file(Path) of
        {ok, Bin} ->
            try
                Entries = jsx:decode(Bin, [return_maps]),
                Now = erlang:system_time(second),
                lists:foreach(fun(Entry) ->
                    IPStr = binary_to_list(maps:get(<<"ip">>, Entry)),
                    BanExpiry = maps:get(<<"until_timestamp">>, Entry),
                    case inet:parse_address(IPStr) of
                        {ok, IP} when BanExpiry > Now ->
                            case maps:get(<<"discouraged">>, Entry, false) of
                                true -> discourage_ip(IP, BanExpiry);
                                _ -> ets:insert(?BANNED_PEERS_TABLE,
                                                {IP, BanExpiry})
                            end;
                        _ ->
                            ok
                    end
                end, Entries),
                logger:info("peer manager: loaded ~B bans from ~s",
                            [length(Entries), Path])
            catch
                _:_ ->
                    logger:warning("peer manager: failed to parse ~s", [Path])
            end;
        {error, enoent} ->
            ok;
        {error, Reason} ->
            logger:warning("peer manager: failed to read ~s: ~p", [Path, Reason])
    end.

%% Disconnect all peers from a given IP
disconnect_peers_by_ip(IP) ->
    ets:foldl(fun(#peer_entry{pid = Pid, address = {PeerIP, _}}, _) ->
        case PeerIP =:= IP of
            true -> beamchain_peer:disconnect(Pid);
            false -> ok
        end
    end, ok, ?PEER_TABLE).

%% Handle misbehavior report
%%
%% W99 G1 fix — single-event discourage per Bitcoin Core 2022 PR#25974.
%%
%% Core changed MaybePunishNodeForBlock/Tx so that any single add_misbehavior
%% call sets should_discourage=true and the ban fires in the next network
%% loop, rather than waiting for the accumulated score to reach 100.  The
%% old accumulate-only model required multiple events before acting; the new
%% model discourages (ban+disconnect) on the *first* event regardless of the
%% individual score value.
%%
%% Preserved from FIX-2 (W99 G2):
%%   noban/manual flags → skip all action.
%%   addr.IsLocal()     → disconnect only, never ban.
handle_misbehaving(Pid, Score, Reason, State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{address = {IP, Port},
                     noban  = NoBan,
                     manual = IsManual}] ->
            %% W99 G2 — mirror Bitcoin Core net_processing.cpp:5083-5088:
            %%   HasPermission(NoBan) → return false (no action)
            %%   IsManualConn()       → return false (no action)
            %%   addr.IsLocal()       → disconnect only, never ban/discourage
            case NoBan orelse IsManual of
                true ->
                    %% Exempt peer: log and take no action.
                    logger:info("peer manager: misbehaving peer ~p:~B (+~B) ignored "
                                "(noban=~p manual=~p)",
                                [IP, Port, Score, NoBan, IsManual]),
                    {noreply, State};
                false ->
                    ReasonStr = if
                        is_binary(Reason) -> Reason;
                        is_list(Reason) -> list_to_binary(Reason);
                        true -> <<"unknown">>
                    end,
                    logger:warning("peer manager: misbehaving peer ~p:~B (+~B): ~s — "
                                   "discouraging (single-event, PR#25974)",
                                   [IP, Port, Score, ReasonStr]),
                    %% W99 G1: single-event discourage — any misbehavior triggers
                    %% should_discourage=true immediately (no accumulation gate).
                    case is_local_addr(IP) of
                        true ->
                            %% Local peer: disconnect only, do not ban.
                            %% Mirrors Core: addr.IsLocal() → fDisconnect=true, no Discourage.
                            logger:info("peer manager: disconnecting local peer ~p:~B "
                                        "(score ~B, no ban)", [IP, Port, Score]),
                            beamchain_peer:disconnect(Pid),
                            {noreply, State};
                        false ->
                            %% Regular peer: discourage (ban + disconnect) immediately.
                            BanExpiry = erlang:system_time(second) + ?DEFAULT_BAN_DURATION,
                            discourage_ip(IP, BanExpiry),
                            logger:info("peer manager: discouraging ~p:~B for ~B seconds "
                                        "(score ~B, single-event)",
                                        [IP, Port, ?DEFAULT_BAN_DURATION, Score]),
                            beamchain_peer:disconnect(Pid),
                            {noreply, mark_bans_dirty(State)}
                    end
            end;
        [] ->
            %% Unknown peer, ignore
            logger:debug("peer manager: misbehaving report for unknown pid ~p", [Pid]),
            {noreply, State}
    end.

%%% ===================================================================
%%% Internal: pre-handshake inbound connection check
%%% ===================================================================

%% @doc Internal check for inbound connection acceptance (after ban check).
%% Checks already_connected and max inbound limits (with eviction).
check_inbound_internal(Address, #state{max_inbound = MaxInbound}) ->
    case find_peer_by_address(Address) of
        {ok, _Pid} ->
            {reject, already_connected};
        error ->
            Inbound = inbound_count(),
            case Inbound >= MaxInbound of
                true ->
                    %% At capacity - try to evict a peer
                    case select_peer_to_evict() of
                        {ok, EvictPid} ->
                            %% Evict and accept new connection
                            logger:debug("peer manager: evicting ~p to accept new inbound",
                                         [EvictPid]),
                            beamchain_peer:disconnect(EvictPid),
                            {ok, accept};
                        none ->
                            %% All peers are protected
                            {reject, too_many_inbound}
                    end;
                false ->
                    {ok, accept}
            end
    end.

%% @doc Check if an IP is in the whitelist.
%% Whitelist entries can be IP addresses or CIDR ranges (as strings).
check_whitelist(_IP, []) ->
    false;
check_whitelist(IP, [Entry | Rest]) ->
    case match_whitelist_entry(IP, Entry) of
        true -> true;
        false -> check_whitelist(IP, Rest)
    end.

%% @doc Match a single whitelist entry against an IP.
%% Supports: IP tuples, IP strings, CIDR notation.
match_whitelist_entry(IP, Entry) when is_tuple(Entry), is_tuple(IP) ->
    %% Direct IP tuple comparison
    IP =:= Entry;
match_whitelist_entry(IP, Entry) when is_list(Entry) ->
    %% String entry - could be IP or CIDR
    case string:split(Entry, "/") of
        [IPStr, MaskStr] ->
            %% CIDR notation
            case {inet:parse_address(IPStr), list_to_integer(MaskStr)} of
                {{ok, NetIP}, Mask} ->
                    ip_in_cidr(IP, NetIP, Mask);
                _ ->
                    false
            end;
        [IPStr] ->
            %% Plain IP string
            case inet:parse_address(IPStr) of
                {ok, ParsedIP} -> IP =:= ParsedIP;
                _ -> false
            end
    end;
match_whitelist_entry(_, _) ->
    false.

%% @doc Check if an IP is in a CIDR range.
ip_in_cidr({A1, A2, A3, A4}, {B1, B2, B3, B4}, Mask) when Mask >= 0, Mask =< 32 ->
    %% Convert to 32-bit integers and compare with mask
    IP1 = (A1 bsl 24) bor (A2 bsl 16) bor (A3 bsl 8) bor A4,
    IP2 = (B1 bsl 24) bor (B2 bsl 16) bor (B3 bsl 8) bor B4,
    MaskBits = (16#FFFFFFFF bsl (32 - Mask)) band 16#FFFFFFFF,
    (IP1 band MaskBits) =:= (IP2 band MaskBits);
ip_in_cidr(_, _, _) ->
    %% IPv6 or invalid - not supported yet
    false.

%%% ===================================================================
%%% Internal: inbound connections
%%% ===================================================================

start_listener() ->
    Params = beamchain_config:network_params(),
    Port = case beamchain_config:get(p2pport) of
        undefined -> Params#network_params.default_port;
        P when is_integer(P) -> P;
        P when is_list(P) -> list_to_integer(P)
    end,
    case gen_tcp:listen(Port, [binary, {active, false}, {packet, raw},
                                {reuseaddr, true}, {nodelay, true},
                                {backlog, 128}
                                | beamchain_peer:send_timeout_opts()]) of
        {ok, LSock} ->
            logger:info("listening on port ~B", [Port]),
            Acceptor = spawn_acceptor(LSock),
            {LSock, Acceptor};
        {error, eaddrinuse} ->
            logger:warning("port ~B already in use, skipping listener", [Port]),
            {undefined, undefined};
        {error, Reason} ->
            logger:warning("failed to listen on port ~B: ~p", [Port, Reason]),
            {undefined, undefined}
    end.

%%% ===================================================================
%%% Internal: self-address advertisement (see beamchain_localaddr)
%%% ===================================================================

%% @doc The port we actually accept connections on (Core GetListenPort);
%% 0 when the listener did not come up (Core fListen false).
bound_listen_port(undefined) -> 0;
bound_listen_port(LSock) ->
    case catch inet:port(LSock) of
        {ok, P} when is_integer(P) -> P;
        _ -> 0
    end.

%% @doc Build the local address table from -externalip (CLI env, repeatable,
%% or `externalip=` in the config file; comma-separated allowed) and resolve
%% -discover (Core init.cpp:815: -externalip soft-disables discovery).
init_local_addrs(ListenPort) ->
    Specs = beamchain_localaddr:parse_externalip_list(
              [application:get_env(beamchain, externalip, []),
               case beamchain_config:get(externalip) of
                   undefined -> [];
                   V -> [V]
               end]),
    DiscoverExplicit =
        case application:get_env(beamchain, discover, undefined) of
            B when is_boolean(B) -> B;
            _ ->
                case beamchain_config:get(discover) of
                    undefined -> undefined;
                    V2 -> lists:member(V2, ["1", "true", <<"1">>, <<"true">>, true, 1])
                end
        end,
    Discover = beamchain_localaddr:discover_enabled(DiscoverExplicit, Specs),
    Table = lists:foldl(
              fun(Spec, T) ->
                      case beamchain_localaddr:parse_externalip(Spec) of
                          {ok, IP, Port0} ->
                              Port = case Port0 of 0 -> ListenPort; _ -> Port0 end,
                              case beamchain_localaddr:add_manual(T, IP, Port) of
                                  {ok, T2} ->
                                      logger:info("externalip: advertising ~s:~B",
                                                  [inet:ntoa(IP), Port]),
                                      T2;
                                  {error, not_routable} ->
                                      logger:warning("externalip: ~s is not publicly "
                                                     "routable; ignored", [Spec]),
                                      T
                              end;
                          {error, Why} ->
                              logger:warning("externalip: cannot parse ~p (~p); "
                                             "ignored", [Spec, Why]),
                              T
                      end
              end, beamchain_localaddr:new(), Specs),
    logger:info("self-advertise: listen_port=~B discover=~p externalip=~B",
                [ListenPort, Discover, maps:size(Table)]),
    {Discover, Table}.

%% @doc Record the peer's VERSION addr_recv (discovery from outbound peers,
%% SeenLocal-style scoring from inbound peers).
note_version_addr_recv({PeerIP, _} = Addr, Dir, Info,
                       #state{local_addrs = T, discover = D,
                              listen_port = LP} = State) ->
    case maps:get(addr_local, Info, undefined) of
        {SeenIP, _SeenPort} ->
            Group = beamchain_addrman:netgroup(Addr, get_asmap_binary()),
            T2 = beamchain_localaddr:note_addr_recv(
                   T, #{discover => D, listen_port => LP, peer_ip => PeerIP,
                        peer_group => Group, inbound => Dir =:= inbound,
                        addr_recv_ip => SeenIP,
                        now => erlang:system_time(second)}),
            State#state{local_addrs = T2};
        _ ->
            State
    end;
note_version_addr_recv(_, _, _, State) ->
    State.

%% @doc Core MaybeSendAddr self-announcement block for one peer.
maybe_send_local_addr(Pid, #state{local_addrs = T, discover = D,
                                  listen_port = LP,
                                  local_addr_next = NextMap} = State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{connected = true, address = {PeerIP, _},
                     direction = Dir, conn_type = CT, info = Info}] ->
            Now = erlang:system_time(second),
            Ctx = #{listening => LP > 0,
                    ibd => not beamchain_chainstate:is_synced(),
                    conn_type => CT,
                    next_send => maps:get(Pid, NextMap, undefined),
                    now => Now},
            case beamchain_localaddr:announce_due(
                   Ctx, fun beamchain_localaddr:next_delay/0) of
                skip ->
                    State;
                {send, Next} ->
                    case beamchain_localaddr:local_addr_for_peer(
                           T, #{discover => D, listen_port => LP,
                                peer_ip => PeerIP,
                                inbound => Dir =:= inbound,
                                addr_local => maps:get(addr_local, Info, undefined),
                                now => Now}) of
                        {ok, IP, Port} ->
                            Msg = beamchain_localaddr:self_addr_message(
                                    IP, Port,
                                    beamchain_peer:advertised_services(), Now,
                                    maps:get(wants_addrv2, Info, false) =:= true),
                            logger:debug("self-advertise: ~s:~B to peer ~p (~p)",
                                         [inet:ntoa(IP), Port, Pid,
                                          element(1, Msg)]),
                            beamchain_peer:send_message(Pid, Msg);
                        none ->
                            ok
                    end,
                    State#state{local_addr_next = NextMap#{Pid => Next}}
            end;
        _ ->
            State
    end.

spawn_acceptor(undefined) -> undefined;
spawn_acceptor(LSock) ->
    Self = self(),
    Pid = spawn(fun() -> accept_loop(LSock, Self) end),
    erlang:monitor(process, Pid),
    Pid.

accept_loop(LSock, Manager) ->
    case gen_tcp:accept(LSock) of
        {ok, Socket} ->
            case inet:peername(Socket) of
                {ok, {IP, Port} = Address} ->
                    %% Pre-handshake rejection check - do this BEFORE spawning
                    %% a peer process to save resources. This matches Bitcoin Core's
                    %% AcceptConnection behavior.
                    case beamchain_peer_manager:check_inbound(Address) of
                        {ok, accept} ->
                            %% Transfer socket ownership to manager so it can
                            %% later hand it off to the peer process.
                            gen_tcp:controlling_process(Socket, Manager),
                            Manager ! {accepted, Socket, Address};
                        {reject, Reason} ->
                            %% Reject immediately without protocol messages.
                            %% Just close socket (sends TCP RST).
                            logger:debug("pre-handshake reject ~p:~B: ~p",
                                         [IP, Port, Reason]),
                            gen_tcp:close(Socket)
                    end;
                {error, _} ->
                    gen_tcp:close(Socket)
            end,
            accept_loop(LSock, Manager);
        {error, closed} ->
            ok;
        {error, _Reason} ->
            %% Brief pause before retrying
            timer:sleep(100),
            accept_loop(LSock, Manager)
    end.

handle_inbound(Socket, {IP, _Port} = Address, State) ->
    %% Pre-handshake check was already done in accept_loop.
    %% At this point we just spawn the peer process.
    case beamchain_peer:accept(Socket, Address, self()) of
        {ok, Pid} ->
            %% Transfer socket ownership to peer process.  The accept_loop
            %% already transferred ownership to us (the manager), so this
            %% call will succeed.  After the transfer the peer can safely
            %% enable {active, once} on the socket.
            gen_tcp:controlling_process(Socket, Pid),
            Pid ! socket_owner_transferred,
            Now = erlang:system_time(second),
            MonRef = erlang:monitor(process, Pid),
            Entry = #peer_entry{
                pid = Pid,
                address = Address,
                direction = inbound,
                conn_type = full_relay,
                mon_ref = MonRef,
                connected = false,
                connect_time = Now,
                keyed_netgroup = calculate_keyed_netgroup(Address, State),
                network_type = get_network_type(IP)
            },
            ets:insert(?PEER_TABLE, Entry),
            logger:debug("accepted inbound from ~p", [Address]),
            State;
        {error, Reason} ->
            logger:debug("failed to accept from ~p: ~p",
                         [Address, Reason]),
            gen_tcp:close(Socket),
            State
    end.

%%% ===================================================================
%%% Internal: DNS seed resolution
%%% ===================================================================

%% @doc Resolve all DNS seeds concurrently, return [{IP, Port}].
resolve_seeds(Seeds, Port) ->
    Parent = self(),
    Refs = lists:map(fun(Seed) ->
        Ref = make_ref(),
        spawn(fun() ->
            Result = resolve_one_seed(Seed, Port),
            Parent ! {dns_result, Ref, Result}
        end),
        Ref
    end, Seeds),
    %% Collect results with a timeout per seed
    collect_dns_results(Refs, []).

collect_dns_results([], Acc) ->
    lists:flatten(Acc);
collect_dns_results([Ref | Rest], Acc) ->
    receive
        {dns_result, Ref, Addrs} ->
            collect_dns_results(Rest, [Addrs | Acc])
    after 5000 ->
        %% Timed out on this seed, move on
        collect_dns_results(Rest, Acc)
    end.

resolve_one_seed(Seed, Port) ->
    case inet_res:lookup(Seed, in, a, [], 5000) of
        [] ->
            logger:debug("dns seed ~s: no results", [Seed]),
            [];
        IPs ->
            logger:debug("dns seed ~s: ~B addresses", [Seed, length(IPs)]),
            [{IP, Port} || IP <- IPs]
    end.

%%% ===================================================================
%%% Internal: fixed-seed fallback (Bitcoin Core vFixedSeeds)
%%% ===================================================================
%%
%% Last-resort bootstrap: when DNS seeding is empty/disabled AND the
%% address book is still empty, dial a hard-coded set of reachable peers.
%% Mirrors Core net.cpp:2604-2643 (ThreadOpenConnections). One-shot:
%% layered AFTER normal DNS bootstrap, never replacing it.

%% @doc Fire the one-shot fixed-seed fallback iff the Core-faithful
%% predicate holds (net.cpp:2604-2643). No-op otherwise. Returns the
%% (possibly updated) state with `discovered` merged and the one-shot
%% guard set.
-spec maybe_add_fixed_seeds(#state{}) -> #state{}.
maybe_add_fixed_seeds(#state{network_active = false} = State) ->
    %% Network-active gate (Bitcoin Core net.cpp:2351): while networking is
    %% disabled (`setnetworkactive false`) the fixed-seed fallback is held off
    %% (do not inject seeds, do not arm the one-shot guard) so it can still fire
    %% normally once networking is reactivated. Existing peers are untouched.
    State;
maybe_add_fixed_seeds(State) ->
    Now = erlang:system_time(second),
    Start = case State#state.start_time of
        undefined -> Now;
        S -> S
    end,
    case should_fire_fixed_seeds(
            State#state.fixed_seeds_added,
            State#state.no_fixed_seed,
            State#state.discovered,
            State#state.no_dns_seed,
            Start, Now) of
        false ->
            State;
        true ->
            Seeds = fixed_seed_addrs(),
            case Seeds of
                [] ->
                    %% No fixed seeds for this network (regtest/testnet*):
                    %% still mark the guard so we don't re-scan every tick.
                    State#state{fixed_seeds_added = true};
                _ ->
                    Merged = lists:usort(Seeds ++ State#state.discovered),
                    logger:info("peer manager: address book empty, adding ~B "
                                "fixed seeds as fallback", [length(Seeds)]),
                    State#state{discovered = Merged, fixed_seeds_added = true}
            end
    end.

%% @doc Core-faithful fixed-seed firing predicate (net.cpp:2604-2643),
%% factored out as a pure function so it can be unit-tested directly.
%% Fire the one-shot injection ONLY when ALL hold:
%%   * not already fired (one-shot guard);
%%   * fixed-seeds enabled (NoFixedSeed=false, i.e. -fixedseeds!=0 and not
%%     -connect);
%%   * the address book (Discovered) is empty — Core's reachable-empty-net
%%     proxy;
%%   * EITHER DNS seeding is disabled (NoDnsSeed=true) so there is nothing
%%     else to wait on and we fire immediately (net.cpp:2620), OR the 60s
%%     grace since loop start has elapsed (net.cpp:2614).
-spec should_fire_fixed_seeds(boolean(), boolean(),
                              [{inet:ip_address(), inet:port_number()}],
                              boolean(), non_neg_integer(),
                              non_neg_integer()) -> boolean().
should_fire_fixed_seeds(true, _NoFixed, _Discovered, _NoDns, _Start, _Now) ->
    false;  %% already fired (one-shot)
should_fire_fixed_seeds(_Added, true, _Discovered, _NoDns, _Start, _Now) ->
    false;  %% fixed seeds disabled (-fixedseeds=0 / -connect)
should_fire_fixed_seeds(_Added, _NoFixed, [_ | _], _NoDns, _Start, _Now) ->
    false;  %% address book non-empty (some source populated it first)
should_fire_fixed_seeds(false, false, [], NoDns, Start, Now) ->
    %% Book empty, enabled, not yet fired: fire immediately when DNS is off,
    %% else only after the 60s grace.
    NoDns orelse (Now >= Start + ?FIXED_SEED_GRACE).

%% @doc Parse the network's configured fixed-seed "IP:port" strings into
%% routable IPv4 {Ip, Port} tuples (non-routable / unparseable entries are
%% dropped, mirroring Core's addrman.Add() reachable-net filter).
-spec fixed_seed_addrs() -> [{inet:ip_address(), inet:port_number()}].
fixed_seed_addrs() ->
    Params = beamchain_config:network_params(),
    Specs = Params#network_params.fixed_seeds,
    DefaultPort = Params#network_params.default_port,
    parse_fixed_seeds(Specs, DefaultPort).

-spec parse_fixed_seeds([string()], inet:port_number()) ->
    [{inet:ip_address(), inet:port_number()}].
parse_fixed_seeds(Specs, DefaultPort) ->
    lists:filtermap(fun(Spec) ->
        case parse_fixed_seed(Spec, DefaultPort) of
            {ok, {IP, _Port} = Addr} ->
                %% Core's addrman.Add() drops non-routable seeds. Mirror the
                %% reachable-net filter (the curated set is public IPv4).
                case is_routable_ipv4(IP) of
                    true  -> {true, Addr};
                    false ->
                        logger:warning("peer manager: fixed seed ~s not "
                                       "routable; skipping", [Spec]),
                        false
                end;
            error ->
                logger:warning("peer manager: cannot parse fixed seed ~s; "
                               "skipping", [Spec]),
                false
        end
    end, Specs).

%% @doc Parse a single "IP:port" (or bare "IP") fixed-seed entry.
-spec parse_fixed_seed(string(), inet:port_number()) ->
    {ok, {inet:ip_address(), inet:port_number()}} | error.
parse_fixed_seed(Spec, DefaultPort) when is_list(Spec) ->
    {Host, Port} = case string:split(Spec, ":", trailing) of
        [H, PortStr] ->
            case catch list_to_integer(PortStr) of
                P when is_integer(P), P > 0, P =< 65535 -> {H, P};
                _ -> {Spec, DefaultPort}  %% colon but bad port: whole as host
            end;
        [H] ->
            {H, DefaultPort}
    end,
    case inet:parse_address(Host) of
        {ok, IP}    -> {ok, {IP, Port}};
        {error, _}  -> error
    end.

%% @doc True iff a parsed IPv4 address is publicly routable (mirrors the
%% reachable-net filter Core's addrman.Add() applies — RFC1918/loopback/
%% link-local/documentation/CGN/benchmark ranges are NOT routable).
%% Non-IPv4 addresses are not part of the curated fixed-seed set.
-spec is_routable_ipv4(inet:ip_address()) -> boolean().
is_routable_ipv4({A, B, _C, _D}) ->
    not (
        %% Loopback 127.0.0.0/8 or unspecified 0.0.0.0/8
        A =:= 127 orelse A =:= 0 orelse
        %% RFC 1918 private
        A =:= 10 orelse
        (A =:= 172 andalso B >= 16 andalso B =< 31) orelse
        (A =:= 192 andalso B =:= 168) orelse
        %% RFC 6598 carrier-grade NAT 100.64.0.0/10
        (A =:= 100 andalso B >= 64 andalso B =< 127) orelse
        %% RFC 2544 benchmarking 198.18.0.0/15
        (A =:= 198 andalso (B =:= 18 orelse B =:= 19)) orelse
        %% RFC 3927 link-local 169.254.0.0/16
        (A =:= 169 andalso B =:= 254)
    );
is_routable_ipv4(_) ->
    false.

%%% ===================================================================
%%% Internal: helpers
%%% ===================================================================

generate_nonce() ->
    <<N:64>> = crypto:strong_rand_bytes(8),
    N.

shuffle(List) ->
    Tagged = [{rand:uniform(), X} || X <- List],
    [X || {_, X} <- lists:sort(Tagged)].

%%% ===================================================================
%%% Internal: stale tip detection (Bitcoin Core TipMayBeStale)
%%% ===================================================================

%% @doc Handle stale tip (Core CheckForStaleTipAndEvictPeers, TipMayBeStale
%% branch): SetTryNewOutboundPeer(true) so the connect loop opens ONE extra
%% full-relay outbound peer, and ask the best-known peer for headers.
%%
%% This used to disconnect the outbound peer with the lowest best_height "to
%% make room". best_height was only refreshed by header_sync, never by the
%% inv / cmpctblock announcements that in-sync peers actually send, so the
%% "worst" peer was usually an in-sync one (logged as "height 0, ours
%% 975523"), and with eight outbound peers it took the node BELOW eight.
%% Core never disconnects here; EvictExtraOutboundPeers trims the extra peer
%% only once one is above the budget (evict_extra_outbound_peers/2).
handle_stale_tip_detected(State) ->
    OurTipHeight = get_our_tip_height(),
    OutboundPeers = ets:foldl(fun
        (#peer_entry{connected = true, direction = outbound} = E, Acc) ->
            [E | Acc];
        (_, Acc) ->
            Acc
    end, [], ?PEER_TABLE),
    case OutboundPeers of
        [] ->
            logger:warning("peer_manager: stale tip but no outbound peers connected");
        Peers ->
            {BestPeer, _WorstPeer} = find_best_worst_peers(Peers),
            %% Request headers from best peer
            case BestPeer of
                {BestPid2, BestAddr2, BestH2} when BestH2 > OurTipHeight ->
                    logger:info("peer_manager: requesting headers from best peer ~p "
                                "(height ~B, ours ~B) due to stale tip",
                                [BestAddr2, BestH2, OurTipHeight]),
                    beamchain_header_sync:handle_peer_connected(BestPid2,
                        #{start_height => BestH2}),
                    %% W18 fix: also nudge block_sync directly. If block_sync
                    %% was latched in `complete` and header_sync's poll cycle
                    %% has stalled, this re-arms the download cursor against
                    %% the peer-announced height immediately rather than
                    %% waiting for the next headers_complete round-trip.
                    %% block_sync's start_sync handler is now a predicate
                    %% (re-arms iff target > local tip), so this is safe to
                    %% fire whenever any peer is ahead.
                    catch beamchain_block_sync:start_sync(
                        #{target_height => BestH2});
                _ ->
                    %% No peer ahead — send getheaders to all to discover new blocks
                    send_periodic_getheaders()
            end
    end,
    case State#state.try_new_outbound of
        false ->
            logger:info("peer_manager: stale tip -- allowing one extra "
                        "outbound peer");
        true ->
            ok
    end,
    State#state{try_new_outbound = true}.

%% Find the peer with highest and lowest best_height.
find_best_worst_peers(Peers) ->
    lists:foldl(fun(#peer_entry{pid = Pid, address = Addr, best_height = H},
                    {Best, Worst}) ->
        NewBest = case Best of
            none -> {Pid, Addr, H};
            {_, _, BH} when H > BH -> {Pid, Addr, H};
            _ -> Best
        end,
        NewWorst = case Worst of
            none -> {Pid, Addr, H};
            {_, _, WH} when H < WH -> {Pid, Addr, H};
            _ -> Worst
        end,
        {NewBest, NewWorst}
    end, {none, none}, Peers).

%% @doc Send getheaders to a random connected peer to discover new blocks.
%% Reference: Bitcoin Core SendMessages() periodic header fetch.
%%
%% W41: Call header_sync:probe_peer/1 which sends a real P2P GETHEADERS
%% unconditionally, bypassing the peer_heights gate. The previous path
%% went through handle_peer_connected, which only fires GETHEADERS when
%% the peer's cached best_height > our tip — but best_height is set once
%% at version-handshake and never refreshed, so every peer looks
%% equal-height-to-us after IBD and no refresh ever happens. See
%% wave40-2026-04-16/beamchain-stale-tip-rootcause.md.
send_periodic_getheaders() ->
    %% Prefer OUTBOUND relay peers (peers we chose). A random pick over every
    %% connection usually lands on an inbound crawler / seeder (height 0,
    %% 350000, 923118 ...) that answers 0 headers -- on 2026-10-07 every
    %% probe in a 31-minute stall did, and header_sync concluded "sync
    %% complete" while 970354-970356 existed. Core's header fetches go to
    %% outbound peers it can rely on.
    Outbound = ets:foldl(fun
        (#peer_entry{connected = true, direction = outbound, pid = Pid,
                     conn_type = CT}, Acc) when CT =/= feeler -> [Pid | Acc];
        (_, Acc) -> Acc
    end, [], ?PEER_TABLE),
    AllPeers = case Outbound of
        [] ->
            ets:foldl(fun
                (#peer_entry{connected = true, pid = Pid}, Acc) -> [Pid | Acc];
                (_, Acc) -> Acc
            end, [], ?PEER_TABLE);
        _ ->
            Outbound
    end,
    case AllPeers of
        [] ->
            ok;
        Peers ->
            Idx = rand:uniform(length(Peers)),
            Peer = lists:nth(Idx, Peers),
            beamchain_header_sync:probe_peer(Peer)
    end.

%%% ===================================================================
%%% Internal: stale peer eviction (Bitcoin Core parity)
%%% ===================================================================

%% @doc Check all outbound peers for staleness and evict if necessary.
%% Runs every 45 seconds (Core EXTRA_PEER_CHECK_INTERVAL). Checks:
%% 1. Peers that haven't responded to getheaders within 2 minutes
%% 2. Peers with ping latency exceeding 20 minutes
%% 3. Core ConsiderEviction: an outbound peer whose best known block stays
%%    below our tip past CHAIN_SYNC_TIMEOUT is sent ONE getheaders from the
%%    then-tip's parent, and is disconnected only if it is still behind
%%    HEADERS_RESPONSE_TIME later
%% 4. Core EvictExtraOutboundPeers: above the full-relay budget, drop the
%%    unprotected full-relay peer with the oldest block announcement
%% Before any of that, each peer's announced block hash (inv / headers /
%% cmpctblock / block) is resolved to a height (ProcessBlockAvailability).
%% Header/ping timeouts protect at least one peer per network type; chain
%% sync protects up to 4 outbound full-relay peers (Core m_protect).
check_stale_peers() ->
    check_stale_peers(erlang:system_time(second)).

%% Core EvictExtraOutboundPeers: once the extra peer has been trimmed,
%% SetTryNewOutboundPeer(false), so a stale tip opens ONE extra connection per
%% stale-tip check rather than one every pass.
after_stale_peer_pass(extra_evicted, State) ->
    State#state{try_new_outbound = false};
after_stale_peer_pass(_, State) ->
    State.

check_stale_peers(Now) ->
    OurTipHeight = get_our_tip_height(),
    NowMs = Now * 1000 + erlang:system_time(millisecond) rem 1000,

    %% Resolve pending announcements first (Core ProcessBlockAvailability,
    %% which ConsiderEviction calls before looking at pindexBestKnownBlock).
    lists:foreach(fun(Pid) -> process_block_availability(Pid, Now) end,
                  ets:foldl(fun
                      (#peer_entry{direction = outbound, connected = true,
                                   announced_hash = H, pid = P}, A)
                        when is_binary(H) -> [P | A];
                      (_, A) -> A
                  end, [], ?PEER_TABLE)),

    %% Collect all outbound peers
    OutboundPeers = ets:foldl(fun
        (#peer_entry{direction = outbound, connected = true} = E, Acc) ->
            [E | Acc];
        (_, Acc) ->
            Acc
    end, [], ?PEER_TABLE),

    %% Get network protection map (one per network type)
    ProtectedNetworks = get_protected_networks(OutboundPeers),

    %% Check each peer for staleness; collect the peers asked to go.
    Evicted = lists:filtermap(fun(#peer_entry{pid = Pid}) ->
        case ets:lookup(?PEER_TABLE, Pid) of
            [Entry] ->
                case check_peer_staleness(Entry, OurTipHeight, Now, NowMs,
                                          ProtectedNetworks) of
                    evict -> {true, Pid};
                    _ -> false
                end;
            [] ->
                false
        end
    end, OutboundPeers),

    %% Peers already being evicted this pass do not count (Core skips
    %% fDisconnect nodes), so the two rules together never go below 8.
    evict_extra_outbound_peers(Now, Evicted).

%% @doc Core ProcessBlockAvailability: if the peer's last announced hash is
%% now in our block index, raise its best known height to that block's.
%% An unknown hash stays pending (a fork we do not have, or a block whose
%% header has not been stored yet) and is retried on the next pass.
process_block_availability(Pid, Now) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{announced_hash = Hash, best_height = Best}]
          when is_binary(Hash) ->
            case lookup_block_height(Hash) of
                {ok, H} when H > Best ->
                    ets:update_element(?PEER_TABLE, Pid,
                                       [{#peer_entry.best_height, H},
                                        {#peer_entry.last_block_time, Now},
                                        {#peer_entry.announced_hash, undefined}]);
                {ok, _} ->
                    ets:update_element(?PEER_TABLE, Pid,
                                       {#peer_entry.announced_hash, undefined});
                unknown ->
                    ok
            end;
        _ ->
            ok
    end.

lookup_block_height(Hash) ->
    try beamchain_db:get_block_index_by_hash(Hash) of
        {ok, #{height := H}} when is_integer(H), H >= 0 -> {ok, H};
        _ -> unknown
    catch
        _:_ -> unknown
    end.

%% @doc Check if a specific peer should be evicted for staleness.
check_peer_staleness(#peer_entry{pid = Pid, connect_time = ConnTime,
                                  pending_getheaders = PendingHdrs,
                                  getheaders_sent_at = HdrsSentAt, ping_latency = PingLatency,
                                  network_type = NetType} = Entry,
                     OurTipHeight, Now, NowMs, ProtectedNetworks) ->
    %% Don't evict peers that just connected (< 30 seconds)
    case Now - ConnTime < ?MIN_CONNECT_TIME_FOR_EVICTION of
        true ->
            ok;
        false ->
            %% Check if this network type is protected
            IsProtected = is_network_protected(NetType, ProtectedNetworks),

            %% Check headers response timeout (2 minutes)
            case PendingHdrs andalso HdrsSentAt > 0 andalso
                 (NowMs - HdrsSentAt) > ?HEADERS_RESPONSE_TIMEOUT of
                true when not IsProtected ->
                    self() ! {evict_peer, Pid, "headers response timeout"},
                    evict;
                _ ->
                    %% Check ping timeout (20 minutes)
                    case PingLatency > ?PING_TIMEOUT of
                        true when not IsProtected ->
                            self() ! {evict_peer, Pid, "ping timeout"},
                            evict;
                        _ ->
                            consider_eviction(Entry, OurTipHeight, Now,
                                              IsProtected)
                    end
            end
    end.

%% @doc Core PeerManagerImpl::ConsiderEviction (net_processing.cpp).
%% Applies to outbound full-relay and block-relay peers (not manual, not
%% feelers). The benchmark is OUR tip at the moment the peer was first seen
%% behind (m_work_header): a peer that later reaches it gets a fresh timer,
%% and a peer still behind after CHAIN_SYNC_TIMEOUT is challenged with ONE
%% getheaders before it can be disconnected HEADERS_RESPONSE_TIME later.
consider_eviction(#peer_entry{direction = outbound, manual = false,
                              conn_type = CT} = Entry,
                  OurTipHeight, Now, NetProtected)
  when CT =:= full_relay; CT =:= block_relay ->
    #peer_entry{pid = Pid, best_height = Best} = Entry2 =
        maybe_protect(Entry, OurTipHeight),
    #peer_entry{chain_sync_timeout = Timeout,
                chain_sync_work_height = WorkH,
                chain_sync_sent_getheaders = Sent,
                chain_sync_protect = Protect} = Entry2,
    if
        Protect ->
            ok;
        Best >= OurTipHeight ->
            case Timeout of
                0 -> ok;
                _ -> set_chain_sync(Pid, 0, undefined, false)
            end;
        Timeout =:= 0;
        WorkH =/= undefined andalso Best >= WorkH ->
            set_chain_sync(Pid, Now + ?CHAIN_SYNC_TIMEOUT, OurTipHeight, false);
        Now > Timeout, Sent ->
            case NetProtected of
                true ->
                    ok;
                false ->
                    self() ! {evict_peer, Pid,
                              io_lib:format("stale tip (best known height ~B, "
                                            "ours ~B; no catch-up ~B s after "
                                            "getheaders)",
                                            [Best, OurTipHeight,
                                             ?HEADERS_RESPONSE_TIME])},
                    evict
            end;
        Now > Timeout ->
            %% m_work_header->pprev: a peer that is on our chain answers with
            %% at least m_work_header itself, which proves it caught up to it.
            catch beamchain_header_sync:send_chain_sync_getheaders(
                    Pid, max(WorkH - 1, 0)),
            set_chain_sync(Pid, Now + ?HEADERS_RESPONSE_TIME, WorkH, true);
        true ->
            ok
    end;
consider_eviction(_Entry, _OurTipHeight, _Now, _NetProtected) ->
    ok.

%% Core m_protect: the first MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT
%% outbound full-relay peers seen with a best known block at least our tip
%% are exempt from chain-sync eviction for the life of the connection.
maybe_protect(#peer_entry{chain_sync_protect = true} = E, _Tip) ->
    E;
maybe_protect(#peer_entry{conn_type = full_relay, best_height = Best,
                          pid = Pid} = E, Tip) when Best >= Tip, Tip > 0 ->
    Protected = ets:foldl(fun
        (#peer_entry{chain_sync_protect = true}, C) -> C + 1;
        (_, C) -> C
    end, 0, ?PEER_TABLE),
    case Protected < ?MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT of
        true ->
            E2 = E#peer_entry{chain_sync_protect = true, chain_sync_timeout = 0,
                              chain_sync_work_height = undefined,
                              chain_sync_sent_getheaders = false},
            ets:update_element(?PEER_TABLE, Pid,
                               [{#peer_entry.chain_sync_protect, true},
                                {#peer_entry.chain_sync_timeout, 0},
                                {#peer_entry.chain_sync_work_height, undefined},
                                {#peer_entry.chain_sync_sent_getheaders, false}]),
            E2;
        false ->
            E
    end;
maybe_protect(E, _Tip) ->
    E.

set_chain_sync(Pid, Timeout, WorkH, Sent) ->
    catch ets:update_element(?PEER_TABLE, Pid,
                             [{#peer_entry.chain_sync_timeout, Timeout},
                              {#peer_entry.chain_sync_work_height, WorkH},
                              {#peer_entry.chain_sync_sent_getheaders, Sent}]),
    ok.

%% @doc Core EvictExtraOutboundPeers (full-relay part): when we hold more
%% full-relay outbound peers than the budget (the stale-tip extra peer),
%% disconnect the unprotected one whose last block announcement is oldest
%% (ties: the most recently connected), once it has been up for at least
%% MINIMUM_CONNECT_TIME and owns no block in flight; the only full-relay /
%% manual peer on a network is never chosen. Never takes the count below
%% the budget. Returns
%% extra_evicted when it asked for a disconnect (the caller then clears
%% try_new_outbound, as Core does).
evict_extra_outbound_peers(Now, Evicting) ->
    Full = ets:foldl(fun
        (#peer_entry{direction = outbound, connected = true,
                     conn_type = full_relay, manual = false, pid = P} = E, Acc) ->
            case lists:member(P, Evicting) of
                true -> Acc;
                false -> [E | Acc]
            end;
        (_, Acc) ->
            Acc
    end, [], ?PEER_TABLE),
    case length(Full) > ?MAX_OUTBOUND_FULL_RELAY of
        false ->
            ok;
        true ->
            %% Core MultipleManualOrFullOutboundConns: the only full-relay or
            %% manual outbound peer on a network is never the extra peer.
            NetCounts = ets:foldl(fun
                (#peer_entry{direction = outbound, connected = true,
                             conn_type = full_relay, network_type = N,
                             pid = P}, Acc) ->
                    case lists:member(P, Evicting) of
                        true -> Acc;
                        false -> maps:update_with(N, fun(C) -> C + 1 end, 1, Acc)
                    end;
                (#peer_entry{direction = outbound, connected = true,
                             manual = true, network_type = N}, Acc) ->
                    maps:update_with(N, fun(C) -> C + 1 end, 1, Acc);
                (_, Acc) ->
                    Acc
            end, #{}, ?PEER_TABLE),
            Candidates = [E || #peer_entry{chain_sync_protect = false,
                                           network_type = N} = E <- Full,
                               maps:get(N, NetCounts, 0) > 1],
            Sorted = lists:sort(
                fun(#peer_entry{last_block_time = A, connect_time = CA},
                    #peer_entry{last_block_time = B, connect_time = CB}) ->
                        {A, -CA} =< {B, -CB}
                end, Candidates),
            case Sorted of
                [#peer_entry{pid = Pid, connect_time = CT} | _]
                  when Now - CT >= ?MIN_CONNECT_TIME_FOR_EVICTION ->
                    %% Core: never drop a peer we are downloading a block
                    %% from; like Core, skip this round rather than pick the
                    %% next peer. An unreachable block_sync counts as busy.
                    case blocks_in_flight(Pid) of
                        false ->
                            self() ! {evict_peer, Pid,
                                      "extra outbound peer (oldest block "
                                      "announcement)"},
                            extra_evicted;
                        true ->
                            ok
                    end;
                _ ->
                    ok
            end
    end.

blocks_in_flight(Pid) ->
    try beamchain_block_sync:peer_has_blocks_in_flight(Pid) of
        false -> false;
        _ -> true
    catch
        _:_ -> true
    end.

%% @doc Core UpdateBlockAvailability: remember the block a peer announced
%% (last header of a headers message, last block inv, a cmpctblock or block
%% header). Only the 80-byte header is hashed -- nothing is decoded beyond
%% that, and nothing is looked up here; resolution to a height is done by
%% process_block_availability/2 in the stale-peer pass.
note_block_announcement(Pid, Command, Payload) ->
    case catch announced_block_hash(Command, Payload) of
        Hash when is_binary(Hash), byte_size(Hash) =:= 32 ->
            catch ets:update_element(?PEER_TABLE, Pid,
                                     {#peer_entry.announced_hash, Hash}),
            ok;
        _ ->
            ok
    end.

announced_block_hash(Command, <<Header:80/binary, _/binary>>)
  when Command =:= block; Command =:= cmpctblock ->
    beamchain_serialize:hash256(Header);
announced_block_hash(headers, Payload) ->
    {N, Rest} = beamchain_serialize:decode_varint(Payload),
    case N > 0 andalso byte_size(Rest) >= 81 * N of
        true -> beamchain_serialize:hash256(binary:part(Rest, 81 * (N - 1), 80));
        false -> undefined
    end;
announced_block_hash(inv, Payload) ->
    {N, Rest} = beamchain_serialize:decode_varint(Payload),
    last_block_inv(min(N, ?MAX_INV_SIZE), Rest, undefined);
announced_block_hash(_, _) ->
    undefined.

last_block_inv(0, _, Acc) ->
    Acc;
last_block_inv(N, <<Type:32/little, Hash:32/binary, Rest/binary>>, Acc) ->
    case Type =:= ?MSG_BLOCK orelse Type =:= ?MSG_WITNESS_BLOCK of
        true -> last_block_inv(N - 1, Rest, Hash);
        false -> last_block_inv(N - 1, Rest, Acc)
    end;
last_block_inv(_, _, Acc) ->
    Acc.

%% @doc Get the set of network types that should be protected.
%% We protect at least one peer per network type from eviction.
get_protected_networks(Peers) ->
    %% Build a map of network_type -> [Pid]
    ByNetwork = lists:foldl(fun(#peer_entry{pid = Pid, network_type = NetType}, Acc) ->
        maps:update_with(NetType, fun(L) -> [Pid | L] end, [Pid], Acc)
    end, #{}, Peers),

    %% For each network with only one peer, mark it as protected
    maps:fold(fun(NetType, Pids, Acc) ->
        case length(Pids) of
            1 -> maps:put(NetType, hd(Pids), Acc);
            _ -> Acc
        end
    end, #{}, ByNetwork).

%% @doc Check if a network type's only peer is protected.
is_network_protected(NetType, ProtectedNetworks) ->
    maps:is_key(NetType, ProtectedNetworks).

%% @doc Get our current chain tip height.
get_our_tip_height() ->
    try
        case beamchain_chainstate:get_tip_height() of
            {ok, H} -> H;
            not_found -> 0
        end
    catch
        _:_ -> 0
    end.

%% @doc Determine the network type for an IP address.
-spec get_network_type(inet:ip_address()) -> ipv4 | ipv6 | tor | i2p | cjdns.
get_network_type({_, _, _, _}) ->
    ipv4;
get_network_type({0, 0, 0, 0, 0, 16#FFFF, _, _}) ->
    %% IPv4-mapped IPv6
    ipv4;
get_network_type({16#FD87, 16#D87E, 16#EB43, _, _, _, _, _}) ->
    %% Tor onion addresses (encoded as IPv6)
    tor;
get_network_type({16#FD00, 0, 0, 0, 0, 0, 0, _}) ->
    %% I2P addresses
    i2p;
get_network_type({16#FC00, _, _, _, _, _, _, _}) ->
    %% CJDNS addresses
    cjdns;
get_network_type({_, _, _, _, _, _, _, _}) ->
    ipv6.

%%% ===================================================================
%%% Internal: ASMap health-check helpers
%%% ===================================================================

%% @doc Accumulate ASN stats for a single IP address.
%%
%% Updates the {PeerCount, Mapped, Unmapped, AsnCounts} accumulator:
%%   - If AsmapLoaded is false (Asmap = undefined), the IP is unmapped.
%%   - If the lookup returns ASN > 0, increment mapped + AsnCounts[ASN].
%%   - If the lookup returns 0, increment unmapped.
-spec asmap_acc_ip(inet:ip_address(), binary() | undefined,
                   {non_neg_integer(), non_neg_integer(),
                    non_neg_integer(), #{non_neg_integer() => non_neg_integer()}})
    -> {non_neg_integer(), non_neg_integer(),
        non_neg_integer(), #{non_neg_integer() => non_neg_integer()}}.
asmap_acc_ip(IP, undefined, {Count, Mapped, Unmapped, Counts}) ->
    _ = IP,
    {Count + 1, Mapped, Unmapped + 1, Counts};
asmap_acc_ip(IP, Asmap, {Count, Mapped, Unmapped, Counts}) ->
    case beamchain_asmap:get_mapped_as(Asmap, IP) of
        0 ->
            {Count + 1, Mapped, Unmapped + 1, Counts};
        ASN ->
            NewCounts = maps:update_with(ASN, fun(N) -> N + 1 end, 1, Counts),
            {Count + 1, Mapped + 1, Unmapped, NewCounts}
    end.

%% @doc Return the top-N ASNs by peer count as a sorted list of {ASN, Count}.
-spec top_n_asns(#{non_neg_integer() => non_neg_integer()}, non_neg_integer())
    -> [{non_neg_integer(), non_neg_integer()}].
top_n_asns(AsnCounts, N) ->
    Sorted = lists:sort(fun({_, A}, {_, B}) -> A >= B end,
                        maps:to_list(AsnCounts)),
    lists:sublist(Sorted, N).

%% @doc True for loopback addresses.
%% Mirrors Bitcoin Core CNetAddr::IsLocal() — these addresses are never
%% discouraged/banned, only disconnected (W99 G2).
-spec is_local_addr(inet:ip_address()) -> boolean().
is_local_addr({127, _, _, _}) -> true;
is_local_addr({0, 0, 0, 0}) -> true;
%% IPv6 loopback (::1)
is_local_addr({0, 0, 0, 0, 0, 0, 0, 1}) -> true;
%% IPv4-mapped loopback ::ffff:127.x.x.x  — second-to-last group is 0x7Fxx
is_local_addr({0, 0, 0, 0, 0, 16#FFFF, H6, _}) when H6 band 16#FF00 =:= 16#7F00 -> true;
is_local_addr(_) -> false.

%%% ===================================================================
%%% W104 anti-eclipse: test-only helpers
%%%
%%% Compiled ONLY under -DTEST (rebar3 eunit). These expose just enough of
%%% the peer_entry ETS row to let beamchain_w104_feeler_tests drive the real
%%% getaddr / addr / addrv2 guard code paths (test_handle_*), rather than a
%%% re-implemented copy. They never run in a release.
%%% ===================================================================
-ifdef(TEST).

%% Ensure the live ?PEER_TABLE ETS exists (the gen_server normally owns it).
test_ensure_peer_table() ->
    case ets:info(?PEER_TABLE) of
        undefined ->
            ets:new(?PEER_TABLE, [named_table, public, {keypos, #peer_entry.pid}]);
        _ ->
            ?PEER_TABLE
    end.

%% Insert a minimal peer_entry. Direction = inbound | outbound; ConnType =
%% full_relay | block_relay | feeler; Perm = normal | noban | manual.
%% Run one stale-peer pass as of NowSec; eviction requests land in the
%% caller's mailbox as {evict_peer, Pid, Reason}.
test_check_stale_peers(NowSec) ->
    check_stale_peers(NowSec).

%% One stale-peer pass as the gen_server runs it; returns try_new_outbound.
test_stale_peer_pass(TryNew, NowSec) ->
    S = after_stale_peer_pass(check_stale_peers(NowSec),
                              #state{try_new_outbound = TryNew}),
    S#state.try_new_outbound.

test_send_periodic_getheaders() ->
    send_periodic_getheaders().

%% Feed one P2P message through the real manager dispatch (as a peer
%% process's {peer_message, ...} would).
test_peer_message(Pid, Command, Payload) ->
    {noreply, _} = handle_peer_message(Pid, Command, Payload, #state{}),
    ok.

%% Run the stale-tip handler; returns the resulting try_new_outbound flag.
test_stale_tip_detected(TryNew) ->
    S = handle_stale_tip_detected(#state{try_new_outbound = TryNew}),
    S#state.try_new_outbound.

test_outbound_target(TryNew) ->
    outbound_target(#state{try_new_outbound = TryNew}).

test_insert_peer(Pid, Direction, ConnType, Perm) ->
    {NoBan, Manual} = case Perm of
        noban  -> {true, false};
        manual -> {false, true};
        _      -> {false, false}
    end,
    ets:insert(?PEER_TABLE, #peer_entry{
        pid = Pid,
        address = {{127, 0, 0, 1}, 18333},
        direction = Direction,
        conn_type = ConnType,
        mon_ref = make_ref(),
        connected = true,
        connect_time = 0,
        noban = NoBan,
        manual = Manual}),
    ok.

test_set_peer_info(Pid, Info) ->
    [E] = ets:lookup(?PEER_TABLE, Pid),
    ets:insert(?PEER_TABLE, E#peer_entry{info = Info}),
    ok.

test_get_token_bucket(Pid) ->
    [#peer_entry{addr_token_bucket = B}] = ets:lookup(?PEER_TABLE, Pid),
    B.

%% Set the bucket + a backdated timestamp so the next refill credits Delta ms
%% of elapsed time (use Delta = 0 to test a fully drained bucket with no
%% refill).
test_set_token_bucket(Pid, Bucket, BackdateMs) ->
    [E] = ets:lookup(?PEER_TABLE, Pid),
    Ts = erlang:monotonic_time(millisecond) - BackdateMs,
    ets:insert(?PEER_TABLE, E#peer_entry{addr_token_bucket = Bucket,
                                         addr_token_ts = Ts}),
    ok.

test_peer_field(Pid, getaddr_recvd) ->
    [#peer_entry{getaddr_recvd = V}] = ets:lookup(?PEER_TABLE, Pid),
    V;
test_peer_field(Pid, {set_network, N}) ->
    ets:update_element(?PEER_TABLE, Pid, {#peer_entry.network_type, N});
test_peer_field(Pid, best_height) ->
    [#peer_entry{best_height = V}] = ets:lookup(?PEER_TABLE, Pid),
    V.

%% Drive the real handlers with an already-decoded address list, bypassing the
%% wire codec. Returns the number of addresses ADMITTED into addrman (= passed
%% the rate limiter), measured via apply_addr_rate_limit/2 directly so the test
%% does not depend on a running addrman.
test_handle_addr(Pid, Addrs, _State) ->
    {Admitted, Dropped} = apply_addr_rate_limit(Pid, Addrs),
    {length(Admitted), Dropped}.

test_handle_addrv2(Pid, Addrs, _State) ->
    %% addrv2 shares the SAME apply_addr_rate_limit/2 (one per-peer bucket).
    {Admitted, Dropped} = apply_addr_rate_limit(Pid, Addrs),
    {length(Admitted), Dropped}.

%% Drive the real getaddr guard. Returns ignored | {answered, Cap} where Cap is
%% the 23%-capped count requested from addrman.
test_handle_getaddr(Pid, _State) ->
    case ets:lookup(?PEER_TABLE, Pid) of
        [#peer_entry{direction = outbound}] -> ignored_outbound;
        [#peer_entry{getaddr_recvd = true}] -> ignored_repeat;
        [#peer_entry{direction = inbound} = E] ->
            ets:insert(?PEER_TABLE, E#peer_entry{getaddr_recvd = true}),
            {New, Tried} = beamchain_addrman:count(),
            {answered, getaddr_cap(New + Tried)};
        [] -> ignored_unknown
    end.

-endif.
