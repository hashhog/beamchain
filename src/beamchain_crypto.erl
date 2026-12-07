-module(beamchain_crypto).

%% Signature verification (NIF-backed)
-export([ecdsa_verify/3, ecdsa_verify_lax/3, schnorr_verify/3]).

%% Cached verification (checks sig cache before calling NIF)
-export([ecdsa_verify_cached/3, ecdsa_verify_lax_cached/3, schnorr_verify_cached/3]).

%% Signing (NIF-backed)
-export([ecdsa_sign/2, schnorr_sign/3, seckey_tweak_add/2]).

%% BIP-341 Taproot key tweaking helpers (pure Erlang on top of the NIFs)
-export([taproot_tweak_seckey/1, negate_seckey/1]).

%% Recoverable ECDSA (BIP137 / Bitcoin signed messages)
-export([ecdsa_sign_recoverable/2, ecdsa_recover/3,
         message_hash/1, sign_message/2, sign_message/3, verify_message/3]).

%% Public key operations (NIF-backed)
-export([pubkey_from_privkey/1, pubkey_tweak_add/2,
         pubkey_compress/1, pubkey_decompress/1,
         pubkey_combine/1, xonly_pubkey_tweak_add/2]).

%% ElligatorSwift operations (BIP324 v2 transport)
-export([ellswift_create/2, ellswift_xdh/4]).

%% Hashing (NIF-accelerated with pure Erlang fallback)
-export([sha256/1, hash256/1, hash160/1,
         tagged_hash/2, hmac_sha512/2]).

%% Commitment checks (W31): assert redeem/witness script matches the
%% scriptPubKey/witness-program prior to signing or finalising.
-export([verify_p2sh_commitment/2, verify_p2wsh_commitment/2]).

%% PSBT NON_WITNESS_UTXO consistency (W41): assert the supplied
%% previous transaction actually hashes to the outpoint txid the input
%% claims to spend.
-export([verify_non_witness_utxo_txid/2]).

%% Hardware introspection
-export([sha256_hardware_info/0]).

%% Batch verification (reduces NIF call overhead)
-export([batch_ecdsa_verify/1, batch_schnorr_verify/1]).

%% SipHash-2-4 (for BIP152 compact blocks)
-export([siphash/3, siphash_uint256/3]).

%% DER signature handling
-export([decode_der_signature/1, decode_der_lax/1, encode_der_signature/2,
         check_strict_der/1, is_low_s/1, normalize_s/1]).

%% Public key validation
-export([validate_pubkey/1, is_compressed_pubkey/1]).

-on_load(init/0).

%% secp256k1 curve constants
-define(SECP256K1_N,
    16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141).
-define(SECP256K1_N_HALF,
    16#7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0).

%% Track whether NIF loaded successfully for fallback logic
-define(NIF_LOADED, beamchain_crypto_nif_loaded).

%%% -------------------------------------------------------------------
%%% NIF loading
%%% -------------------------------------------------------------------

init() ->
    SoName = filename:join(priv_dir(), "beamchain_crypto_nif"),
    Ret = erlang:load_nif(SoName, 0),
    %% Track NIF load status for fallback logic
    case Ret of
        ok ->
            persistent_term:put(?NIF_LOADED, true);
        _ ->
            persistent_term:put(?NIF_LOADED, false),
            logger:warning("beamchain_crypto: NIF not loaded, using pure Erlang fallback")
    end,
    init_tag_hashes(),
    Ret.

priv_dir() ->
    case code:priv_dir(beamchain) of
        {error, _} ->
            %% fallback for dev/escript
            case code:which(?MODULE) of
                Filename when is_list(Filename) ->
                    filename:join(
                        filename:dirname(filename:dirname(Filename)),
                        "priv");
                _ ->
                    "priv"
            end;
        Dir -> Dir
    end.

%%% -------------------------------------------------------------------
%%% NIF stubs (replaced when NIF loads)
%%% -------------------------------------------------------------------

ecdsa_verify_nif(_Msg, _Sig, _PubKey) ->
    erlang:nif_error(nif_not_loaded).

schnorr_verify_nif(_Msg, _Sig, _PubKey) ->
    erlang:nif_error(nif_not_loaded).

pubkey_create_nif(_SecKey) ->
    erlang:nif_error(nif_not_loaded).

pubkey_tweak_add_nif(_PubKey, _Tweak) ->
    erlang:nif_error(nif_not_loaded).

xonly_pubkey_tweak_add_nif(_PubKey, _Tweak) ->
    erlang:nif_error(nif_not_loaded).

pubkey_compress_nif(_PubKey) ->
    erlang:nif_error(nif_not_loaded).

pubkey_decompress_nif(_PubKey) ->
    erlang:nif_error(nif_not_loaded).

pubkey_combine_nif(_PubKeys) ->
    erlang:nif_error(nif_not_loaded).

ecdsa_sign_nif(_Msg, _SecKey) ->
    erlang:nif_error(nif_not_loaded).

ecdsa_sign_recoverable_nif(_Msg, _SecKey) ->
    erlang:nif_error(nif_not_loaded).

ecdsa_recover_nif(_Msg, _RecId, _Sig) ->
    erlang:nif_error(nif_not_loaded).

schnorr_sign_nif(_Msg, _SecKey, _AuxRand) ->
    erlang:nif_error(nif_not_loaded).

seckey_tweak_add_nif(_SecKey, _Tweak) ->
    erlang:nif_error(nif_not_loaded).

ellswift_create_nif(_SecKey, _AuxRand) ->
    erlang:nif_error(nif_not_loaded).

ellswift_xdh_nif(_EllA, _EllB, _SecKey, _Party) ->
    erlang:nif_error(nif_not_loaded).

%% SHA-256 NIFs (with hardware acceleration when available)
sha256_nif(_Data) ->
    erlang:nif_error(nif_not_loaded).

double_sha256_nif(_Data) ->
    erlang:nif_error(nif_not_loaded).

sha256_hardware_info_nif() ->
    erlang:nif_error(nif_not_loaded).

siphash_uint256_nif(_K0, _K1, _Data32) ->
    erlang:nif_error(nif_not_loaded).

%% Batch verification NIFs
batch_ecdsa_verify_nif(_Items) ->
    erlang:nif_error(nif_not_loaded).

batch_schnorr_verify_nif(_Items) ->
    erlang:nif_error(nif_not_loaded).

%%% -------------------------------------------------------------------
%%% Signature verification
%%% -------------------------------------------------------------------

-spec ecdsa_verify(Msg :: binary(), Sig :: binary(),
                   PubKey :: binary()) -> boolean().
ecdsa_verify(Msg, Sig, PubKey) when byte_size(Msg) =:= 32 ->
    %% Gate 6: only an answer ABOUT THE SIGNATURE is false. Core
    %% (pubkey.cpp CPubKey::Verify): an unparseable pubkey or DER signature
    %% "does not verify". Anything else -- the NIF not loaded (W95 used to
    %% read that as false), an unexpected error tuple, badarg -- is a node
    %% fault and RAISES: returning false there made `<sig> <pk> CHECKSIG
    %% NOT` pass, i.e. a fault became an ACCEPT. verify_script/5 turns the
    %% raise into INTERNAL (never a verdict).
    case ecdsa_verify_call(Msg, Sig, PubKey) of
        true -> true;
        false -> false;
        {error, invalid_pubkey} -> false;
        {error, invalid_signature} -> false;
        Other -> error({crypto_fault, {ecdsa_verify, Other}})
    end.

%% @doc ECDSA verify with lax DER parsing.
%% Extracts R/S from non-strict DER, normalizes S (low-S), re-encodes
%% as canonical DER, then passes to the strict NIF for verification.
%% This matches Bitcoin Core's pre-BIP66 behavior.
-spec ecdsa_verify_lax(Msg :: binary(), Sig :: binary(),
                       PubKey :: binary()) -> boolean().
ecdsa_verify_lax(Msg, Sig, PubKey) when byte_size(Msg) =:= 32 ->
    case decode_der_lax(Sig) of
        {ok, {R, S}} ->
            %% Normalize S to low-S form
            S2 = normalize_s(S),
            %% Re-encode as canonical DER
            CanonicalSig = encode_der_signature(R, S2),
            ecdsa_verify(Msg, CanonicalSig, PubKey);
        {error, _} ->
            false
    end.

-spec schnorr_verify(Msg :: binary(), Sig :: binary(),
                     PubKey :: binary()) -> boolean().
schnorr_verify(Msg, Sig, PubKey) when byte_size(Msg) =:= 32,
                                       byte_size(Sig) =:= 64,
                                       byte_size(PubKey) =:= 32 ->
    %% Gate 6: see ecdsa_verify/3. Core (pubkey.cpp
    %% XOnlyPubKey::VerifySchnorr): an unparseable x-only key does not
    %% verify. A missing/broken NIF is a node fault and raises (it used to
    %% read as "does not verify" -- a fault became a script verdict).
    case schnorr_verify_call(Msg, Sig, PubKey) of
        true -> true;
        false -> false;
        {error, invalid_pubkey} -> false;
        Other -> error({crypto_fault, {schnorr_verify, Other}})
    end.

%% NIF call behind a gate-6 fault hook (beamchain_fault; inert in
%% production: one persistent_term lookup, then the NIF).
ecdsa_verify_call(Msg, Sig, PubKey) ->
    case beamchain_fault:fire(ecdsa_verify_nif, [Msg, Sig, PubKey]) of
        passthrough -> ecdsa_verify_nif(Msg, Sig, PubKey);
        Injected -> Injected
    end.

schnorr_verify_call(Msg, Sig, PubKey) ->
    case beamchain_fault:fire(schnorr_verify_nif, [Msg, Sig, PubKey]) of
        passthrough -> schnorr_verify_nif(Msg, Sig, PubKey);
        Injected -> Injected
    end.

%%% -------------------------------------------------------------------
%%% Cached signature verification
%%%
%%% Checks the sig cache before hitting the NIF. On cache hit we skip
%%% the expensive secp256k1 call entirely. On successful verify the
%%% result is added to the cache for future lookups.
%%% -------------------------------------------------------------------

-spec ecdsa_verify_cached(Msg :: binary(), Sig :: binary(),
                          PubKey :: binary()) -> boolean().
ecdsa_verify_cached(Msg, Sig, PubKey) when byte_size(Msg) =:= 32 ->
    case beamchain_sig_cache:lookup(ecdsa, Msg, PubKey, Sig) of
        true -> true;
        false ->
            case ecdsa_verify(Msg, Sig, PubKey) of
                true ->
                    beamchain_sig_cache:insert(ecdsa, Msg, PubKey, Sig),
                    true;
                false ->
                    false
            end
    end.

%% @doc ECDSA verify with lax DER parsing + sig-cache lookup.
%% Normalises the signature to canonical DER (lax decode + low-S), then
%% routes through ecdsa_verify_cached so the cache is consulted and
%% populated on a successful verify.  This matches Core's
%% CachingTransactionSignatureChecker which wraps both ECDSA and Schnorr
%% paths uniformly (script/sigcache.h:64-74).
-spec ecdsa_verify_lax_cached(Msg :: binary(), Sig :: binary(),
                               PubKey :: binary()) -> boolean().
ecdsa_verify_lax_cached(Msg, Sig, PubKey) when byte_size(Msg) =:= 32 ->
    case decode_der_lax(Sig) of
        {ok, {R, S}} ->
            S2 = normalize_s(S),
            CanonicalSig = encode_der_signature(R, S2),
            ecdsa_verify_cached(Msg, CanonicalSig, PubKey);
        {error, _} ->
            false
    end.

-spec schnorr_verify_cached(Msg :: binary(), Sig :: binary(),
                            PubKey :: binary()) -> boolean().
schnorr_verify_cached(Msg, Sig, PubKey) when byte_size(Msg) =:= 32,
                                              byte_size(Sig) =:= 64,
                                              byte_size(PubKey) =:= 32 ->
    case beamchain_sig_cache:lookup(schnorr, Msg, PubKey, Sig) of
        true -> true;
        false ->
            case schnorr_verify(Msg, Sig, PubKey) of
                true ->
                    beamchain_sig_cache:insert(schnorr, Msg, PubKey, Sig),
                    true;
                false ->
                    false
            end
    end.

%%% -------------------------------------------------------------------
%%% Signing
%%% -------------------------------------------------------------------

%% @doc ECDSA sign: returns DER-encoded signature with low-S enforced.
-spec ecdsa_sign(Msg :: binary(), SecKey :: binary()) ->
    {ok, binary()} | {error, term()}.
ecdsa_sign(Msg, SecKey) when byte_size(Msg) =:= 32,
                              byte_size(SecKey) =:= 32 ->
    case ecdsa_sign_nif(Msg, SecKey) of
        {ok, DerSig} ->
            %% enforce low-S (BIP 62)
            {ok, {R, S}} = decode_der_signature(DerSig),
            S2 = normalize_s(S),
            {ok, encode_der_signature(R, S2)};
        {error, _} = Err ->
            Err
    end.

%% @doc Schnorr sign (BIP 340): returns 64-byte signature.
-spec schnorr_sign(Msg :: binary(), SecKey :: binary(),
                   AuxRand :: binary()) ->
    {ok, binary()} | {error, term()}.
schnorr_sign(Msg, SecKey, AuxRand) when byte_size(Msg) =:= 32,
                                         byte_size(SecKey) =:= 32,
                                         byte_size(AuxRand) =:= 32 ->
    schnorr_sign_nif(Msg, SecKey, AuxRand).

%% @doc Add tweak to secret key: result = (seckey + tweak) mod n.
%% Used for BIP 32 child key derivation.
-spec seckey_tweak_add(SecKey :: binary(), Tweak :: binary()) ->
    {ok, binary()} | {error, term()}.
seckey_tweak_add(SecKey, Tweak) when byte_size(SecKey) =:= 32,
                                      byte_size(Tweak) =:= 32 ->
    seckey_tweak_add_nif(SecKey, Tweak).

%% @doc Apply the BIP-341 TapTweak to a secret key for Taproot key-path
%% spending (no script-path merkle root, i.e. BIP-86).
%%
%% Mirrors Bitcoin Core's `key.cpp::ComputeTapTweakHash` /
%% `CKey::ComputeTapTweak` semantics: if the corresponding internal
%% public key has odd Y, the secret key is negated (mod n) before the
%% tweak `t = tagged_hash("TapTweak", x_only_pubkey)` is added. The
%% returned key signs for the tweaked output key used in P2TR
%% scriptPubKeys.
%%
%% This is the canonical hoist of what previously lived as
%% `taproot_tweak_privkey/1` in both `beamchain_wallet` and
%% `beamchain_psbt` (byte-identical copies). See BIP-341 "Constructing
%% and spending Taproot outputs".
-spec taproot_tweak_seckey(SecKey :: binary()) -> binary().
taproot_tweak_seckey(SecKey) when byte_size(SecKey) =:= 32 ->
    {ok, <<Prefix:8, XOnly:32/binary>>} = pubkey_from_privkey(SecKey),
    Tweak = tagged_hash(<<"TapTweak">>, XOnly),
    %% If the internal pubkey has odd Y, negate the secret key first.
    SecKey2 = case Prefix of
        16#02 -> SecKey;            %% even Y, no negation
        16#03 -> negate_seckey(SecKey)
    end,
    {ok, Tweaked} = seckey_tweak_add(SecKey2, Tweak),
    Tweaked.

%% @doc Negate a secret key: result = (n - key) mod n, where n is the
%% secp256k1 group order. Used by BIP-341 when the internal pubkey has
%% odd Y. Mirrors libsecp256k1's `secp256k1_ec_seckey_negate`.
-spec negate_seckey(SecKey :: binary()) -> binary().
negate_seckey(SecKey) when byte_size(SecKey) =:= 32 ->
    KeyInt = binary:decode_unsigned(SecKey, big),
    Negated = ?SECP256K1_N - KeyInt,
    <<Negated:256/big>>.

%%% -------------------------------------------------------------------
%%% Recoverable ECDSA / Bitcoin signed messages
%%%
%%% Mirrors Bitcoin Core's CKey::SignCompact / CPubKey::RecoverCompact
%%% (see bitcoin-core/src/common/signmessage.cpp). The on-the-wire
%%% format used by signmessage / verifymessage is:
%%%
%%%   <header_byte:1><r:32><s:32>
%%%
%%% where header_byte = 27 + recid + (4 if compressed). Internally we
%%% use a 65-byte recoverable representation `<recid:8><r:32><s:32>`.
%%% -------------------------------------------------------------------

%% @doc Sign Msg32 with SecKey32 and return a 65-byte recoverable
%% signature `<<RecId:8, R:32, S:32>>`. S is normalised to low-S form
%% to match Bitcoin Core's BIP62 enforcement.
-spec ecdsa_sign_recoverable(Msg :: binary(), SecKey :: binary()) ->
    {ok, binary()} | {error, term()}.
ecdsa_sign_recoverable(Msg, SecKey) when byte_size(Msg) =:= 32,
                                          byte_size(SecKey) =:= 32 ->
    case ecdsa_sign_recoverable_nif(Msg, SecKey) of
        {ok, <<RecId:8, R:32/binary, S:32/binary>>} ->
            %% Normalise to low-S. If we flipped S we also flip the
            %% odd/even bit of RecId so recover() still finds the
            %% correct pubkey.
            case is_low_s(S) of
                true ->
                    {ok, <<RecId:8, R/binary, S/binary>>};
                false ->
                    SNorm = normalize_s(S),
                    NewRecId = RecId bxor 1,
                    {ok, <<NewRecId:8, R/binary, SNorm/binary>>}
            end;
        {error, _} = Err ->
            Err
    end.

%% @doc Recover the 33-byte compressed pubkey that produced Sig64 over
%% Msg32 with the given RecId (0..3). Returns {error, _} if recovery
%% fails (malformed signature / invalid recid).
-spec ecdsa_recover(Msg :: binary(), RecId :: 0..3, Sig :: binary()) ->
    {ok, binary()} | {error, term()}.
ecdsa_recover(Msg, RecId, Sig) when byte_size(Msg) =:= 32,
                                     is_integer(RecId), RecId >= 0,
                                     RecId =< 3,
                                     byte_size(Sig) =:= 64 ->
    ecdsa_recover_nif(Msg, RecId, Sig).

%% @doc Compute the Bitcoin signed message hash:
%%
%%   hash256( varstr("Bitcoin Signed Message:\n") ||
%%            varstr(Message) )
%%
%% where varstr is `<varint(len)><bytes>`. Matches MessageHash() in
%% Bitcoin Core (common/signmessage.cpp).
-spec message_hash(binary() | string()) -> binary().
message_hash(Message) when is_list(Message) ->
    message_hash(unicode:characters_to_binary(Message));
message_hash(Message) when is_binary(Message) ->
    Magic = <<"Bitcoin Signed Message:\n">>,
    Buf = <<(beamchain_serialize:encode_varint(byte_size(Magic)))/binary,
             Magic/binary,
             (beamchain_serialize:encode_varint(byte_size(Message)))/binary,
             Message/binary>>,
    hash256(Buf).

%% @doc Sign a UTF-8 message with SecKey32 and produce the base-64
%% encoded signature used by Bitcoin's signmessage RPC. The 2-arity
%% form emits a compressed-key header (27 + recid + 4). The 3-arity
%% form takes the WIF compression flag: uncompressed keys use
%% 27 + recid (Core signmessage.cpp / key.cpp CompactSignature).
-spec sign_message(Message :: binary() | string(), SecKey :: binary()) ->
    {ok, binary()} | {error, term()}.
sign_message(Message, SecKey) ->
    sign_message(Message, SecKey, true).

-spec sign_message(Message :: binary() | string(), SecKey :: binary(),
                   Compressed :: boolean()) ->
    {ok, binary()} | {error, term()}.
sign_message(Message, SecKey, Compressed) when byte_size(SecKey) =:= 32 ->
    Hash = message_hash(Message),
    case ecdsa_sign_recoverable(Hash, SecKey) of
        {ok, <<RecId:8, RS:64/binary>>} ->
            Header = 27 + RecId + case Compressed of
                                      true -> 4;
                                      false -> 0
                                  end,
            Sig65 = <<Header:8, RS/binary>>,
            {ok, base64:encode(Sig65)};
        {error, _} = Err ->
            Err
    end.

%% @doc Verify a base64-encoded signed-message signature against the
%% expected 20-byte HASH160(pubkey). Returns one of:
%%   ok                       - signature valid for this pubkey hash
%%   {error, malformed_signature} - bad base64 / wrong length / bad recid
%%   {error, pubkey_not_recovered} - secp256k1 recovery failed
%%   {error, not_signed}      - recovered pubkey does not hash to PKH
-spec verify_message(SignatureB64 :: binary() | string(),
                     Message :: binary() | string(),
                     ExpectedPKH :: binary()) ->
    ok | {error, term()}.
verify_message(SignatureB64, Message, ExpectedPKH)
  when byte_size(ExpectedPKH) =:= 20 ->
    SigBin = case SignatureB64 of
        L when is_list(L) -> list_to_binary(L);
        B when is_binary(B) -> B
    end,
    try base64:decode(SigBin) of
        <<Header:8, RS:64/binary>> when Header >= 27, Header =< 42 ->
            RecId = (Header - 27) band 3,
            Compressed = (Header - 27) >= 4,
            Hash = message_hash(Message),
            case ecdsa_recover(Hash, RecId, RS) of
                {ok, CompressedPubKey} ->
                    PubKey = case Compressed of
                        true -> CompressedPubKey;
                        false ->
                            case pubkey_decompress(CompressedPubKey) of
                                {ok, U} -> U;
                                {error, _} -> CompressedPubKey
                            end
                    end,
                    case hash160(PubKey) of
                        ExpectedPKH -> ok;
                        _ -> {error, not_signed}
                    end;
                {error, _} ->
                    {error, pubkey_not_recovered}
            end;
        _ ->
            {error, malformed_signature}
    catch
        _:_ -> {error, malformed_signature}
    end.

%%% -------------------------------------------------------------------
%%% Public key operations
%%% -------------------------------------------------------------------

-spec pubkey_from_privkey(binary()) -> {ok, binary()} | {error, term()}.
pubkey_from_privkey(PrivKey) when byte_size(PrivKey) =:= 32 ->
    pubkey_create_nif(PrivKey).

-spec pubkey_tweak_add(binary(), binary()) -> {ok, binary()} | {error, term()}.
pubkey_tweak_add(PubKey, Tweak) when byte_size(Tweak) =:= 32 ->
    pubkey_tweak_add_nif(PubKey, Tweak).

-spec xonly_pubkey_tweak_add(binary(), binary()) ->
    {ok, binary(), integer()} | {error, term()}.
xonly_pubkey_tweak_add(PubKey, Tweak) when byte_size(PubKey) =:= 32,
                                            byte_size(Tweak) =:= 32 ->
    xonly_pubkey_tweak_add_nif(PubKey, Tweak).

-spec pubkey_compress(binary()) -> {ok, binary()} | {error, term()}.
pubkey_compress(PubKey) ->
    pubkey_compress_nif(PubKey).

-spec pubkey_decompress(binary()) -> {ok, binary()} | {error, term()}.
pubkey_decompress(PubKey) ->
    pubkey_decompress_nif(PubKey).

-spec pubkey_combine([binary()]) -> {ok, binary()} | {error, term()}.
pubkey_combine(PubKeys) when is_list(PubKeys), length(PubKeys) >= 2 ->
    pubkey_combine_nif(PubKeys).

%%% -------------------------------------------------------------------
%%% ElligatorSwift operations (BIP324)
%%% -------------------------------------------------------------------

%% @doc Create a 64-byte ElligatorSwift-encoded public key from a private key.
%% The encoding is indistinguishable from random bytes.
-spec ellswift_create(SecKey :: binary(), AuxRand :: binary()) ->
    {ok, binary()} | {error, term()}.
ellswift_create(SecKey, AuxRand) when byte_size(SecKey) =:= 32,
                                        byte_size(AuxRand) =:= 32 ->
    ellswift_create_nif(SecKey, AuxRand).

%% @doc Compute BIP324 ECDH shared secret from ElligatorSwift-encoded pubkeys.
%% EllA: 64-byte ElligatorSwift pubkey of party A (initiator)
%% EllB: 64-byte ElligatorSwift pubkey of party B (responder)
%% SecKey: 32-byte private key of this party
%% Party: 0 if we are party A (initiator), 1 if party B (responder)
-spec ellswift_xdh(EllA :: binary(), EllB :: binary(),
                    SecKey :: binary(), Party :: 0 | 1) ->
    {ok, binary()} | {error, term()}.
ellswift_xdh(EllA, EllB, SecKey, Party) when byte_size(EllA) =:= 64,
                                               byte_size(EllB) =:= 64,
                                               byte_size(SecKey) =:= 32,
                                               (Party =:= 0 orelse Party =:= 1) ->
    ellswift_xdh_nif(EllA, EllB, SecKey, Party).

%%% -------------------------------------------------------------------
%%% Hashing (NIF-accelerated with hardware intrinsics when available)
%%% -------------------------------------------------------------------

-spec sha256(binary()) -> binary().
sha256(Data) ->
    try
        sha256_nif(Data)
    catch
        error:nif_not_loaded ->
            %% Fallback to pure Erlang
            crypto:hash(sha256, Data)
    end.

-spec hash256(binary()) -> binary().
hash256(Data) ->
    try
        double_sha256_nif(Data)
    catch
        error:nif_not_loaded ->
            %% Fallback to pure Erlang
            crypto:hash(sha256, crypto:hash(sha256, Data))
    end.

-spec hash160(binary()) -> binary().
hash160(Data) ->
    crypto:hash(ripemd160, sha256(Data)).

-spec tagged_hash(Tag :: binary(), Data :: binary()) -> binary().
tagged_hash(Tag, Data) ->
    TagHash = get_tag_hash(Tag),
    sha256(<<TagHash/binary, TagHash/binary, Data/binary>>).

-spec hmac_sha512(Key :: binary(), Data :: binary()) -> binary().
hmac_sha512(Key, Data) ->
    crypto:mac(hmac, sha512, Key, Data).

%%% -------------------------------------------------------------------
%%% Commitment checks (W31)
%%% -------------------------------------------------------------------
%%
%% Both the raw-tx and PSBT signers were happy to sign with whatever
%% redeem/witness script the caller handed them, without confirming
%% that script actually committed to the prevout's scriptPubKey /
%% witness program. A malicious caller could supply a forged redeem
%% script whose hash160 didn't match the on-chain P2SH hash and the
%% wallet would still produce a valid-looking signature (the verify
%% step would reject it later, but a partially-cooperative signer
%% could leak signatures over arbitrary attacker-chosen scripts).
%%
%% The two helpers below assert the BIP-16 / BIP-141 commitment
%% explicitly. Mirrors camlcoin's `Cstruct.equal (Crypto.hash160
%% redeem) script_hash` check at lib/wallet.ml:1262.

%% @doc Assert that ScriptPubKey is exactly `OP_HASH160 <20> H
%% OP_EQUAL` and that H == hash160(RedeemScript). Returns `ok` on
%% match, `{error, Reason}` on any mismatch.
-spec verify_p2sh_commitment(RedeemScript :: binary(),
                             ScriptPubKey :: binary()) ->
    ok | {error, p2sh_spk_format | p2sh_commitment_mismatch}.
verify_p2sh_commitment(RedeemScript, ScriptPubKey) when is_binary(RedeemScript) ->
    case ScriptPubKey of
        <<16#a9, 16#14, H:20/binary, 16#87>> ->
            case hash160(RedeemScript) of
                H -> ok;
                _ -> {error, p2sh_commitment_mismatch}
            end;
        _ ->
            {error, p2sh_spk_format}
    end.

%% @doc Assert that WitnessProgram is the 32-byte SHA-256 of
%% WitnessScript. WitnessProgram is the raw 32 bytes (i.e. for a
%% scriptPubKey `OP_0 <32> H` pass H, not the whole 34-byte SPK; for a
%% P2SH-P2WSH wrap pass H out of the redeem script `OP_0 <32> H`).
-spec verify_p2wsh_commitment(WitnessScript :: binary(),
                              WitnessProgram :: binary()) ->
    ok | {error, p2wsh_program_size | p2wsh_commitment_mismatch}.
verify_p2wsh_commitment(WitnessScript, WitnessProgram)
  when is_binary(WitnessScript), is_binary(WitnessProgram) ->
    case byte_size(WitnessProgram) of
        32 ->
            case sha256(WitnessScript) of
                WitnessProgram -> ok;
                _ -> {error, p2wsh_commitment_mismatch}
            end;
        _ ->
            {error, p2wsh_program_size}
    end.

%% W41 / Bug A1 — PSBT NON_WITNESS_UTXO consistency.
%%
%% BIP-174 requires that the full previous transaction supplied via
%% PSBT_IN_NON_WITNESS_UTXO actually hashes to the txid the spending
%% input names in its outpoint. Without this check a malicious updater
%% could feed the signer a forged prev-tx whose outputs lie about the
%% amount being spent (the CVE-2020-14199 oracle). Bitcoin Core enforces
%% this at psbt.cpp `PSBTInput::IsSane` (and inline at the GetUTXO call
%% sites in psbt.cpp ~80, ~337, ~425):
%%   if (input.non_witness_utxo->GetHash() !=
%%       tx->vin[input_index].prevout.hash) return error;
%%
%% Beamchain stores both `tx_hash(Tx)` (double-SHA256 of the no-witness
%% serialisation, see beamchain_serialize:tx_hash/1) and the outpoint
%% `hash` field in identical internal byte order — so this is a direct
%% binary equality check, no reversal needed (the user-facing reversal
%% only matters for hex display).
%%
%% Mirrors the W38 idiom of `verify_p2wsh_commitment/2` above: cheap,
%% caller-driven, returns ok or `{error, Reason}`.
-spec verify_non_witness_utxo_txid(PrevTx :: term(),
                                   ExpectedTxid :: binary()) ->
    ok | {error, non_witness_utxo_txid_mismatch}.
verify_non_witness_utxo_txid(PrevTx, ExpectedTxid)
  when is_binary(ExpectedTxid), byte_size(ExpectedTxid) =:= 32 ->
    case beamchain_serialize:tx_hash(PrevTx) of
        ExpectedTxid -> ok;
        _ -> {error, non_witness_utxo_txid_mismatch}
    end.

%%% -------------------------------------------------------------------
%%% Hardware introspection
%%% -------------------------------------------------------------------

%% @doc Returns which SHA-256 implementation is active.
%% Returns {ok, Algorithm} where Algorithm is:
%%   sha_ni   - Intel SHA-NI hardware extensions
%%   arm_sha  - ARM SHA hardware extensions (Apple Silicon, etc.)
%%   generic  - Portable C implementation (or pure Erlang fallback)
-spec sha256_hardware_info() -> {ok, sha_ni | arm_sha | generic}.
sha256_hardware_info() ->
    try
        sha256_hardware_info_nif()
    catch
        error:nif_not_loaded ->
            %% NIF not loaded, using pure Erlang fallback
            {ok, generic}
    end.

%%% -------------------------------------------------------------------
%%% Batch verification (reduces NIF call overhead)
%%%
%%% When verifying multiple signatures (e.g., all inputs in a block),
%%% batch verification amortizes the NIF call overhead by processing
%%% multiple signatures in a single call to C.
%%% -------------------------------------------------------------------

%% @doc Verify multiple ECDSA signatures in a single NIF call.
%% Input: list of {MsgHash32, DerSig, PubKey} tuples.
%% Output: list of booleans in the same order.
-spec batch_ecdsa_verify([{binary(), binary(), binary()}]) -> [boolean()].
batch_ecdsa_verify([]) ->
    [];
batch_ecdsa_verify(Items) when is_list(Items) ->
    try
        batch_ecdsa_verify_nif(Items)
    catch
        error:nif_not_loaded ->
            %% Fallback to individual verification
            [ecdsa_verify(Msg, Sig, PubKey) || {Msg, Sig, PubKey} <- Items]
    end.

%% @doc Verify multiple Schnorr signatures in a single NIF call.
%% Input: list of {MsgHash32, Sig64, XOnlyPubKey32} tuples.
%% Output: list of booleans in the same order.
-spec batch_schnorr_verify([{binary(), binary(), binary()}]) -> [boolean()].
batch_schnorr_verify([]) ->
    [];
batch_schnorr_verify(Items) when is_list(Items) ->
    try
        batch_schnorr_verify_nif(Items)
    catch
        error:nif_not_loaded ->
            %% Fallback to individual verification
            [schnorr_verify(Msg, Sig, PubKey) || {Msg, Sig, PubKey} <- Items]
    end.

%%% -------------------------------------------------------------------
%%% Tag hash cache (persistent_term for fast lookups)
%%% -------------------------------------------------------------------

%% Pre-warm cache for all known BIP 340/341 tags at module load time
%% so the first call to tagged_hash doesn't pay the cache miss cost
init_tag_hashes() ->
    Tags = [<<"BIP0340/challenge">>, <<"BIP0340/aux">>, <<"BIP0340/nonce">>,
            <<"TapLeaf">>, <<"TapBranch">>, <<"TapTweak">>, <<"TapSighash">>],
    lists:foreach(fun(Tag) -> get_tag_hash(Tag) end, Tags).

get_tag_hash(Tag) ->
    case persistent_term:get({beamchain_tag_hash, Tag}, undefined) of
        undefined ->
            Hash = sha256(Tag),
            persistent_term:put({beamchain_tag_hash, Tag}, Hash),
            Hash;
        Hash ->
            Hash
    end.

%%% -------------------------------------------------------------------
%%% DER signature encoding/decoding
%%% -------------------------------------------------------------------

-spec decode_der_signature(binary()) ->
    {ok, {R :: binary(), S :: binary()}} | {error, term()}.
decode_der_signature(<<16#30, TotalLen:8, Body/binary>>)
  when byte_size(Body) =:= TotalLen ->
    case Body of
        <<16#02, RLen:8, RBytes:RLen/binary,
          16#02, SLen:8, SBytes:SLen/binary>> when
              RLen > 0, SLen > 0,
              TotalLen =:= RLen + SLen + 4 ->
            case validate_der_int(RBytes) andalso
                 validate_der_int(SBytes) of
                true ->
                    R = strip_sign_byte(RBytes),
                    S = strip_sign_byte(SBytes),
                    {ok, {R, S}};
                false ->
                    {error, non_canonical_der}
            end;
        _ ->
            {error, invalid_der_format}
    end;
decode_der_signature(_) ->
    {error, invalid_der_format}.

-spec encode_der_signature(R :: binary(), S :: binary()) -> binary().
encode_der_signature(R, S) ->
    REnc = encode_der_int(R),
    SEnc = encode_der_int(S),
    TotalLen = byte_size(REnc) + byte_size(SEnc),
    <<16#30, TotalLen:8, REnc/binary, SEnc/binary>>.

-spec check_strict_der(binary()) -> boolean().
check_strict_der(<<16#30, TotalLen:8, Body/binary>>)
  when byte_size(Body) =:= TotalLen ->
    case Body of
        <<16#02, RLen:8, RBytes:RLen/binary,
          16#02, SLen:8, SBytes:SLen/binary>> when
              RLen > 0, SLen > 0,
              TotalLen =:= RLen + SLen + 4 ->
            validate_der_int(RBytes) andalso
            validate_der_int(SBytes);
        _ ->
            false
    end;
check_strict_der(_) ->
    false.

-spec is_low_s(binary()) -> boolean().
is_low_s(S) ->
    SInt = binary:decode_unsigned(S, big),
    SInt > 0 andalso SInt =< ?SECP256K1_N_HALF.

-spec normalize_s(binary()) -> binary().
normalize_s(S) ->
    SInt = binary:decode_unsigned(S, big),
    case SInt =< ?SECP256K1_N_HALF of
        true  -> S;
        false ->
            NewS = ?SECP256K1_N - SInt,
            Len = byte_size(S),
            <<NewS:Len/unit:8-big>>
    end.

%%% -------------------------------------------------------------------
%%% Public key validation
%%% -------------------------------------------------------------------

-spec validate_pubkey(binary()) -> boolean().
validate_pubkey(<<16#02, _:32/binary>>) -> true;
validate_pubkey(<<16#03, _:32/binary>>) -> true;
validate_pubkey(<<16#04, _:64/binary>>) -> true;
validate_pubkey(_) -> false.

-spec is_compressed_pubkey(binary()) -> boolean().
is_compressed_pubkey(<<16#02, _:32/binary>>) -> true;
is_compressed_pubkey(<<16#03, _:32/binary>>) -> true;
is_compressed_pubkey(_) -> false.

%%% -------------------------------------------------------------------
%%% Lax DER signature decoding
%%%
%%% Matches Bitcoin Core's ecdsa_signature_parse_der_lax from pubkey.cpp.
%%% Tolerates non-canonical DER: excess padding, negative integers,
%%% incorrect compound length, etc. Returns the raw unsigned R/S values.
%%% -------------------------------------------------------------------

-spec decode_der_lax(binary()) ->
    {ok, {R :: binary(), S :: binary()}} | {error, term()}.
decode_der_lax(Sig) ->
    try decode_der_lax_impl(Sig)
    catch _:_ -> {error, invalid_lax_der}
    end.

decode_der_lax_impl(Sig) when byte_size(Sig) < 1 ->
    {error, too_short};
decode_der_lax_impl(<<16#30, Rest/binary>>) ->
    %% Core ecdsa_signature_parse_der_lax (pubkey.cpp): the compound length
    %% is skipped, never read; each integer length may be any long form.
    {ok, Rest2} = skip_der_compound_length(Rest),
    %% Read R integer
    case Rest2 of
        <<16#02, Rest3/binary>> ->
            {ok, RLen, Rest4} = read_der_int_length(Rest3),
            case Rest4 of
                <<RBytes:RLen/binary, Rest5/binary>> ->
                    %% Read S integer
                    case Rest5 of
                        <<16#02, Rest6/binary>> ->
                            {ok, SLen, Rest7} = read_der_int_length(Rest6),
                            case Rest7 of
                                <<SBytes:SLen/binary, _/binary>> ->
                                    R = lax_int_to_unsigned(RBytes),
                                    S = lax_int_to_unsigned(SBytes),
                                    case R =:= <<>> orelse S =:= <<>> of
                                        true -> {error, zero_rs};
                                        false -> {ok, {R, S}}
                                    end;
                                _ ->
                                    {error, s_truncated}
                            end;
                        _ ->
                            {error, missing_s_tag}
                    end;
                _ ->
                    {error, r_truncated}
            end;
        _ ->
            {error, missing_r_tag}
    end;
decode_der_lax_impl(_) ->
    {error, missing_sequence_tag}.

%% Compound (sequence) length. Core: a byte with the 0x80 bit set means
%% "skip the next (byte - 0x80) bytes", which must be present; the value is
%% never used. Any badmatch here is caught by decode_der_lax/1.
skip_der_compound_length(<<Len, Rest/binary>>) when Len < 16#80 ->
    {ok, Rest};
skip_der_compound_length(<<Len, Rest/binary>>) ->
    K = Len - 16#80,
    <<_:K/binary, Rest2/binary>> = Rest,
    {ok, Rest2}.

%% Integer (R or S) length. Core: short form is the length itself; long
%% form 0x80+K takes the next K bytes (which must be present), drops their
%% leading zero bytes, and fails if 4 or more bytes are left, otherwise
%% reads them big-endian. So 0x83 00 00 20 is a 32-byte length, and 0x80
%% is a zero length.
read_der_int_length(<<Len, Rest/binary>>) when Len < 16#80 ->
    {ok, Len, Rest};
read_der_int_length(<<Len, Rest/binary>>) ->
    K = Len - 16#80,
    <<LenBytes:K/binary, Rest2/binary>> = Rest,
    case strip_all_leading_zeros(LenBytes) of
        <<>> -> {ok, 0, Rest2};
        Sig when byte_size(Sig) < 4 -> {ok, binary:decode_unsigned(Sig, big), Rest2}
    end.

strip_all_leading_zeros(<<0, Rest/binary>>) -> strip_all_leading_zeros(Rest);
strip_all_leading_zeros(Bin) -> Bin.

%% Convert a lax DER integer (possibly with padding/negative) to unsigned binary.
%% Strips leading zero bytes but preserves at least 1 byte if non-zero.
lax_int_to_unsigned(<<>>) -> <<>>;
lax_int_to_unsigned(Bytes) ->
    %% Strip all leading zero bytes
    Stripped = strip_leading_zeros(Bytes),
    case Stripped of
        <<>> ->
            %% All zeros
            <<>>;
        <<B, _/binary>> when B >= 16#80 ->
            %% If the value bytes had high bit set, the leading zero was the sign byte.
            %% For secp256k1 R/S, we just want the magnitude (unsigned).
            Stripped;
        _ ->
            Stripped
    end.

strip_leading_zeros(<<0, Rest/binary>>) when byte_size(Rest) > 0 ->
    strip_leading_zeros(Rest);
strip_leading_zeros(Bin) ->
    Bin.

%%% -------------------------------------------------------------------
%%% Internal helpers
%%% -------------------------------------------------------------------

%% Validate a DER-encoded integer:
%%  - must not be empty
%%  - first byte high bit set means negative → invalid for sigs
%%  - leading 0x00 only allowed when next byte has high bit set
validate_der_int(<<>>) ->
    false;
validate_der_int(<<B, _/binary>>) when B >= 16#80 ->
    false;  %% negative value
validate_der_int(<<0, B, _/binary>>) when B < 16#80 ->
    false;  %% unnecessary leading zero
validate_der_int(_) ->
    true.

%% Strip the DER sign byte (leading 0x00) if present
strip_sign_byte(<<0, Rest/binary>>) when byte_size(Rest) > 0 -> Rest;
strip_sign_byte(Bin) -> Bin.

%% Encode a positive integer as a *canonical* DER integer element:
%% strip any leading zero bytes to the minimal magnitude, then prepend a
%% single 0x00 iff the high bit is set.  The strip is load-bearing for
%% consensus: normalize_s/1 returns a fixed-width (byte_size(S)) encoding of
%% N - S, which carries leading zero byte(s) when the high-S value S is near
%% the curve order N.  Without stripping, encode_der_int would emit a
%% non-canonical DER integer (unnecessary leading 0x00), and the verify NIF's
%% strict secp256k1_ecdsa_signature_parse_der rejects it -> a valid high-S
%% signature is false-rejected (Bitcoin Core's CPubKey::Verify normalizes S
%% and re-serializes canonically regardless of the LOW_S policy flag).
encode_der_int(Bin0) ->
    Bin = strip_leading_zeros(Bin0),
    Padded = case Bin of
        <<B, _/binary>> when B >= 16#80 -> <<0, Bin/binary>>;
        _ -> Bin
    end,
    <<16#02, (byte_size(Padded)):8, Padded/binary>>.

%%% -------------------------------------------------------------------
%%% SipHash-2-4 (for BIP152 compact blocks)
%%%
%%% Based on the reference implementation from:
%%% https://github.com/veorq/SipHash
%%% SipHash-2-4 with 128-bit key and 64-bit output.
%%% -------------------------------------------------------------------

%% SipHash initialization constants
-define(SIP_C0, 16#736f6d6570736575).
-define(SIP_C1, 16#646f72616e646f6d).
-define(SIP_C2, 16#6c7967656e657261).
-define(SIP_C3, 16#7465646279746573).

%% @doc Compute SipHash-2-4 of arbitrary binary data with 128-bit key.
%% K0, K1 are the two 64-bit key halves (little-endian from the key).
-spec siphash(K0 :: non_neg_integer(), K1 :: non_neg_integer(),
              Data :: binary()) -> non_neg_integer().
siphash(K0, K1, Data) ->
    %% Initialize state
    V0 = ?SIP_C0 bxor K0,
    V1 = ?SIP_C1 bxor K1,
    V2 = ?SIP_C2 bxor K0,
    V3 = ?SIP_C3 bxor K1,
    %% Process full 8-byte blocks
    {V0a, V1a, V2a, V3a} = siphash_blocks(V0, V1, V2, V3, Data),
    %% Finalize with remaining bytes + length
    Len = byte_size(Data),
    siphash_finalize(V0a, V1a, V2a, V3a, Data, Len).

%% @doc SipHash-2-4 optimized for a 32-byte input (uint256).
%% This is the hot path for BIP152 short txid computation.
-spec siphash_uint256(K0 :: non_neg_integer(), K1 :: non_neg_integer(),
                      Data32 :: binary()) -> non_neg_integer().
siphash_uint256(K0, K1, Data32)
  when is_integer(K0), K0 >= 0, K0 =< 16#ffffffffffffffff,
       is_integer(K1), K1 >= 0, K1 =< 16#ffffffffffffffff,
       is_binary(Data32), byte_size(Data32) =:= 32 ->
    case persistent_term:get(?NIF_LOADED, false) of
        true -> siphash_uint256_nif(K0, K1, Data32);
        false -> siphash_uint256_erl(K0, K1, Data32)
    end;
siphash_uint256(K0, K1, Data32) ->
    siphash_uint256_erl(K0, K1, Data32).

siphash_uint256_erl(K0, K1, <<D0:64/little, D1:64/little,
                              D2:64/little, D3:64/little>>) ->
    %% Initialize state
    V0 = ?SIP_C0 bxor K0,
    V1 = ?SIP_C1 bxor K1,
    V2 = ?SIP_C2 bxor K0,
    V3 = ?SIP_C3 bxor K1,

    %% Process D0
    V3a = V3 bxor D0,
    {V0b, V1b, V2b, V3b} = sipround(sipround({V0, V1, V2, V3a})),
    V0c = V0b bxor D0,

    %% Process D1
    V3c = V3b bxor D1,
    {V0d, V1d, V2d, V3d} = sipround(sipround({V0c, V1b, V2b, V3c})),
    V0e = V0d bxor D1,

    %% Process D2
    V3e = V3d bxor D2,
    {V0f, V1f, V2f, V3f} = sipround(sipround({V0e, V1d, V2d, V3e})),
    V0g = V0f bxor D2,

    %% Process D3
    V3g = V3f bxor D3,
    {V0h, V1h, V2h, V3h} = sipround(sipround({V0g, V1f, V2f, V3g})),
    V0i = V0h bxor D3,

    %% Final block: length byte (32 = 0x20) in high byte position
    %% For 32 bytes: B = 32 << 56 = 0x2000000000000000
    B = 32 bsl 56,
    V3i = V3h bxor B,
    {V0j, V1j, V2j, V3j} = sipround(sipround({V0i, V1h, V2h, V3i})),
    V0k = V0j bxor B,

    %% Finalization: 4 rounds
    V2k = V2j bxor 16#ff,
    {V0l, V1l, V2l, V3l} = sipround(sipround(sipround(sipround(
        {V0k, V1j, V2k, V3j})))),
    (V0l bxor V1l bxor V2l bxor V3l) band 16#ffffffffffffffff;
siphash_uint256_erl(K0, K1, Data) when byte_size(Data) =:= 32 ->
    %% Fallback for non-aligned data
    siphash(K0, K1, Data).

%% Process full 8-byte blocks
siphash_blocks(V0, V1, V2, V3, <<M:64/little, Rest/binary>>) ->
    V3a = V3 bxor M,
    {V0b, V1b, V2b, V3b} = sipround(sipround({V0, V1, V2, V3a})),
    V0c = V0b bxor M,
    siphash_blocks(V0c, V1b, V2b, V3b, Rest);
siphash_blocks(V0, V1, V2, V3, _Remainder) ->
    {V0, V1, V2, V3}.

%% Finalize: pack remaining bytes with length in high byte
siphash_finalize(V0, V1, V2, V3, Data, Len) ->
    Offset = (Len div 8) * 8,
    Remaining = binary:part(Data, Offset, Len - Offset),
    B = pack_remaining(Remaining, Len),
    V3a = V3 bxor B,
    {V0b, V1b, V2b, V3b} = sipround(sipround({V0, V1, V2, V3a})),
    V0c = V0b bxor B,
    %% Finalization: XOR 0xff into v2, then 4 rounds
    V2c = V2b bxor 16#ff,
    {V0d, V1d, V2d, V3d} = sipround(sipround(sipround(sipround(
        {V0c, V1b, V2c, V3b})))),
    (V0d bxor V1d bxor V2d bxor V3d) band 16#ffffffffffffffff.

%% Pack remaining bytes (0-7) with length in high byte
pack_remaining(<<>>, Len) ->
    Len bsl 56;
pack_remaining(<<B0>>, Len) ->
    (Len bsl 56) bor B0;
pack_remaining(<<B0, B1>>, Len) ->
    (Len bsl 56) bor (B1 bsl 8) bor B0;
pack_remaining(<<B0, B1, B2>>, Len) ->
    (Len bsl 56) bor (B2 bsl 16) bor (B1 bsl 8) bor B0;
pack_remaining(<<B0, B1, B2, B3>>, Len) ->
    (Len bsl 56) bor (B3 bsl 24) bor (B2 bsl 16) bor (B1 bsl 8) bor B0;
pack_remaining(<<B0, B1, B2, B3, B4>>, Len) ->
    (Len bsl 56) bor (B4 bsl 32) bor (B3 bsl 24) bor (B2 bsl 16) bor
        (B1 bsl 8) bor B0;
pack_remaining(<<B0, B1, B2, B3, B4, B5>>, Len) ->
    (Len bsl 56) bor (B5 bsl 40) bor (B4 bsl 32) bor (B3 bsl 24) bor
        (B2 bsl 16) bor (B1 bsl 8) bor B0;
pack_remaining(<<B0, B1, B2, B3, B4, B5, B6>>, Len) ->
    (Len bsl 56) bor (B6 bsl 48) bor (B5 bsl 40) bor (B4 bsl 32) bor
        (B3 bsl 24) bor (B2 bsl 16) bor (B1 bsl 8) bor B0.

%% SipHash round function
sipround({V0, V1, V2, V3}) ->
    V0a = (V0 + V1) band 16#ffffffffffffffff,
    V1a = rotl64(V1, 13),
    V1b = V1a bxor V0a,
    V0b = rotl64(V0a, 32),
    V2a = (V2 + V3) band 16#ffffffffffffffff,
    V3a = rotl64(V3, 16),
    V3b = V3a bxor V2a,
    V0c = (V0b + V3b) band 16#ffffffffffffffff,
    V3c = rotl64(V3b, 21),
    V3d = V3c bxor V0c,
    V2b = (V2a + V1b) band 16#ffffffffffffffff,
    V1c = rotl64(V1b, 17),
    V1d = V1c bxor V2b,
    V2c = rotl64(V2b, 32),
    {V0c, V1d, V2c, V3d}.

%% 64-bit left rotate
rotl64(X, N) ->
    ((X bsl N) bor (X bsr (64 - N))) band 16#ffffffffffffffff.
