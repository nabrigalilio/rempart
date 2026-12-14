# Rempart2 — `Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384`

*[Version française](README.fr.md)*

**Authors:** Nabri Galilio (<nabrigalilio@gmail.com>), [Amine Raji](https://aminrj.com/about/)

Two-message UDP handshake, authenticated by a per-client pre-shared key (PSK), with a single
ephemeral ML-KEM-1024 as the only asymmetric operation. ChaCha20-Poly1305, SHA-384, HKDF
(TLS 1.3 labels). Paper: forthcoming on the IACR Cryptology ePrint Archive.

- **One PSK per client**, derived on the server from `MasterKey`, `ServerID`, `ClientID` and a generation counter `KeyGen` (individual revocation without changing `MasterKey`, context binding per RFC 9257 / 9258): the server stores no PSK.
- **Hardware-independent protocol**: the protocol only assumes a 256-bit PSK per pair; in the implementation, `sender` computes the `ClientID` at start-up from the TPM 2.0 endorsement key (EK) or from `/etc/machine-id` (optional hardening).
- **In-memory anti-replay**: increasing per-client timestamp and a ±30 s window (checked before `ML-KEM.Encaps`); no state file.
- **CFRG AEAD limits**: rekey after 120 s or $2^{36}$ messages, reject after 180 s, $2^{37}$ messages or $2^{24}$ decryption failures (`draft-irtf-cfrg-aead-limits-13`).
- **Automatic ping and session renewal**, configurable, with a coloured display of each session's ephemeral values (fingerprints, never secrets).

## Dependencies

- [leancrypto](https://github.com/smuellerDD/leancrypto) 1.9.1 (tested), installed in
  `third_party/leancrypto` (preferred if present) or `/usr/local`:
  ```sh
  git clone --branch v1.9.1 https://github.com/smuellerDD/leancrypto && cd leancrypto
  meson setup build --prefix="$PWD/../Rempart/third_party/leancrypto" --buildtype=release
  meson compile -C build && meson install -C build
  ```
- tpm2-tss (optional, detected with `pkg-config`; `make TPM=0` builds without it).
- OpenSSL 3 only for `make bench` (comparison with TLS 1.3 / DTLS 1.2).

## Quick start (client and server on the same machine)

```sh
make && make test

mkdir -p run && cd run && umask 077

# Server: MasterKey
printf '[Interface]\nListenPort = 51830\nMasterKey  = %s\n' "$(../bin/rempart2-keygen master)" > server.conf

# Client: machine ClientID -> [Peer] in server.conf -> PSK -> client.conf
../bin/rempart2-keygen client server.conf "$(../bin/rempart2-enroll id)" alice \
  | ../bin/rempart2-enroll import client.conf 127.0.0.1:51830

../bin/server -c server.conf              # terminal 1
../bin/sender -c client.conf -r 10        # terminal 2: ping every second, new session every 10 s
```

A TPM-derived ClientID needs access to `/dev/tpmrm0` (root or group `tss`): run
`rempart2-enroll id` and `sender` with `sudo` in that case. Without this access, the ClientID
comes from `/etc/machine-id` (a message is shown).

Between two machines: the client sends its ClientID (public) to the administrator, who runs
`rempart2-keygen client` and sends the PSK back over a secure channel; the client runs
`rempart2-enroll import`.

## Configuration files (mode 0600 required)

```ini
# server.conf                      # client.conf
[Interface]                        [Interface]
ListenPort = 51830                 PresharedKey = <64 hex>   # or MasterKey = <64 hex> (testing)
MasterKey  = <64 hex>              [Peer]
ServerID   = <32 hex>  # optional  Endpoint = 127.0.0.1:51830
[Peer]
Name     = alice
ClientID = <32 hex>
KeyGen   = 1           # incremented by `rempart2-keygen rotate` (individual revocation)
```

With `MasterKey` in `client.conf`, the PSK is recomputed at start-up from the ClientID; the
client then holds the secret of the whole server: for testing only.

## Sizes

| Message | Logical | On the wire |
|---|---|---|
| M1 | 1 621 B | 841 + 840 B |
| M2 | 1 609 B | 835 + 834 B |
| Cookie Reply | 53 B | 53 B |
| Keepalive | — | 29 B |

## Tests

```sh
make test     # 80 unit tests + 20 UDP loopback tests
make kat      # deterministic KAT vectors, Welch t-test constant-time checks, UDP latency
make bench    # comparison with WireGuard, TLS 1.3 psk_dhe_ke and DTLS 1.2 (OpenSSL 3)
```

## Formal verification

`formal/rempart2.spthy` models M1 / M2 and key confirmation (first packet) in the symbolic
model (Tamarin), with a Dolev-Yao adversary that can reveal a client's PSK, a server's
MasterKey, the value `t` of an M1, or break ML-KEM.

```bash
formal/prove.sh                                                            # every lemma, one at a time (~20 min)
tamarin-prover --prove=secrecy_client formal/rempart2.spthy +RTS -M6G -RTS # a single lemma
```

Result (Tamarin 1.12.0, Maude 3.5.1): 16 of 16 lemmas verified in `formal/rempart2.spthy`
(including ML-KEM binding via `mal_ct`/`twin` following Cremers et al. CCS 2024 and Schmieg
2024, replay after restart and expected KCI attacks) + 3 observational-equivalence properties
in `formal/rempart2_privacy.spthy` (`ANON` and `CLOCK` verified, `LINK` falsified as documented).
A single `tamarin-prover --prove` over the whole theory needs more than 7 GB: `prove.sh` runs
one process per lemma (peak ~5 GB).

| Lemma | Property |
|---|---|
| `executable` | an honest session completes on both sides |
| `m1_authentication` | the server accepts an M1 only if it comes from the client, unless the PSK / MasterKey was revealed before |
| `leaked_t_useless` | a revealed `t` authenticates no other M1 |
| `auth_client_injective`, `auth_server_injective` | injective agreement on session keys (mutual authentication, no replay) |
| `master_secret`, `psk_secret`, `dk_secret`, `ss_secret` | auxiliary `[reuse]` lemmas |
| `replay_after_restart_possible`, `replay_single_session` | an M1 replayed after a restart yields no confirmed session |
| `kci_attack_on_client`, `kci_attack_on_server` | KCI attacks (inherent to symmetric PSKs, verified as existing traces) |
| `secrecy_client`, `secrecy_server` | session keys secret if PSK / MasterKey not revealed before the session, or if ML-KEM holds (forward secrecy) |
| `secrecy_kem_broken_psk_safe` | ML-KEM broken: keys secret as long as PSK and MasterKey do not leak |

Limits: fragmentation, cookies / MAC2, rate limiting and the 30 s anti-replay window are not
modelled; the timestamp is modelled in clear in `rempart2.spthy` (hiding proven separately in
`rempart2_privacy.spthy`); the symbolic proof covers the model, not the C code.

## Repository layout

```
Rempart/
├── Makefile, compile_flags.txt
├── apps/            server.c, sender.c, keygen.c, enroll.c
├── src/
│   ├── config/      server.conf / client.conf, PSK derivation, test PSK file
│   ├── core/        PSK holder, peers, sessions, ClientID (TPM / machine-id)
│   ├── crypto/      primitives (ML-KEM-1024, ChaCha20-Poly1305, SHA-384, HKDF)
│   ├── network/     UDP sockets
│   ├── protocol/    handshake, cookie, fragmentation, transport, wire format
│   └── util/        utilities, session display
├── tests/           test_handshake.c, test_udp.sh, test_kat_ct.c, bench_protocols.c
├── formal/          rempart2.spthy, rempart2_privacy.spthy (Tamarin models), prove.sh
├── third_party/     (git-ignored) locally installed leancrypto
├── run/             (git-ignored) local test configurations
├── build/           (generated) objects, librempart2.a
└── bin/             (generated) server, sender, rempart2-keygen, rempart2-enroll, test_handshake
```

## Citation

See [`CITATION.cff`](CITATION.cff).

## License

Apache License 2.0 (`LICENSE`, `NOTICE`). © 2026 Nabri Galilio and Amine Raji.
