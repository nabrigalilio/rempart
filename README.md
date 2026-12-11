# Rempart2 — `Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384`

**Auteurs :** Nabri Galilio (<nabrigalilio@gmail.com>), [Amine Raji](https://aminrj.com/about/)

Handshake UDP en 2 messages, authentifié par une PSK propre à chaque client, avec un seul
ML-KEM-1024 éphémère comme opération asymétrique. ChaCha20-Poly1305, SHA-384, HKDF
(labels TLS 1.3).

- **Une PSK par client**, dérivée côté serveur de `MasterKey`, `ServerID`, `ClientID` et d'un compteur de génération `KeyGen` (révocation individuelle sans changer `MasterKey`, liaison de contexte RFC 9257 / 9258) : le serveur ne stocke aucune PSK.
- **Protocole indépendant du matériel** : le protocole ne suppose qu'une PSK de 256 bits par paire ; dans l'implémentation, `sender` calcule le `ClientID` au démarrage à partir de la clé d'endossement (EK) du TPM 2.0 ou de `/etc/machine-id` (durcissement optionnel).
- **Anti-rejeu en mémoire** : horodatage croissant par client et fenêtre de ±30 s (vérifiée avant `ML-KEM.Encaps`) ; aucun fichier d'état.
- **Bornes AEAD CFRG** : renouvellement après 120 s ou $2^{36}$ messages, rejet après 180 s, $2^{37}$ messages ou $2^{24}$ échecs de déchiffrement (`draft-irtf-cfrg-aead-limits-13`).
- **Ping automatique et renouvellement de session** réglables, avec affichage coloré des
  valeurs éphémères de chaque session (empreintes, jamais les secrets).

Dépendances : leancrypto (`third_party/leancrypto` ou `/usr/local`) ; tpm2-tss (optionnel,
détecté par `pkg-config` ; `make TPM=0` construit sans).

## Démarrage rapide (client et serveur sur le même PC)

```sh
make && make test

mkdir -p run && cd run && umask 077

# Serveur : MasterKey
printf '[Interface]\nListenPort = 51830\nMasterKey  = %s\n' "$(../bin/rempart3-keygen master)" > server.conf

# Client : ClientID de la machine -> [Peer] dans server.conf -> PSK -> client.conf
../bin/rempart3-keygen client server.conf "$(../bin/rempart3-enroll id)" alice \
  | ../bin/rempart3-enroll import client.conf 127.0.0.1:51830

../bin/server -c server.conf              # terminal 1
../bin/sender -c client.conf -r 10        # terminal 2 : ping chaque seconde, nouvelle session toutes les 10 s
```

Le ClientID tiré du TPM demande l'accès à `/dev/tpmrm0` (root ou groupe `tss`) : lancer alors
`rempart3-enroll id` et `sender` avec `sudo`. Sans cet accès, le ClientID vient de
`/etc/machine-id` (message affiché).

Entre deux machines : le client envoie son ClientID (public) à l'administrateur, qui lance
`rempart3-keygen client` et lui transmet la PSK par un canal sûr ; le client lance
`rempart3-enroll import`.

## Fichiers de configuration (mode 0600 obligatoire)

```ini
# server.conf                      # client.conf
[Interface]                        [Interface]
ListenPort = 51830                 PresharedKey = <64 hex>   # ou MasterKey = <64 hex> (essais)
MasterKey  = <64 hex>              [Peer]
ServerID   = <32 hex>  # optionnel Endpoint = 127.0.0.1:51830
[Peer]
Name     = alice
ClientID = <32 hex>
KeyGen   = 1           # incrémenté par `rempart3-keygen rotate` (révocation individuelle)
```

Avec `MasterKey` dans `client.conf`, la PSK est recalculée au démarrage à partir du ClientID ;
le client détient alors le secret de tout le serveur : réservé aux essais.

## Tailles

| Message | Logique | Sur le réseau |
|---|---|---|
| M1 | 1 621 o | 841 + 840 o |
| M2 | 1 609 o | 835 + 834 o |
| Cookie Reply | 53 o | 53 o |
| Keepalive | — | 29 o |

Spécification de M1/M2, identités, configuration et organisation du code :
`docs/REMPART3_HANDSHAKE.md`.

## Vérification formelle

`formal/rempart3.spthy` modélise M1 / M2 et la confirmation de clé (premier paquet)
dans le modèle symbolique (Tamarin), adversaire Dolev-Yao pouvant révéler la PSK d'un
client, la MasterKey d'un serveur, la valeur `t` d'un M1, ou casser ML-KEM.

```bash
formal/prove.sh                                                            # tous les lemmes, un par un (~10 min)
tamarin-prover --prove=secrecy_client formal/rempart3.spthy +RTS -M6G -RTS # un seul lemme
```

Résultat (Tamarin 1.12.0, Maude 3.5.1) : 16 lemmes sur 16 vérifiés dans `formal/rempart3.spthy` (incluant liaison du KEM `mal_ct`/`twin` au sens de Cremers et al. CCS 2024 et Schmieg 2024, rejeu après redémarrage et attaques KCI attendues) + 3 propriétés d'équivalence observationnelle dans `formal/rempart3_privacy.spthy` (`ANON` et `CLOCK` vérifiés, `LINK` falsifié comme documenté).
Un seul `tamarin-prover --prove` sur toute la théorie dépasse 7 Go : `prove.sh` lance un
processus par lemme (pic ~5 Go, `secrecy_client` le plus long : ~4 min).

| Lemme | Propriété |
|---|---|
| `executable` | une session honnête aboutit des deux côtés |
| `m1_authentication` | le serveur n'accepte un M1 que s'il vient du client, sauf PSK / MasterKey révélée avant |
| `leaked_t_useless` | un `t` révélé n'authentifie aucun autre M1 |
| `auth_client_injective`, `auth_server_injective` | accord injectif sur les clés de session (authentification mutuelle, pas de rejeu) |
| `master_secret`, `psk_secret`, `dk_secret`, `ss_secret` | lemmes auxiliaires `[reuse]` |
| `replay_after_restart_possible`, `replay_single_session` | un M1 rejoué après redémarrage ne produit aucune session confirmée |
| `kci_attack_on_client`, `kci_attack_on_server` | attaques KCI (inhérentes au PSK symétrique, vérifiées comme traces existantes) |
| `secrecy_client`, `secrecy_server` | clés de session secrètes si PSK / MasterKey non révélées avant la session, ou si ML-KEM tient (confidentialité persistante) |
| `secrecy_kem_broken_psk_safe` | ML-KEM cassé : clés secrètes tant que PSK et MasterKey ne fuient pas |

Limites : fragmentation, cookies / MAC2, limitation de débit et fenêtre anti-rejeu de 30 s non
modélisés ; horodatage modélisé en clair dans `rempart3.spthy` (masquage prouvé séparément
dans `rempart3_privacy.spthy`) ; preuve symbolique portant sur le modèle, pas sur le code C.

## Arborescence

```
Rempart/
├── Makefile, compile_flags.txt
├── apps/            server.c, sender.c, keygen.c, enroll.c
├── src/
│   ├── config/      server.conf / client.conf, dérivation des PSK, fichier PSK de test
│   ├── core/        détenteur de PSK, pairs, sessions, ClientID (TPM / machine-id)
│   ├── crypto/      primitives (ML-KEM-1024, ChaCha20-Poly1305, SHA-384, HKDF)
│   ├── network/     sockets UDP
│   ├── protocol/    handshake, cookie, fragmentation, transport, format filaire
│   └── util/        utilitaires, affichage des sessions
├── tests/           test_handshake.c, test_udp.sh
├── formal/          rempart3.spthy (modèle Tamarin du handshake Rempart2), prove.sh
├── docs/
│   ├── REMPART3_HANDSHAKE.md       spécification de l'implémentation (Rempart2)
│   ├── REMPART_V3_SPECIFICATION.md projet de conception, non implémenté
│   └── pdf/         Rempart_Protocole.tex / .pdf (version précédente)
├── refs/            articles, RFC, normes NIST (voir refs/README.md), travaux de Said Toumi
├── third_party/     leancrypto
├── run/             (ignoré par git) configurations locales d'essai
├── build/           (généré) objets, librempart3.a
└── bin/             (généré) server, sender, rempart3-keygen, rempart3-enroll, test_handshake
```
