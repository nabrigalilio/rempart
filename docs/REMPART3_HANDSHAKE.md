# Rempart2 — Spécification du handshake M1 / M2 et de l'implémentation

**Identifiant de protocole :** `Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384` (prologue `Rempart v2`)
**Révision :** 2 (2026-12-09), conforme au code de ce dépôt (`src/`, `apps/`).
**Terminologie normative :** DOIT, NE DOIT PAS, RECOMMANDÉ, PEUT (RFC 2119).

---

## 1. Principes

1.1. L'authentification mutuelle repose exclusivement sur une clé pré-partagée (PSK) de 256 bits **propre à chaque client**. Le serveur ne stocke aucune PSK : il dérive celle de chaque client de sa `MasterKey` et du ClientID du client (§8).

1.2. La seule opération asymétrique est un échange ML-KEM-1024 éphémère par handshake : KeyGen et Decaps chez l'initiateur (I, le client), Encaps chez le répondeur (R, le serveur). Aucune clé asymétrique n'est stockée.

1.3. Aucun algorithme n'est négocié. Le nom du protocole est haché dans l'état initial ; toute modification d'algorithme impose un nouveau nom.

1.4. L'échange comporte deux messages (1 aller-retour). L'initiateur confirme ses clés par son premier paquet de transport, comme dans WireGuard.

1.5. Chaque M1 est authentifié par $t = \mathrm{HMAC}(psk, \texttt{"rp2 m1 auth"} \parallel h_2 \parallel ts)$, recalculé à chaque handshake et lié à $idx_I$, $ek_e$ et $ts$ : une valeur $t$ divulguée n'authentifie aucun autre M1. Le calcul passe par un « détenteur de PSK » (`qn_auth`), aujourd'hui logiciel des deux côtés.

1.6. L'anti-rejeu de M1 est un horodatage strictement croissant par client, gardé **en mémoire seulement**, complété par une fenêtre de fraîcheur de ±30 s (§4.4). Aucun fichier d'état.

## 2. Algorithmes

Tableau 1 : primitives.

| Rôle | Algorithme | Référence | Tailles (octets) |
|---|---|---|---|
| KEM éphémère | ML-KEM-1024 | FIPS 203 | $ek$ 1 568, $dk$ 3 168, $ct$ 1 568, $ss$ 32 |
| Hachage, transcript | SHA-384 | FIPS 180-4 | 48 |
| KDF | HKDF-SHA384 | RFC 5869 | PRK 48 |
| MAC | HMAC-SHA384 (tronqué à 16 pour MAC1/MAC2) | RFC 2104 | 48 / 16 |
| AEAD | ChaCha20-Poly1305 | RFC 8439 | clé 32, nonce 12, tag 16 |
| Aléa | DRBG leancrypto (`lc_seeded_rng`) | SP 800-90A | — |

ChaCha20-Poly1305 n'appartient pas à CNSA 2.0 (qui impose AES-256) ; il est admis par l'ANSSI et le BSI. Le profil ML-KEM seul (sans composante classique) est conforme à CNSA 2.0 et non conforme à la doctrine d'hybridation de l'ANSSI.

## 3. Notation et dérivations

- $\mathcal{H}(x)$ : SHA-384 ; $\parallel$ : concaténation ; $\mathrm{le}_n$ / $\mathrm{be}_n$ : entier sur $n$ octets.
- $\mathrm{MixHash}(x) : h \leftarrow \mathcal{H}(h \parallel x)$.
- $\mathrm{Extract}(s, x) = \mathrm{HMAC}_{\mathrm{SHA384}}(s, x)$ (HKDF-Extract, sel $s$).
- $\mathrm{ExpandLabel}(S, \ell, c, L) = \text{HKDF-Expand}(S, \mathit{info}, L)$, avec

$$\mathit{info} = \mathrm{be}_2(L) \parallel \mathrm{u8}(4 + |\ell|) \parallel \texttt{"rp2 "} \parallel \ell \parallel \mathrm{u8}(|c|) \parallel c$$

  (format `HkdfLabel` de RFC 8446 §7.1, préfixe `"rp2 "`). Implémentation : `qn_expand_label()`, `src/crypto/qn_crypto.c`. Notée EL dans les figures.

### 3.1. Précalcul par pair

Calculé une fois au démarrage (`qn_peer_keys_derive()`, `src/core/qn_peer.c`). La PSK reste dans le détenteur (`struct qn_auth`), car $t$ est recalculé à chaque M1 ; toutes les autres valeurs en sont dérivées ici.

Tableau 2 : valeurs dérivées de la PSK.

| Valeur | Définition | Taille |
|---|---|---|
| $ck_0$ | $\mathcal{H}(\texttt{"Rempart2\_NNpsk0\_MLKEM1024\_ChaChaPoly\_SHA384"})$ | 48 |
| $h_0$ | $\mathcal{H}(ck_0 \parallel \texttt{"Rempart v2"})$ | 48 |
| $ck_s$ | $\mathrm{HMAC}(psk, ck_0)$ (calculé par le détenteur) | 48 |
| $pid$ | $\mathrm{ExpandLabel}(ck_s, \texttt{"pid"}, \varnothing, 8)$ | 8 |
| $K_{mac1,I}$ | $\mathrm{ExpandLabel}(ck_s, \texttt{"mac1 i"}, \varnothing, 32)$ | 32 |
| $K_{mac1,R}$ | $\mathrm{ExpandLabel}(ck_s, \texttt{"mac1 r"}, \varnothing, 32)$ | 32 |
| $K_{cookie}$ | $\mathrm{ExpandLabel}(ck_s, \texttt{"cookie"}, \varnothing, 32)$ | 32 |
| $h_p$ | $\mathcal{H}(h_0 \parallel pid)$ | 48 |

$ck_s$ et les clés dérivées ne servent qu'à filtrer le trafic (MAC1, cookie, masque de l'horodatage) ; l'authentification vient de $t$ (§4.1, étape 6).

## 4. Message M1 (I → R)

### 4.1. Construction

Implémentation : `qn_hs_create_m1()`, `src/protocol/qn_handshake.c`.

Tableau 3 : étapes de construction de M1.

| # | Opération | Algorithme | Sortie |
|---|---|---|---|
| 1 | $idx_I \leftarrow$ aléa | DRBG | 4 o |
| 2 | $(ek_e, dk_e) \leftarrow \mathrm{KeyGen}()$ | ML-KEM-1024 | 1 568 o / 3 168 o |
| 3 | $h \leftarrow h_p$ | — | 48 o |
| 4 | $\mathrm{MixHash}(\mathrm{le}_4(idx_I))$ | SHA-384 | $h$ |
| 5 | $\mathrm{MixHash}(ek_e)$ ; on note $h_2 = h$ | SHA-384 | $h_2$ |
| 6 | $ts \leftarrow \mathrm{le}_8(\text{horloge temps réel, ns})$ ; $t \leftarrow \mathrm{HMAC}(psk, \texttt{"rp2 m1 auth"} \parallel h_2 \parallel ts)$ ; $ck_1 \leftarrow \mathrm{Extract}(ck_s, t)$ | HMAC-SHA384 (détenteur), HKDF-Extract | 48 o |
| 7 | $ts_{enc} \leftarrow ts \oplus \mathrm{ExpandLabel}(ck_s, \texttt{"m1 ts"}, h_2, 8)$ ; $\mathrm{MixHash}(ts_{enc})$, on note $h_3 = h$ | HKDF-Expand, SHA-384 | 8 o |
| 8 | $k_{auth} \leftarrow \mathrm{ExpandLabel}(ck_1, \texttt{"m1 auth"}, h_3, 32)$ ; $tag \leftarrow \mathrm{HMAC}(k_{auth}, h_3)[0..32)$ ; $\mathrm{MixHash}(tag)$ | HMAC-SHA384 | 32 o |
| 9 | Effacement de $k_{auth}$, $ts$, $t$ | `lc_memset_secure` | — |

État conservé par I jusqu'à M2 (`struct qn_hs_initiator`) : $idx_I$, $dk_e$, $ck_1$, $h$, instant d'émission. Chaque retransmission régénère $ek_e$ et $ts$.

Le masque de l'étape 7 cache l'horloge de I aux observateurs ; l'authenticité de $ts$ vient de $tag$, qui dépend de $t$ et donc de $ts$. L'usage de HMAC-SHA384 (256 bits, *key-committing*, style TLS 1.3 `Finished`) remplace un AEAD sur texte clair vide.

### 4.2. Format

Tableau 4 : M1 logique (1 621 octets).

| Offset | Taille | Champ | Contenu |
|---|---|---|---|
| 0 | 1 | `type` | `0x01` |
| 1 | 4 | `idx_I` | $\mathrm{le}_4$ |
| 5 | 8 | `pid` | identifiant du client (dérivé de sa PSK) |
| 13 | 1 568 | `ek_e` | clé d'encapsulation ML-KEM-1024 éphémère |
| 1 581 | 8 | `ts_enc` | horodatage masqué |
| 1 589 | 32 | `tag` | HMAC-SHA384 tronqué à 32 o (authentification de M1) |

### 4.3. Vérification par R

Implémentation : `handle_fragment()` (`apps/server.c`) puis `qn_hs_consume_m1_fresh()`.

Tableau 5 : ordre des contrôles sur M1.

| # | Contrôle | Coût | En cas d'échec |
|---|---|---|---|
| 1 | Format du fragment, `pid` connu | lecture | rejet silencieux |
| 2 | MAC1 avec $K_{mac1,I}$, temps constant | 1 HMAC | rejet silencieux |
| 3 | Sous charge : MAC2 avec le cookie de l'adresse source | 1 HMAC | Cookie Reply (fragment 0) |
| 4 | Réassemblage (un emplacement par pair, expiration 5 s) | copie | rejet |
| 5 | Dernier M1 complet du pair il y a au moins 1/50 s | comparaison | rejet (limite de débit WireGuard) |
| 6 | `pid` du message = `pid` du pair | lecture | rejet |
| 7 | Contrôle de module de $ek_e$ (FIPS 203 §7.2) | 768 comparaisons | rejet |
| 8 | Recalcul de $h_2$, démasquage de $ts$, calcul de $t$ et $ck_1$, vérification temps constant de $tag$ | 3 HMAC, SHA-384 | rejet (`authentication failed`) |
| 9 | $ts > \max(ts_{dernier},\ t_R - 30\,\mathrm{s})$ et $ts \le t_R + 30\,\mathrm{s}$ | comparaisons | rejet (`replayed/stale` ou `QN_HS_ERR_CLOCK`) |
| 10 | Construction de M2 (§5) | Encaps | rejet |

Aucune opération ML-KEM n'est exécutée avant le contrôle 10 : un émetteur ne détenant pas la PSK est arrêté au contrôle 2, et un horodatage hors fenêtre (passé ou futur) est arrêté au contrôle 9. $ts_{dernier}$ n'est mis à jour qu'après construction complète de M2.

### 4.4. Anti-rejeu en mémoire et fenêtre de 30 s

$ts_{dernier}$ (un par client, `last_ts` de `struct qn_peer`) n'existe qu'en mémoire. R accepte $ts$ seulement dans

$$\left]\ \max(ts_{dernier},\ t_R - W),\ \ t_R + W\ \right], \qquad W = 30\ \mathrm{s}\ (\texttt{QN\_TS\_WINDOW\_S})$$

où $t_R$ est l'horloge temps réel de R.

- Pendant que R tourne, un M1 rejoué est refusé (horodatage non croissant).
- Après un redémarrage de R, $ts_{dernier}$ est perdu ; un M1 enregistré plus de 30 s avant est refusé par la borne $t_R - W$. Un M1 des 30 dernières secondes peut être accepté une fois : sans effet, l'attaquant ne possédant pas $dk_e$.
- La borne $t_R + W$ empêche un client dont l'horloge avance de fixer $ts_{dernier}$ dans le futur et de bloquer ses propres handshakes jusqu'au redémarrage de R.
- Condition : horloges de I et R synchronisées à 30 s près (NTP).

Comparaison : WireGuard garde de même le plus grand horodatage TAI64N en mémoire, sans fenêtre (un message d'initiation enregistré est rejouable une fois après chaque redémarrage). TLS 1.3 n'a pas ce besoin pour le handshake complet (aléa du serveur) ; pour le 0-RTT, RFC 8446 §8 combine tickets à usage unique, mémorisation des ClientHello dans une fenêtre et contrôle de fraîcheur.

## 5. Message M2 (R → I)

### 5.1. Construction

Tableau 6 : étapes de construction de M2 (suite du transcript de M1).

| # | Opération | Algorithme | Sortie |
|---|---|---|---|
| 1 | $idx_R \leftarrow$ aléa, unique parmi les sessions | DRBG | 4 o |
| 2 | $\mathrm{MixHash}(\mathrm{le}_4(idx_R))$ | SHA-384 | $h$ |
| 3 | $(ct, ss) \leftarrow \mathrm{Encaps}(ek_e)$ | ML-KEM-1024 | 1 568 o / 32 o |
| 4 | $\mathrm{MixHash}(ct)$ | SHA-384 | $h$ |
| 5 | $ck \leftarrow \mathrm{Extract}(ck, ss)$ | HKDF-Extract | 48 o |
| 6 | $k_{conf} \leftarrow \mathrm{ExpandLabel}(ck, \texttt{"m2 conf"}, h, 32)$ | HKDF-Expand | 32 o |
| 7 | $c_{conf} \leftarrow \mathrm{HMAC}(k_{conf}, h)[0..32)$ | HMAC-SHA384 | 32 o |
| 8 | $\mathrm{MixHash}(c_{conf})$ | SHA-384 | $h$ |
| 9 | $ms \leftarrow \mathrm{ExpandLabel}(ck, \texttt{"master"}, h, 48)$ | HKDF-Expand | 48 o |
| 10 | Clés de transport (§7.1) ; session `pending` | HKDF-Expand | — |
| 11 | Effacement de $ss$, $ck$, $h$, $k_{conf}$, $ms$ | — | — |

### 5.2. Format

Tableau 7 : M2 logique (1 609 octets).

| Offset | Taille | Champ | Contenu |
|---|---|---|---|
| 0 | 1 | `type` | `0x02` |
| 1 | 4 | `idx_R` | $\mathrm{le}_4$ |
| 5 | 4 | `idx_I` | $\mathrm{le}_4$, renvoyé |
| 9 | 1 568 | `ct` | chiffré ML-KEM-1024 |
| 1 577 | 32 | `c_conf` | HMAC-SHA384 tronqué à 32 o |

### 5.3. Vérification par I

Implémentation : `qn_hs_consume_m2()`.

1. MAC1 de chaque fragment avec $K_{mac1,R}$ ; `pid` et `idx_I` attendus ; réassemblage.
2. $\mathrm{MixHash}(\mathrm{le}_4(idx_R))$, $ss \leftarrow \mathrm{Decaps}(dk_e, ct)$ (rejet implicite : un $ct$ falsifié produit un $ss$ pseudo-aléatoire, sans branche observable).
3. Recalcul des étapes 4 à 6 et vérification de $c_{conf}$. En cas d'échec, l'état en attente est conservé (les calculs portent sur des copies) : une M2 forgée n'interrompt pas le handshake légitime.
4. Dérivation de $ms$ et des clés de transport ; effacement de $dk_e$ (confidentialité persistante) ; émission d'un keepalive chiffré.

### 5.4. Enchaînement

```
h :  h_p -> idx_I -> ek_e (=h2) -> ts_enc (=h3) -> tag -> idx_R -> ct -> c_conf --> ms
ck:  ck_s --Extract(t)--> ck_1 ----------------------- Extract(ss) --> ck --> ms
     t      = HMAC(psk, "rp2 m1 auth" || h2 || ts)
     ts_enc = ts XOR EL(ck_s, "m1 ts", h2, 8)      tag    = HMAC(EL(ck_1, "m1 auth", h3, 32), h3)[0..32)
                                                   c_conf = HMAC(EL(ck,   "m2 conf", h6, 32), h6)[0..32)
```

Figure 1 : évolution du transcript $h$ et de la clé de chaînage $ck$ (EL = ExpandLabel).

```
 I                                                  R
 |  M1 = idx_I, pid, ek_e, ts_enc, tag (2 fragments) |  MAC1 -> [MAC2] -> débit -> ek -> tag -> ts
 |-------------------------------------------------->|
 |  M2 = idx_R, idx_I, ct, c_conf     (2 fragments)  |  Encaps
 |<--------------------------------------------------|
 |  Decaps, c_conf                                   |
 |  keepalive / données (k_I->R)                     |  session pending -> current
 |-------------------------------------------------->|
 |<================ transport ChaCha20-Poly1305 ====>|
```

Figure 2 : séquence complète.

## 6. Fragments, MAC1, MAC2 et cookie

### 6.1. Format des fragments

M1 et M2 sont toujours transmis en deux fragments (`src/protocol/qn_fragment.c`). Le fragment 0 porte $\lceil L/2 \rceil$ octets, le fragment 1 $\lfloor L/2 \rfloor$.

Tableau 8 : format d'un fragment.

| Offset | Taille | Champ | Couvert par MAC1 | Couvert par MAC2 |
|---|---|---|---|---|
| 0 | 1 | `type` : `0x05`, ou `0x85` si MAC2 présent | oui | oui |
| 1 | 4 | `idx` = $idx_I$ (dans les deux sens) | oui | oui |
| 5 | 1 | `frag` = numéro ≪ 4 \| total (2) | oui | oui |
| 6 | 8 | `pid` | oui | oui |
| 14 | $n$ | données | oui | oui |
| 14+$n$ | 16 | MAC1 | — | oui |
| 30+$n$ | 16 | MAC2 (optionnel) | — | — |

$$\mathrm{MAC1} = \mathrm{HMAC}(K_{mac1,dir}, \mathit{frag}[0, 14+n))[0..16), \qquad \mathrm{MAC2} = \mathrm{HMAC}(\mathit{cookie}, \mathit{frag}[0, 30+n))[0..16)$$

Les clés MAC1 distinctes par direction empêchent la réflexion d'un fragment vers son émetteur. MAC1 couvre l'en-tête : un fragment ne peut être ni réordonné ni greffé sur un autre handshake.

Tableau 9 : tailles sur le réseau (mesurées par `test_handshake`).

| | Fragment 0 | Fragment 1 | Total |
|---|---|---|---|
| M1 | 841 | 840 | 1 681 |
| M1 avec MAC2 | 857 | 856 | 1 713 |
| M2 | 835 | 834 | 1 669 |

### 6.2. Cookie (anti-usurpation d'adresse)

$$\mathit{cookie} = \mathrm{HMAC}(R_{secret}, \mathrm{adresse\ IP} \parallel \mathrm{port})[0..16), \quad R_{secret} \text{ renouvelé toutes les 120 s}$$

Tableau 10 : Cookie Reply (53 octets).

| Offset | Taille | Champ |
|---|---|---|
| 0 | 1 | `type` = `0x03` |
| 1 | 4 | `idx_I` |
| 5 | 16 | `nonce` aléatoire |
| 21 | 32 | $\mathrm{AEAD}(k_{box}, 0^{12}, \mathit{cookie}, \mathrm{AD} = \mathrm{MAC1})$ |

$k_{box} = \mathrm{ExpandLabel}(K_{cookie}, \texttt{"cookie box"}, \mathit{nonce}, 32)$. Une clé distincte par réponse remplace XChaCha20-Poly1305 (absent de leancrypto) : avec une clé fixe et des nonces aléatoires de 96 bits, une collision deviendrait probable vers $2^{32}$ réponses. Le facteur d'amplification est $53 / 833 \approx 0{,}06$.

## 7. Transport

### 7.1. Clés

```
ms ─┬─ ats_I = EL(ms, "i traffic", "", 48) ─┬─ k_I->R  = EL(ats_I, "key", "", 32)
    │                                       └─ iv_I->R = EL(ats_I, "iv",  "", 12)
    └─ ats_R = EL(ms, "r traffic", "", 48) ─┬─ k_R->I
                                            └─ iv_R->I
nonce = iv XOR (0^4 || be64(ctr))
```

Figure 3 : dérivation des clés de transport.

### 7.2. Format

Tableau 11 : paquet de transport.

| Offset | Taille | Champ |
|---|---|---|
| 0 | 1 | `type` = `0x04` |
| 1 | 4 | `idx` du destinataire |
| 5 | 8 | `ctr` ($\mathrm{le}_8$) |
| 13 | $n$ + 16 | ChaCha20-Poly1305(données, AD = en-tête de 13 o) |

Un keepalive (données vides) fait 29 octets. Fenêtre anti-rejeu de 2 048 bits (algorithme `counter_validate` de WireGuard), appliquée après authentification.

### 7.3. Règles

- R NE DOIT PAS émettre sur une session avant d'avoir reçu un paquet authentifié de I (`qn_transport_seal()` refuse).
- Temporisations de WireGuard + bornes IRTF CFRG (`draft-irtf-cfrg-aead-limits-13` §5.2 pour ChaCha20-Poly1305) : renouvellement après 120 s (réglable de 2 à 120 s par `-r`) ou $2^{36}$ messages ; rejet après 180 s, $2^{37}$ messages ou $2^{24}$ échecs de déchiffrement ; nouvelle tentative après 5 s + gigue aléatoire de 0 à 333 ms ; abandon après 90 s (18 tentatives, `-a`) ; au plus 50 M1 acceptés par seconde et par pair.
- R conserve trois sessions par pair (`pending`, `current`, `previous`) pour accepter les paquets en vol pendant un renouvellement.

## 8. Identités et configuration

### 8.1. ClientID

Le ClientID (16 octets) identifie une machine cliente. Il n'est écrit dans aucun fichier du client : `sender` le recalcule à chaque démarrage (`qn_client_id()`, `src/core/qn_hostkey.c`).

Tableau 13 : sources du ClientID.

| Source | Définition | Stabilité |
|---|---|---|
| TPM 2.0 (prioritaire) | $\mathcal{H}(\texttt{"rp2 tpm id"} \parallel x \parallel y)[0..16)$, $(x, y)$ = clé publique de l'EK | ne change jamais |
| `/etc/machine-id` (repli) | $\mathcal{H}(\texttt{"rp2 host id"} \parallel \text{machine-id})[0..16)$ | change à la réinstallation de l'OS |

L'EK (Endorsement Key) est recréée à partir du modèle L-2 du TCG EK Credential Profile (ECC NIST P-256, `src/core/qn_tpm.c`) : c'est la clé du certificat EK du fabricant. Elle dérive de la graine d'endossement, fixée à la fabrication, inchangée par une réinstallation et par `TPM2_Clear`. Rien n'est écrit dans le TPM ; l'EK est effacée du TPM juste après lecture de sa partie publique. Le TPM ne sert à rien d'autre.

`/dev/tpmrm0` appartient à `root:tss` (0660) : sans ces droits, le ClientID vient de `/etc/machine-id` (message affiché). Bibliothèque : tpm2-tss (ESYS), détectée par `pkg-config` ; `make TPM=0` construit sans.

### 8.2. PSK de chaque client

$$psk_X = \mathrm{ExpandLabel}\!\left(\mathrm{Extract}(\texttt{"rp2 master"}, \mathit{MasterKey}),\ \texttt{"client psk"},\ \mathit{ServerID} \parallel \mathit{ClientID}_X \parallel \mathrm{le}_4(\mathit{KeyGen}_X),\ 32\right)$$

(`qn_psk_for_client()`, `src/config/qn_conf.c`). La liaison à `ServerID` suit RFC 9257 §4.2 / RFC 9258 ; le compteur `KeyGen` ($\ge 1$, incrémenté par `rempart3-keygen rotate`) permet de révoquer et renouveler individuellement un client sans changer `MasterKey`. Au démarrage, R dérive $psk_X$ pour chaque `[Peer]`, puis efface `MasterKey`.

Note de conception : la spécification du protocole M1/M2 ne dépend pas de la source du `ClientID` ni d'un TPM ; l'extraction depuis l'EK du TPM 2.0 (ou le durcissement par `TPM2_HMAC` via `qn_auth`) est une option de déploiement. De même, un chaînage/ratchet de PSK (pour la sécurité post-compromission) est laissé hors spécification de base afin d'éviter toute désynchronisation d'état disque après redémarrage.

### 8.3. Fichiers

Les deux fichiers DOIVENT être des fichiers réguliers de mode 0600 ; toute clé ou section inconnue, ou ligne mal formée, arrête le démarrage avec le numéro de ligne.

```ini
# server.conf                              # client.conf, variante PresharedKey (recommandée)
[Interface]                                [Interface]
ListenPort = 51830                         PresharedKey = <64 hex>      # psk_X de ce client
MasterKey  = <64 hex>                      [Peer]
UnderLoad  = false        # optionnel      Endpoint = 192.0.2.10:51830
[Peer]                    # un par client
Name     = alice          # optionnel      # client.conf, variante MasterKey (tests)
ClientID = <32 hex>                        [Interface]
                                           MasterKey = <64 hex>         # psk_X calculée au démarrage
                                           [Peer]
                                           Endpoint = 192.0.2.10:51830
```

Tableau 14 : clés refusées (anciens formats).

| Fichier | Clé | Raison |
|---|---|---|
| `client.conf` | `ClientID`, `HostKey`, `TPMKey` | le ClientID est calculé au démarrage ; la PSK n'est plus scellée |
| `server.conf` | `StateFile` | l'anti-rejeu est en mémoire (§4.4) |

Avec `MasterKey` dans `client.conf`, la PSK dépend du ClientID calculé : le fichier copié sur une autre machine donne une autre PSK, refusée par R. Mais le client détient alors le secret de tout le serveur et peut dériver la PSK de n'importe quel client : cette variante est réservée aux essais.

### 8.4. Enrôlement

```
client                                         serveur
rempart3-enroll id  ──── ClientID (public) ──▶  rempart3-keygen client server.conf <ClientID> [nom]
                                                 → ajoute [Peer], écrit psk_X sur stdout
rempart3-enroll import client.conf hôte:port  ◀── psk_X (canal sûr) ────
```

Figure 4 : enrôlement d'un client.

## 9. Propriétés et limites

Tableau 15 : propriétés.

| Propriété | Mécanisme | Hypothèse |
|---|---|---|
| Authentification de I | $tag$ sous $ck_1 = \mathrm{Extract}(ck_s, t)$, $t = \mathrm{HMAC}(psk, \ldots)$ | PSK secrète |
| Authentification de R | $c_{conf}$ sous $ck$ (dépend de $t$ et $ss$) | PSK secrète |
| Confidentialité des sessions | $ss$ ML-KEM-1024 et PSK | ML-KEM **ou** PSK sûr |
| Confidentialité persistante | effacement de $dk_e$ | ML-KEM sûr |
| Anti-rejeu M1 | horodatage croissant en mémoire + fenêtre ±30 s | horloges à 30 s près |
| Anti-rejeu transport | compteur + fenêtre de 2 048 | — |
| Résistance DoS | MAC1 secret et limite de débit avant tout calcul ML-KEM ; cookie | — |
| Non-dégradation | suite unique, nom dans $ck_0$ | — |
| Liaison | $idx_I$, $idx_R$, $ek_e$, $ts$, $ct$ dans $h$ et $t$ ; $h$ en contexte de chaque clé | — |
| Cloisonnement des clients | une PSK par ClientID, dérivée de `MasterKey` | `MasterKey` secrète |

Limites :

1. Le vol de la PSK d'un client permet de l'usurper, et de se faire passer pour R auprès de lui, jusqu'au remplacement de sa PSK. Le vol de `MasterKey` compromet tous les clients. Si de plus ML-KEM-1024 est cassé, les sessions enregistrées deviennent déchiffrables.
2. `PresharedKey` est en clair dans `client.conf`, protégée seulement par le mode 0600.
3. `pid` est fixe : les sessions d'un même client sont reliables par un observateur.
4. Un M1 des 30 dernières secondes peut être rejoué une fois après un redémarrage de R, sans effet (§4.4).
5. Un recul de l'horloge de I bloque ses handshakes jusqu'à ce qu'elle dépasse la dernière valeur acceptée (au plus jusqu'au redémarrage de R) ; une avance de plus de 30 s les fait rejeter.
6. Pas d'obfuscation ni de padding (taille de paquets reconnaissable). IPv4 et IPv6 sont pris en charge (serveur double pile ; le cookie d'une adresse IPv4-mappée est calculé sur l'adresse IPv4).

## 10. Organisation du code

Tableau 16 : fichiers.

| Répertoire | Fichiers | Rôle |
|---|---|---|
| `src/crypto/` | `qn_crypto.{c,h}` | Primitives leancrypto : ML-KEM-1024, SHA-384, HMAC, HKDF/ExpandLabel, ChaCha20-Poly1305, contrôle FIPS 203 §7.2 |
| `src/protocol/` | `qn_wire.h` | Formats, offsets, constantes, temporisations, fenêtre de 30 s |
| | `qn_handshake.{c,h}` | Construction et vérification de M1 et M2, fenêtre de fraîcheur |
| | `qn_fragment.{c,h}` | Fragments, MAC1/MAC2, réassemblage |
| | `qn_cookie.{c,h}` | Cookie et Cookie Reply |
| | `qn_transport.{c,h}` | Paquets de données, nonce, anti-rejeu |
| `src/core/` | `qn_auth.{c,h}` | Détenteur de PSK : $\mathrm{HMAC}(psk, \cdot)$ |
| | `qn_peer.{c,h}` | Clés dérivées de la PSK, état par pair |
| | `qn_session.{c,h}` | Session établie, expiration |
| | `qn_hostkey.{c,h}` | ClientID : TPM, sinon `/etc/machine-id` |
| | `qn_tpm.{c,h}` | Lecture de l'EK du TPM 2.0 (tpm2-tss) |
| `src/config/` | `qn_conf.{c,h}` | `server.conf` / `client.conf`, dérivation $psk_X$, ajout de `[Peer]` |
| | `qn_config.{c,h}` | Fichier PSK du mode test (`-k`) |
| `src/network/` | `qn_udp.{c,h}` | Sockets UDP |
| `src/util/` | `qn_util.{c,h}` | Endianness, horloges, hexadécimal, journalisation |
| | `qn_show.{c,h}` | Affichage coloré des sessions, empreintes |
| `apps/` | `server.c`, `sender.c`, `keygen.c`, `enroll.c` | Programmes |
| `tests/` | `test_handshake.c`, `test_udp.sh` | Tests unitaires et tests UDP de bout en bout |

## 11. Utilisation

### 11.1. Programmes

Tableau 17 : commandes.

| Commande | Rôle |
|---|---|
| `rempart3-keygen master` | Nouvelle `MasterKey` (64 hex) sur stdout |
| `rempart3-keygen client <server.conf> <ClientID> [nom]` | Ajoute `[Peer]`, écrit $psk_X$ sur stdout ; refuse un ClientID déjà présent |
| `rempart3-keygen [fichier]` | Fichier PSK du mode test (défaut `psk.key`) |
| `rempart3-enroll id [--tpm\|--host]` | ClientID de la machine ; `--tpm` échoue sans TPM au lieu du repli |
| `rempart3-enroll import <client.conf> <hôte:port>` | Lit $psk_X$ sur stdin, crée `client.conf` (0600, `O_EXCL`) |
| `server -c server.conf [-L] [-v]` | Répondeur ; `-L` : mode sous charge (MAC2 exigé) |
| `sender -c client.conf [-p s] [-r s] [-a n] [-v]` | Initiateur ; lignes de stdin → écho |
| `server <port> -k psk.key…` / `sender <hôte> <port> -k psk.key` | Mode test, PSK de paire en fichier |

Options de `sender` : `-p` période du ping automatique chiffré (1 s par défaut sur un terminal, `0` pour couper ; la fin de stdin ne l'arrête pas, Ctrl-C si) ; `-r` période de renouvellement de session, 2 à 120 s (120 par défaut) ; `-a` nombre de tentatives de handshake (18 = 90 s).

### 11.2. Affichage

Chaque session est affichée des deux côtés avec les empreintes $\mathcal{H}(x)[0..8)$ de $ek_e$, $ct$ et des clés $k_{I \to R}$, $k_{R \to I}$ : identiques chez I et R, elles permettent de vérifier l'accord de clés ; aucun secret n'est affiché (`qn_show.c`). Couleurs (terminal uniquement, `NO_COLOR` les désactive) : vert création, jaune renouvellement, cyan valeurs de session, bleu ping, rouge perte ou rejet.

```
[sender] ClientID 420d5cae9246550c1a2b0506ae87a4d4 (from the TPM endorsement key)
[sender] ══ session #2 renewed with 192.0.2.10:51830 (previous one lived 10.0 s) ══
    index     local 446e68f0  remote d26ccdad
    ek_e      45f77858f06a27c1  ML-KEM-1024 ephemeral key, 1568 B (I -> R in M1)
    ct        e0e0fd3118bf818b  encapsulation, 1568 B (R -> I in M2)
    k I->R    15f2ec9309166bf5  ChaCha20-Poly1305 key
    k R->I    1819aaf0fad68657  ChaCha20-Poly1305 key
    dk_e erased after decapsulation (forward secrecy)
[sender] pong 11    rtt  0.038 ms   session #2 (446e68f0, ctr 2)
```

### 11.3. Tests

```sh
make test     # tests unitaires (tests/test_handshake.c) + tests UDP locaux (tests/test_udp.sh)
```
