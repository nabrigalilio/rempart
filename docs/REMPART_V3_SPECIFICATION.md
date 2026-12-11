# Rempart v3 — Protocole d'authentification mutuelle hybride post-quantique

**Identifiant de protocole :** `Rempart3_IKpsk1c_P384+MLKEM1024_AES256GCM_SHA384`
**Statut :** projet de spécification (révision 0, 2026-12-09). Remplace le handshake de Rempart v2 ; le transport, la fragmentation, l'obfuscation et le padding v2 sont conservés sauf mention contraire.
**Terminologie normative :** DOIT, NE DOIT PAS, RECOMMANDÉ, PEUT, au sens de la RFC 2119.

---

## 1. Objet et cadre normatif

### 1.1. Objet

Le document spécifie un échange d'authentification mutuelle et d'établissement de clés en 1,5 aller-retour (3 messages) entre deux pairs disposant chacun d'une identité statique hybride $S = (Q, ek)$, où $Q$ est une clé publique ECDH P-384 et $ek$ une clé d'encapsulation ML-KEM-1024. La construction combine :

- **Noise** (patron IK, *chaining key* $ck$ et *transcript* $h$, nom de protocole haché dans l'état initial) ;
- **WireGuard** (identité de l'initiateur chiffrée, horodatage TAI64N anti-rejeu, MAC1/MAC2 et cookie contre le déni de service, absence de négociation d'algorithmes) ;
- **TLS 1.3** (ordonnancement de clés par `HKDF-Expand-Label` lié au transcript, messages `Finished` explicites dans les deux sens, IV par direction, *exporter* et secret de reprise) ;
- **KEMTLS / PQNoise / Rosenpass** (authentification implicite par KEM au lieu de signatures, répondeur sans état jusqu'à confirmation de l'initiateur).

### 1.2. Recommandations prises en compte

Tableau 1 : exigences externes et leur traduction dans Rempart v3.

| Source | Exigence | Traduction v3 |
|---|---|---|
| NSA CNSA 2.0 (CSA 2022, FAQ mise à jour) | ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 ; équipements réseau (VPN) : CNSA 2.0 supporté et préféré dès 2026, exclusif en 2030 | Seuls niveaux de catégorie 5 ; AES-256-GCM ; SHA-384 |
| NSA CNSA 2.0 | Hybridation non exigée mais tolérée (profil IKEv2) | Hybride par défaut ; profil pur ML-KEM prévu (§9.3) |
| ANSSI (avis sur la transition post-quantique, 2022 et suivi 2023) | Hybridation obligatoire pendant la transition ; préférence pour les niveaux de sécurité élevés | Chaque échange combine P-384 et ML-KEM-1024 dans une même extraction |
| BSI TR-02102-1 (édition 2025) | Hybridation ; ML-KEM-768/1024 ; courbes NIST ou Brainpool | Conforme (P-384, ML-KEM-1024) |
| NIST FIPS 203 / 204 (2024) | Validation des clés d'encapsulation (§7.2), format graine des clés privées | §7.1 |
| NIST SP 800-227 (2025), SP 800-56C r2 | Combineur de secrets $Z \parallel T$ dans un KDF approuvé, liaison au contexte | §4.2 |
| NIST IR 8547 (projet 2024) | ECDH/RSA dépréciés après 2030, interdits après 2035 | Composante classique retirable sans changer la structure (§9.3) |
| Feuille de route coordonnée UE (2025) | Systèmes à haut risque migrés en 2030 | Version de protocole figée, migration par identifiant |
| IRTF CFRG (*AEAD limits*) | Bornes d'usage AES-GCM | Rekey après $2^{28}$ messages (§6.3) |

Les exigences NSA (retrait à terme de l'ECDH) et ANSSI (hybridation obligatoire) divergent après 2030. Le choix de profil relève de l'autorité d'homologation du système ; la v3 fixe le profil hybride par défaut.

### 1.3. Modèle d'adversaire

L'adversaire contrôle le réseau (Dolev-Yao), enregistre le trafic pour un déchiffrement ultérieur (*harvest now, decrypt later*), dispose à terme d'un calculateur quantique (CRQC) capable de résoudre le logarithme discret sur P-384, et peut compromettre les clés statiques ou la PSK d'un pair. Les attaques physiques (fautes, rayonnements) sont hors périmètre ; les canaux auxiliaires temporels sont dans le périmètre (§7.3).

---

## 2. Suite cryptographique

Tableau 2 : primitives (aucune négociation ; toute modification impose un nouvel identifiant de protocole).

| Fonction | Algorithme | Norme | Tailles (octets) |
|---|---|---|---|
| ECDH | P-384 | FIPS 186-5, SP 800-56A r3 | $Q$ : 97 (SEC1 non compressé), $ss_{ec}$ : 48 |
| KEM | ML-KEM-1024 | FIPS 203 | $ek$ : 1 568, $dk$ : graine 64, $ct$ : 1 568, $ss_{pq}$ : 32 |
| Signature (profil CA uniquement) | ML-DSA-87 | FIPS 204 | $pk$ : 2 592, $\sigma$ : 4 627 |
| Hachage | SHA-384 | FIPS 180-4 | 48 |
| KDF / MAC | HKDF-SHA384, HMAC-SHA384 | RFC 5869, SP 800-56C r2 | 48 |
| AEAD | AES-256-GCM | SP 800-38D | clé 32, IV 12, tag 16 |

Identité : $S = Q \parallel ek$ (1 665 octets) ; $\mathrm{PeerID} = \mathrm{SHA384}(\texttt{"Rempart3-PeerID"} \parallel Q \parallel ek)[0..32)$.

---

## 3. Notation

- $\mathcal{H}(x) = \mathrm{SHA384}(x)$ ; $\parallel$ : concaténation ; $\mathrm{le}_n$, $\mathrm{be}_n$ : entier sur $n$ octets.
- $\mathrm{Extract}(s, x) = \text{HKDF-Extract}_{\mathrm{SHA384}}(s, x)$.
- $\mathrm{ExpandLabel}(S, \ell, c, L) = \text{HKDF-Expand}(S,\ \mathrm{be}_2(L) \parallel \mathrm{le}_1(|\ell'|) \parallel \ell' \parallel \mathrm{le}_1(|c|) \parallel c,\ L)$ avec $\ell' = \texttt{"qn3 "} \parallel \ell$ (format TLS 1.3, RFC 8446 §7.1, préfixe distinct).
- $\mathrm{MixHash}(x) : h \leftarrow \mathcal{H}(h \parallel x)$.
- $\mathrm{MixKey}(x) : ck \leftarrow \mathrm{Extract}(ck, x)$.
- $K(\ell) = \mathrm{ExpandLabel}(ck, \ell, h, 32)$ : toute clé de handshake est liée au transcript courant.
- $\mathrm{AEAD}_k(n, p, a)$ : AES-256-GCM, nonce $n$ sur 12 octets, données associées $a$.
- $\mathrm{DH}(a, B)$ : ECDH P-384, coordonnée $x$ (48 octets).

---

## 4. Briques du handshake

### 4.1. Initialisation

$$ck_0 = \mathcal{H}(\texttt{"Rempart3\_IKpsk1c\_P384+MLKEM1024\_AES256GCM\_SHA384"}),\quad h_0 = \mathcal{H}(ck_0 \parallel \mathit{prologue})$$

$\mathit{prologue}$ est une chaîne de configuration commune (RECOMMANDÉ : identifiant de déploiement). Pré-message : $\mathrm{MixHash}(Q_R)$, $\mathrm{MixHash}(ek_R)$.

### 4.2. Combineur hybride

$$\mathrm{Hyb}(a, B, ek_B) : \quad ss_{ec} = \mathrm{DH}(a, B);\ (ct, ss_{pq}) = \mathrm{ML\text{-}KEM.Encaps}(ek_B);\ \mathrm{MixHash}(ct);\ \mathrm{MixKey}(ss_{ec} \parallel ss_{pq})$$

Côté décapsulation, $ss_{pq} = \mathrm{ML\text{-}KEM.Decaps}(dk_B, ct)$. Les 80 octets $ss_{ec} \parallel ss_{pq}$ forment l'entrée $Z \parallel T$ de SP 800-56C r2, $Z$ provenant du schéma approuvé de première position.

Exigence de liaison (contre les attaques de ré-encapsulation et de substitution de clé décrites par Cremers et al., CCS 2024, et Schmieg 2024) : avant toute dérivation $K(\cdot)$, le transcript $h$ DOIT contenir le point éphémère ECDH, la clé $ek$ cible (statique via le pré-message, éphémère via $\mathrm{MixHash}$) et le chiffré $ct$. Comme $K(\ell)$ prend $h$ en contexte, chaque clé est liée à toutes les valeurs publiques de l'échange.

### 4.3. Biscuit (répondeur sans état)

Le répondeur tient une clé $K_{bisc}$ (32 octets aléatoires, renouvelée toutes les 120 s, la précédente conservée). Le biscuit transporte l'état nécessaire à la vérification de M3 :

Tableau 3 : contenu clair du biscuit (108 octets).

| Offset | Taille | Champ | Description |
|---|---|---|---|
| 0 | 8 | `bno` | compteur global strictement croissant du répondeur |
| 8 | 32 | `peer_id_I` | identité de l'initiateur |
| 40 | 4 | `idx_I` | index de session de l'initiateur |
| 44 | 4 | `idx_R` | index de session proposé par le répondeur |
| 48 | 12 | `ts` | horodatage TAI64N de M1 |
| 60 | 48 | `ms` | secret maître (§5.3) |

$\mathrm{biscuit} = n_b \parallel \mathrm{AEAD}_{K_{bisc}}(n_b, \text{clair}, \texttt{"qn3 biscuit"})$, $n_b$ aléatoire sur 12 octets ; taille 136 octets.

---

## 5. Échange

### 5.1. Vue d'ensemble

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#F9FAFB','primaryBorderColor':'#374151','primaryTextColor':'#111827','lineColor':'#374151','noteBkgColor':'#F3F4F6','noteBorderColor':'#374151','actorBkg':'#F9FAFB','actorBorder':'#374151','signalColor':'#111827','signalTextColor':'#111827'}}}%%
sequenceDiagram
    participant I as Initiateur
    participant R as Répondeur
    Note over I,R: I connaît S_R ; R connaît l'ensemble des S_I autorisés et psk_I
    I->>R: M1 = Qe_I, ek_eI, ct1 = Hyb(e_I, Q_R, ek_R), AEAD(PeerID_I), [ss + psk], AEAD(TAI64N), MAC1, MAC2
    Note right of R: MAC1 vérifié avant toute opération asymétrique ; aucun état alloué
    R->>I: M2 = Qe_R, ct2 = Hyb(e_R, Qe_I, ek_eI), ct3 = Hyb(e_R, Q_I, ek_I), biscuit, Finished_R, MAC1, MAC2
    Note left of I: I authentifie R (ct1, Finished_R) ; clés de transport disponibles
    I->>R: M3 = idx_R, biscuit, Finished_I, MAC1, MAC2
    Note right of R: R authentifie I (ct3, Finished_I) ; engagement anti-rejeu ; allocation de session
    R-->>I: keepalive chiffré (confirmation de M3)
```

Figure 1 : séquence Rempart v3 (patron `IKpsk1` complété d'une confirmation de clé explicite).

### 5.2. M1 — Initiation (I → R, 3 349 octets)

1. $ck \leftarrow ck_0$, $h \leftarrow h_0$, pré-message (§4.1).
2. Générer $(e_I, Qe_I)$ P-384 et $(dk_{eI}, ek_{eI})$ ML-KEM-1024. $\mathrm{MixHash}(Qe_I)$, $\mathrm{MixHash}(ek_{eI})$.
3. $ct_1 \leftarrow \mathrm{Hyb}(e_I, Q_R, ek_R)$ (jeton `es` hybride).
4. $c_{id} = \mathrm{AEAD}_{K(\texttt{"m1 id"})}(0, \mathrm{PeerID}_I, h)$ ; $\mathrm{MixHash}(c_{id})$.
5. $\mathrm{MixKey}(\mathrm{DH}(s_I, Q_R))$ (jeton `ss`), puis $\mathrm{MixKey}(psk_I)$ (jeton `psk`, position 1).
6. $c_{ts} = \mathrm{AEAD}_{K(\texttt{"m1 ts"})}(0, \mathrm{TAI64N}, h)$ ; $\mathrm{MixHash}(c_{ts})$.
7. $\mathrm{MAC1} = \mathrm{HMAC}(\mathcal{H}(\texttt{"qn3 mac1"} \parallel Q_R \parallel ek_R), M1_{[0,\,\mathrm{mac1})})[0..16)$ ; MAC2 : cookie (§6.1) ou 16 octets aléatoires.

Tableau 4 : format de M1.

| Offset | Taille | Champ |
|---|---|---|
| 0 | 4 | `type` = 1 |
| 4 | 4 | `idx_I` |
| 8 | 97 | $Qe_I$ |
| 105 | 1 568 | $ek_{eI}$ |
| 1 673 | 1 568 | $ct_1$ |
| 3 241 | 48 | $c_{id}$ |
| 3 289 | 28 | $c_{ts}$ |
| 3 317 | 16 | MAC1 |
| 3 333 | 16 | MAC2 |

Traitement par R : MAC1 (et MAC2 sous charge) DOIVENT être vérifiés avant la décapsulation. R valide $Qe_I$ (point sur la courbe) et $ek_{eI}$ (contrôle de module FIPS 203 §7.2), recalcule les étapes 3 à 6, rejette si $\mathrm{PeerID}_I$ est inconnu ou si $\mathrm{ts} \le ts^{commit}_I$. R NE DOIT PAS mettre à jour $ts^{commit}_I$ à ce stade, ni allouer d'état.

### 5.3. M2 — Réponse (R → I, 3 461 octets)

8. Générer $(e_R, Qe_R)$ P-384 ; $\mathrm{MixHash}(Qe_R)$.
9. $ct_2 \leftarrow \mathrm{Hyb}(e_R, Qe_I, ek_{eI})$ (jeton `ee` hybride : confidentialité persistante).
10. $ct_3 \leftarrow \mathrm{Hyb}(e_R, Q_I, ek_I)$ (jeton `se` hybride : authentification de I, résistance KCI).
11. $fk_R = \mathrm{ExpandLabel}(ck, \texttt{"r finished"}, \texttt{""}, 48)$ ; $\mathrm{Fin}_R = \mathrm{HMAC}(fk_R, h)$ ; $\mathrm{MixHash}(\mathrm{Fin}_R)$.
12. $ms = \mathrm{ExpandLabel}(ck, \texttt{"master"}, h, 48)$ ; noter $h_2 = h$.
13. Construire le biscuit (§4.3), tirer `idx_R` aléatoire, effacer $e_R$, $ck$, $h$, $ms$.

Tableau 5 : format de M2.

| Offset | Taille | Champ |
|---|---|---|
| 0 | 4 | `type` = 2 |
| 4 | 4 | `idx_R` |
| 8 | 4 | `idx_I` |
| 12 | 97 | $Qe_R$ |
| 109 | 1 568 | $ct_2$ |
| 1 677 | 1 568 | $ct_3$ |
| 3 245 | 136 | biscuit (opaque pour I, non mélangé dans $h$) |
| 3 381 | 48 | $\mathrm{Fin}_R$ |
| 3 429 | 16 | MAC1 (clé dérivée de $S_I$) |
| 3 445 | 16 | MAC2 |

Traitement par I : I vérifie $\mathrm{Fin}_R$ en temps constant. Succès : R est authentifié (seul le détenteur de $dk_R$ obtient $ss_{pq}$ de $ct_1$ ; seul le détenteur de $s_R$ obtient $\mathrm{DH}(e_I, Q_R)$) et les clés de transport (§6.2) sont dérivées. Échec : abandon silencieux.

### 5.4. M3 — Confirmation (I → R, 224 octets)

14. $fk_I = \mathrm{ExpandLabel}(ms, \texttt{"i finished"}, \texttt{""}, 48)$ ; $\mathrm{Fin}_I = \mathrm{HMAC}(fk_I, h_2)$.

Tableau 6 : format de M3.

| Offset | Taille | Champ |
|---|---|---|
| 0 | 4 | `type` = 6 |
| 4 | 4 | `idx_R` |
| 8 | 136 | biscuit (copie de M2) |
| 144 | 48 | $\mathrm{Fin}_I$ |
| 192 | 16 | MAC1 (clé dérivée de $S_R$) |
| 208 | 16 | MAC2 |

Traitement par R, dans cet ordre :

1. vérifier MAC1/MAC2 ;
2. déchiffrer le biscuit avec $K_{bisc}$ courante puis précédente ; contrôler `idx_R` ;
3. exiger $\mathrm{bno} > \mathrm{bno}^{last}_I$ et $\mathrm{ts} > ts^{commit}_I$ ;
4. vérifier $\mathrm{Fin}_I$ en temps constant ;
5. seulement alors : $ts^{commit}_I \leftarrow \mathrm{ts}$, $\mathrm{bno}^{last}_I \leftarrow \mathrm{bno}$, allouer la session (`idx_R`, rejet en cas de collision), dériver les clés de transport, émettre un keepalive chiffré.

Le contrôle 3 est obligatoire : sans lui, un M3 rejoué recréerait une session aux clés identiques, avec réutilisation de nonces AES-GCM.

I PEUT émettre des données dès l'envoi de M3. I retransmet M3 (au plus 3 fois, intervalle 1 s) tant qu'aucun paquet authentifié de R n'est reçu.

### 5.5. Machine à états

Tableau 7 : états et transitions.

| Rôle | État | Événement | Action | État suivant |
|---|---|---|---|---|
| I | `IDLE` | rekey / premier paquet | émettre M1 | `SENT_M1` |
| I | `SENT_M1` | M2 valide | vérifier $\mathrm{Fin}_R$, dériver clés, émettre M3 | `SENT_M3` |
| I | `SENT_M1` | expiration 5 s | nouveau M1 (nouveaux éphémères) | `SENT_M1` |
| I | `SENT_M3` | paquet authentifié de R | activer la session | `ESTABLISHED` |
| I | `SENT_M3` | 3 retransmissions sans réponse | abandon | `IDLE` |
| R | (aucun) | M1 valide | émettre M2 (sans état) | (aucun) |
| R | (aucun) | M3 valide | engagement, allocation, keepalive | `ESTABLISHED` |

---

## 6. Ordonnancement de clés et transport

### 6.1. Cookie

Inchangé par rapport à v2 : MAC2 $= \mathrm{HMAC}(\mathrm{cookie}, \cdot)[0..16)$ avec $\mathrm{cookie} = \mathrm{HMAC}(R_{secret}, \mathrm{IP} \parallel \mathrm{port})[0..16)$, $R_{secret}$ renouvelé toutes les 120 s, Cookie Reply de 52 octets. S'applique à M1 et M3.

### 6.2. Clés de transport

```
ms ──┬─ ExpandLabel(ms, "i traffic", "", 48) = ats_I ─┬─ ExpandLabel(·, "key", "", 32) = k_I→R
     │                                                └─ ExpandLabel(·, "iv",  "", 12) = iv_I→R
     ├─ ExpandLabel(ms, "r traffic", "", 48) = ats_R ─┬─ k_R→I
     │                                                └─ iv_R→I
     ├─ ExpandLabel(ms, "i finished", "", 48) = fk_I
     ├─ ExpandLabel(ms, "exporter",   "", 48) = exp   (liaison de canal, RFC 5705/8446 §7.5)
     └─ ExpandLabel(ms, "resumption", "", 48) = rs    (chaînage de PSK, §6.4)
```

Figure 2 : dérivations à partir du secret maître $ms$.

Nonce de transport : $n = iv \oplus (0^{4} \parallel \mathrm{be}_8(\mathrm{ctr}))$ (RFC 8446 §5.3). Le masquage par $iv$ secret supprime la structure commune des nonces entre sessions (attaques multi-utilisateurs sur GCM). Le compteur reste transmis en clair dans l'en-tête Type 4 pour la fenêtre anti-rejeu.

### 6.3. Bornes d'usage

Tableau 8 : constantes de durée de vie (remplacent `constants.h` v2).

| Constante | v2 | v3 | Justification |
|---|---|---|---|
| `REKEY_AFTER_TIME` | 120 s | 120 s | WireGuard |
| `REJECT_AFTER_TIME` | 180 s | 180 s | WireGuard |
| `REKEY_AFTER_MESSAGES` | $2^{60}$ | $2^{28}$ | AES-GCM, paquets $\le$ 1 456 octets ($\approx 91$ blocs) : $\sigma \approx 2^{34,5}$ blocs, avantage en confidentialité $\le \sigma^2/2^{129} \approx 2^{-60}$ |
| `REJECT_AFTER_MESSAGES` | $2^{64} - 2^{13}$ | $2^{29}$ | marge de 2× |

La valeur v2 de $2^{60}$ provient de ChaCha20-Poly1305 et ne DOIT PAS être conservée avec AES-GCM.

### 6.4. Chaînage de PSK (OPTIONNEL, sécurité post-compromission)

Après une session confirmée (pour I : premier paquet authentifié de R ; pour R : acceptation de M3), chaque pair calcule $psk' = \mathrm{ExpandLabel}(rs, \texttt{"psk chain"}, \texttt{""}, 32)$. I utilise $psk'$ au prochain handshake ; R conserve $\{psk', psk\}$ et essaie les deux à l'étape 6 (coût : un déchiffrement AEAD supplémentaire). Un adversaire ayant volé les clés statiques doit alors avoir observé tous les handshakes postérieurs pour dériver la PSK courante (principe de Rosenpass).

---

## 7. Exigences d'implémentation

### 7.1. Matériel de clé

- Les clés privées ML-KEM-1024 DOIVENT être stockées sous forme de graine $(d, z)$ de 64 octets (FIPS 203 §7.1, format retenu par l'IETF LAMPS) et développées en mémoire au chargement. La v2 stocke la forme développée de 3 168 octets.
- Toute clé $ek$ reçue du réseau ($ek_{eI}$) ou chargée depuis la configuration DOIT passer le contrôle de type et de module de FIPS 203 §7.2 avant `Encaps`. À vérifier pour `lc_kyber_1024_enc` (leancrypto) ; à défaut, contrôle explicite dans `wg_crypto_mlkem1024_enc`.
- Toute clé $Q$ P-384 DOIT être validée (point sur la courbe, différent de l'infini) ; un $ss_{ec}$ nul DOIT provoquer l'abandon (conservé de v2).
- Fichiers de clés : mode 0600, `mlock`, effacement explicite (`explicit_bzero`/`lc_memset_secure`) de tous les secrets éphémères dès leur dernière utilisation.

### 7.2. Aléa

DRBG conforme SP 800-90A (leancrypto) alimenté par `getrandom(2)`. ML-DSA-87 DOIT être utilisé en mode *hedged* (FIPS 204, par défaut).

### 7.3. Temps constant

Comparaisons de MAC1, MAC2, $\mathrm{Fin}_R$, $\mathrm{Fin}_I$ en temps constant. La décapsulation ML-KEM DOIT utiliser le rejet implicite sans branche observable. Le banc `rempart-ctcheck` DOIT couvrir la vérification de $\mathrm{Fin}_I$ et le déchiffrement du biscuit.

### 7.4. Autotests

Au démarrage : vecteurs connus (KAT) pour SHA-384, HMAC, HKDF, AES-256-GCM, P-384, ML-KEM-1024 (et ML-DSA-87 en profil CA) ; échec d'un test : refus de démarrer.

---

## 8. Propriétés de sécurité

Tableau 9 : propriétés visées et hypothèses minimales.

| Propriété | Mécanisme | Tient si |
|---|---|---|
| Authentification de R auprès de I | $ct_1$ vers $ek_R$ et $\mathrm{DH}(e_I, Q_R)$, confirmés par $\mathrm{Fin}_R$ | ML-KEM **ou** P-384 sûr |
| Authentification de I auprès de R | $ct_3$ vers $ek_I$ et $\mathrm{DH}(e_R, Q_I)$, confirmés par $\mathrm{Fin}_I$ | ML-KEM **ou** P-384 sûr |
| Authenticité de M1 (avant M3) | $\mathrm{DH}(s_I, Q_R)$ et $psk_I$ | P-384 sûr **ou** PSK secrète |
| Confidentialité persistante | $ct_2$ vers $ek_{eI}$ et $\mathrm{DH}(e_R, Qe_I)$ éphémères | ML-KEM **ou** P-384 sûr |
| Résistance KCI | jetons `es`/`se` à composante éphémère | idem |
| Masquage de l'identité de I | $c_{id}$ sous $K$ dérivée de $ct_1$ | ML-KEM **ou** P-384 sûr, y compris contre adversaire actif autre que R |
| Anti-rejeu | TAI64N + `bno`, engagés à M3 uniquement | — |
| Non-dégradation | suite unique, nom hachée dans $ck_0$ | — |
| Liaison (UKS, ré-encapsulation) | toutes les valeurs publiques dans $h$, $h$ en contexte de chaque clé | — |
| Résistance DoS | MAC1 avant asymétrique, cookie, répondeur sans état jusqu'à M3 | — |
| Répudiabilité | aucune signature dans le handshake | — |
| Post-compromission | chaînage de PSK (§6.4) | adversaire n'ayant pas observé un handshake |

Limites connues :

- L'identité de R n'est pas masquée contre un observateur disposant d'une liste de clés candidates (test de MAC1), comme dans WireGuard.
- Sans PSK, un adversaire disposant d'un CRQC peut forger M1 (le jeton `ss` est purement classique). L'effet est borné à un M2 inutile : aucune session n'est créée et $ts^{commit}_I$ n'avance pas sans $\mathrm{Fin}_I$ valide. En v2, l'horodatage est engagé dès M1 (`noise.c:318`), ce qui permet à un tel adversaire de bloquer un pair par un horodatage futur. La PSK est donc RECOMMANDÉE dans tout déploiement soumis à CNSA 2.0 ou à l'ANSSI.

---

## 9. Profils

### 9.1. Profil IK (défaut)

Clés statiques des pairs provisionnées hors bande, éventuellement vérifiées une fois par certificat ML-DSA-87 (`rempart-keygen`, `cert.c`). Messages : 3 349 / 3 461 / 224 octets.

### 9.2. Profil CA

Pour un répondeur ne connaissant pas les initiateurs à l'avance : $c_{id}$ est remplacé par $\mathrm{AEAD}(\mathrm{cert}_I)$ (certificat v3 ≈ 6,4 Ko, 6 fragments). R vérifie la signature ML-DSA-87 de l'autorité, la validité et la révocation, puis utilise $(Q_I, ek_I)$ du certificat. Le certificat v3 DOIT ajouter à la structure v2 : numéro de série (16 octets), usage (`initiator`/`responder`), identifiant de l'autorité ; durée de validité RECOMMANDÉE $\le$ 90 jours ; liste de révocation signée ML-DSA-87 distribuée hors bande.

### 9.3. Profil PQ seul (réservé)

`Rempart3_IKpsk1c_MLKEM1024_AES256GCM_SHA384` : composante ECDH retirée, $\mathrm{Hyb}$ réduit à ML-KEM. Destiné aux systèmes relevant de CNSS après 2030 si l'autorité exige l'exclusivité CNSA 2.0. Non conforme à la doctrine ANSSI actuelle.

---

## 10. Fragmentation

M1 et M2 sont découpés en 3 fragments Type 5. La charge utile par fragment passe de 1 120 à **1 184 octets** (en-tête 16 + charge 1 184 + MAC 32 = 1 232 octets, soit 1 280 octets avec les en-têtes IPv6 et UDP) afin que M2 (3 461 octets) tienne en $3 \times 1\,184 = 3\,552$ octets. M3 (224 octets) est émis sans fragmentation. L'obfuscation d'en-tête v2 s'applique sans changement aux types 1 à 6.

---

## 11. Écarts v2 → v3 et impact

Tableau 10 : modifications.

| # | v2 | v3 | Fichiers concernés |
|---|---|---|---|
| 1 | 2 messages, confirmation implicite de I par le premier paquet de données | 3 messages, $\mathrm{Fin}_R$ et $\mathrm{Fin}_I$ explicites | `noise.c`, `messages.h`, `timers.c` |
| 2 | Horodatage engagé à M1 | Engagé à M3, après $\mathrm{Fin}_I$ | `noise.c` |
| 3 | Répondeur avec état dès M1 | Biscuit, aucun état avant M3 | `noise.c`, `device.c`, nouveau `biscuit.c` |
| 4 | $ck$ seul pour les clés de transport | `ExpandLabel` avec transcript en contexte | `crypto_ops.c`, `keypair.c` |
| 5 | PSK en position 2 | Position 1 (après identification de I) | `noise.c` |
| 6 | $\mathrm{Fin}_R$ tronqué à 32 octets | 48 octets | `messages.h` |
| 7 | Nonce = compteur | $iv \oplus$ compteur | `crypto_ops.c` (`build_wireguard_nonce`) |
| 8 | Rekey après $2^{60}$ messages | $2^{28}$ | `constants.h` |
| 9 | Clé privée ML-KEM de 3 168 octets | Graine de 64 octets | `crypto_ops.c`, `rempart-keygen.c`, `config.c` |
| 10 | Pas de contrôle explicite de $ek$ | FIPS 203 §7.2 | `crypto_ops.c` |
| 11 | Fragment de 1 168 octets | 1 232 octets | `fragment.h` |
| 12 | Certificat v2 sans série ni usage | Certificat v3 | `cert.h`, `cert.c` |

---

## 12. Vérification

1. Modèle Tamarin (ou ProVerif) de §5 avant implémentation : authentification mutuelle injective, secret des clés de session, confidentialité persistante, KCI, masquage d'identité, en modélisant séparément la compromission de P-384, de ML-KEM et de la PSK, avec les notions de liaison de KEM de Cremers et al.
2. Vecteurs de test déterministes (graines fixées) pour M1, M2, M3, $ms$, $k_{I\to R}$, $k_{R\to I}$, publiés en annexe.
3. Tests de régression : rejeu de M1, de M3 (même biscuit), M3 avec biscuit expiré, $ek_{eI}$ hors module, point P-384 invalide, désynchronisation du chaînage de PSK.
4. `rempart-ctcheck` étendu (§7.3).

---

## Références

- NSA, *Commercial National Security Algorithm Suite 2.0*, CSA, 2022, et *CNSA 2.0 FAQ*.
- ANSSI, *Avis de l'ANSSI sur la migration vers la cryptographie post-quantique*, 2022 ; suivi 2023.
- BSI, *TR-02102-1 Kryptographische Verfahren: Empfehlungen und Schlüssellängen*, 2025.
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), 2024 ; SP 800-227, SP 800-56C r2, SP 800-38D ; IR 8547 (projet).
- RFC 8446 (TLS 1.3), RFC 5869 (HKDF) ; draft-ietf-tls-ecdhe-mlkem (`SecP384r1MLKEM1024`) ; draft-irtf-cfrg-aead-limits.
- T. Perrin, *The Noise Protocol Framework*, rév. 34.
- J. A. Donenfeld, *WireGuard: Next Generation Kernel Network Tunnel*, NDSS 2017.
- P. Schwabe, D. Stebila, T. Wiggers, *Post-Quantum TLS Without Handshake Signatures* (KEMTLS), CCS 2020.
- Y. Angel, B. Dowling, A. Hülsing, P. Schwabe, F. Weber, *Post Quantum Noise*, CCS 2022.
- A. Hülsing, K.-C. Ning, P. Schwabe, F. Weber, P. Zimmermann, *Post-quantum WireGuard*, IEEE S&P 2021 ; Rosenpass, 2023.
- C. Cremers, A. Dax, N. Medinger, *Keeping Up with the KEMs*, CCS 2024.
- S. Schmieg, *Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK*, 2024.
