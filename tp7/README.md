# TP7 — Défendre : lire une capture, choisir des parades D3FEND

**Vanroy Théo — `HE202534`**
**Cadre :** je passe du côté **défenseur**. La capture réseau est **publique** (Chris Sanders,
*Practical Packet Analysis*), fournie pour l'entraînement — **on lit, on n'attaque rien**. Outils :
`sha256sum`/`Get-FileHash`, `tshark`, et le site **D3FEND** (`d3fend.mitre.org`), le pendant défensif
d'ATT&CK publié par MITRE.

> La question du TP : *toute l'année j'ai attaqué — qu'est-ce qui m'aurait arrêté ?*

---

## Mission 0 — Vérifier l'empreinte avant d'ouvrir

Avant d'ouvrir le fichier, je vérifie son **SHA-256** (le prof a publié l'empreinte de référence).

![SHA-256](captures/01-sha256.png)

- `sha256sum capture.pcapng` → `3ef7a9011bcc…400aa58` ; le script `traces.sh` confirme **« empreinte
  vérifiée »**. Les **64 caractères** sont identiques (la casse ne compte pas).

> **Ce que ça prouve :** j'ai **le même fichier que le prof**, au bit près (un seul bit changé → toute
> l'empreinte change). **Ce que ça ne prouve pas :** que le fichier vient **de l'auteur** — pour ça il
> faudrait une empreinte publiée par l'auteur, **par un autre canal**, idéalement **signée**.

---

## Mission 1 — Lire la capture comme un défenseur

Outil : `tshark` (équivalent Wireshark ; `-z conv,ip` = *Statistics > Conversations*).

**Qui parle, qui commence ?**

![Conversations](captures/02-conversations.png)

- **Une seule** conversation IP : **172.16.0.8 ↔ 64.13.134.52** (2011 paquets en ~23 s). C'est
  **172.16.0.8** qui commence (paquet n°1 = SYN). Elle **envoie 1994 paquets** et n'en **reçoit que 17**.
- `172.16.0.8` est **privée** (RFC 1918) ; `64.13.134.52` est **publique** → `whois` = *Titan Networks*,
  l'hébergeur de **`scanme.nmap.org`** (le serveur que le projet Nmap met à disposition pour être scanné).

**Que fait-elle ?** → **172.16.0.8 réalise un scan de ports TCP SYN (« semi-ouvert », comme `nmap -sS`).**
Preuve : elle n'envoie **que des SYN** (aucune poignée de main n'est jamais terminée), chaque SYN vise
un **port différent** depuis le **même port source**.

**Combien de ports, et qui répond ?**

![Ports et réponses](captures/03-ports-reponses.png)

| Réponse de la cible | Ports | Sens |
|---|---|---|
| **SYN/ACK** | **22, 53, 80** | **ouvert** : un service écoute |
| **RST/ACK** | **25, 70, 113, 31337** | **fermé** : la machine est là, mais rien n'écoute |
| **rien** | **993 ports** | **filtré** : un pare-feu jette le SYN en silence |

→ **1000 ports** sondés en **~5,14 s**. La cible ne renvoie que **17 paquets**.

**Tactique ATT&CK.** Deux sont possibles pour un scan :
- **Reconnaissance — T1595 *Active Scanning*** : scan **depuis l'extérieur**, avant tout accès ;
- **Discovery — T1046 *Network Service Discovery*** : le même scan **depuis une machine déjà
  compromise à l'intérieur**.

**Ici c'est la Reconnaissance (T1595).** Ce qui compte, c'est la **position du scanner** : la cible est
un serveur **public sur Internet**, le scanner n'est pas dans son réseau (l'IP source est privée juste
parce que la capture est prise côté scanner, derrière un NAT). *(Lien avec l'année : mon scan de la DMZ
au TP2 = Reconnaissance ; mon scan de l'interne **à travers le pivot** au TP6 = Discovery.)*

---

## D3FEND sur mon scan

Dans l'**Offensive Lookup** de D3FEND, je tape la technique **T1595** :

![D3FEND T1595 — aucune parade](captures/04-d3fend-T1595-aucune-parade.png)

- Résultat : **« There are no artifacts defined on this offensive technique (yet) »** → **aucune parade
  proposée** (même chose pour T1046). C'est une **limite** de D3FEND : il relie une attaque à ses
  parades **par les artefacts** (un compte, un fichier, du trafic). Pas d'artefact défini → le lookup
  ne propose rien, même si des parades existent.

Autre limite, avec **T1110** (brute force) :

![D3FEND T1110 — 27 parades sans priorité](captures/05-d3fend-T1110-27-parades.png)

- Là, D3FEND renvoie **~27 parades**… mais **sans aucune priorité** : rien ne dit que la MFA compte
  plus que les autres. Beaucoup de pistes, aucun classement.

À la main dans la matrice, je trouve quand même la parade qui aurait **vu** mon scan :

![Connection Attempt Analysis = Network Scan Detection](captures/06-d3fend-network-scan-detection.png)

- **Connection Attempt Analysis (D3-CAA)**, tactique **Detect**, synonyme **« Network Scan Detection »** :
  elle analyse les **connexions qui échouent**. Ici, 993 SYN sans réponse + 4 RST venant d'**une seule
  source en 5 s** = exactement la signature d'un scan. (Et le **filtrage** déjà en place — 993 ports
  filtrés — est une parade **Isolate** : elle ne voit pas le scan, mais **réduit ce qu'il rapporte**.)

---

## Mission 2 — Colonial Pipeline (2021) : mes 4 parades, puis MITRE

**L'attaque.** Entrée par un **compte VPN dormant** avec un **mot de passe compromis, sans MFA** (T1133
+ T1078) → session dans l'IT → ransomware **DarkSide**, **chiffrement** de l'IT (T1486) → arrêt
préventif de l'oléoduc **5 jours**, rançon **~4,4 M$**.

**Mes 4 parades (écrites avant d'ouvrir le graphe MITRE) :**

| # | Parade D3FEND | Tactique | Étape cassée |
|---|---|---|---|
| 1 | **Multi-factor Authentication** | **Harden** | E1 (l'entrée) : le mot de passe volé ne suffit plus pour ouvrir le VPN |
| 2 | **User Geolocation Logon Pattern Analysis** | **Detect** | E1→E2 : un compte dormant qui se connecte d'un lieu/heure inhabituels déclenche une alerte **avant** le chiffrement |
| 3 | **Network Isolation** (segmentation IT/OT) | **Isolate** | E3→E4 : le chiffrement de l'IT n'atteint pas l'OT → plus besoin d'arrêter l'oléoduc |
| 4 | **Restore Disk Image / Restore File** (sauvegardes hors ligne) | **Restore** | E4 : on reconstruit l'IT au lieu de payer la rançon |

**4 tactiques différentes (Harden, Detect, Isolate, Restore) = défense en profondeur.**

> **Celle qui, à elle seule, aurait bloqué l'entrée : la MFA (Harden).** L'attaquant n'avait **qu'un
> mot de passe** ; avec un second facteur, il n'ouvre pas le VPN, et tout le reste (chiffrement, arrêt,
> rançon) n'arrive jamais.

**Comparaison avec le graphe de MITRE** (D3FEND, page OT) :

![Graphe MITRE Colonial Pipeline](captures/07-colonial-graphe-mitre.png)

- **Les miennes qui y sont :** la **MFA** (reliée au *User Account* par « authenticates ») ; ma
  segmentation IT/OT correspond à leur **Directional Network Link** (« isolates » l'*OT Network*).
- **Celle de MITRE qui m'a échappé :** **Account Locking (Evict)** — désactiver le compte VPN dormant —
  et surtout tout le **Model** (**Network Node Inventory** sur le VPN) : le VPN était *« thought to be
  out of service and not properly monitored »*. Avant de défendre, il faut **savoir ce qu'on a**.
- **La mienne absente mais pertinente :** le **Restore** — il n'y a **aucune** parade Restore dans le
  graphe, alors que des sauvegardes hors ligne évitent de dépendre de la clé de l'attaquant.

**Comment D3FEND relie attaque et parade :** par un **artefact commun**. Ici *User Password Compromise*
→ **User Account** ← *MFA* / *Account Locking*. Une parade « casse » une étape quand elle agit sur
l'artefact dont cette étape a besoin.

---

## Bonus — NotPetya (2017)

**L'attaque :** mise à jour piégée de M.E.Doc (supply chain, T1195.002) → vol d'identifiants (Mimikatz)
→ propagation **EternalBlue/EternalRomance** (SMBv1) + PsExec → **wiper** déguisé en ransomware (MBR/MFT,
aucune clé).

| # | Parade | Tactique | Étape cassée | Dans le graphe MITRE ? |
|---|---|---|---|---|
| 1 | **Software Update** (patch MS17-010) | Harden | propagation EternalBlue | oui |
| 2 | **Broadcast Domain Isolation** | Isolate | un poste ne joint plus le SMB des autres | non (MITRE isole l'OT) |
| 3 | **Administrative Network Activity Analysis** | Detect | rafale de PsExec/WMI depuis un poste comptable | proche |
| 4 | **Restore Disk Image** | Restore | wiper : seules des images hors ligne permettent de repartir | non |

![Graphe MITRE NotPetya](captures/08-notpetya-graphe-mitre.png)

- **Celle de MITRE qui m'a échappé :** **Service Binary Verification (Detect)** sur M.E.Doc (comparer la
  mise à jour à une source de vérité) — la **seule parade du graphe qui vise l'entrée** (la supply chain).
- Comme pour Colonial, **aucune parade Restore** dans le graphe, alors qu'un wiper ne laisse **que** les
  sauvegardes.

---

## À retenir (examen)

1. **Placer une parade D3FEND** face à une étape ATT&CK = donner sa **tactique** (Model, Harden, Detect,
   Isolate, Deceive, Evict, Restore) + **ce qu'elle casse**.
2. **Lire une capture :** qui envoie / combien / ce qui part et revient (SYN/ACK = ouvert, RST = fermé,
   rien = filtré) ; puis la tactique **selon d'où part le scan** (extérieur = Reconnaissance T1595 ;
   interne compromis = Discovery T1046).
3. **D3FEND relie attaque et parades par les artefacts**, avec 3 limites : une **technique sans parade**
   (T1595), un **lien qui rate l'essentiel**, et **aucune priorité** (T1110 : 27 parades à plat).
4. **SHA-256 :** comparer les 64 caractères ; prouve « même fichier que celui du calcul » — pas qu'il
   vient de l'auteur, sauf empreinte signée par un autre canal.
