# Examen — Sécurité des réseaux (T3014)

**Projet de conception d'examen** · EPHEC — Bachelier TI (Bac 3)
**Auteurs : Vanroy Théo (HE202534) & Diego Ducamp (HE202573)**

> Examen **pratique**, **2 h**, **sans accès à Internet**, réalisé sur la **VM d'examen fournie**.
> Barème **/20**. Le dossier commence, comme demandé, par la **liste des images Docker / programmes**
> de la VM (Partie A) et la **liste des sites autorisés** par le pare-feu (Partie B) ; l'énoncé remis
> à l'étudiant est la **Partie C**.

---

## Partie A — Environnement d'examen : images Docker & programmes de la VM

VM de base : **Kali Linux** (ou Ubuntu + outils), **6 Go RAM / 20 Go disque**, **Docker + docker-compose**,
toutes les **images pré-téléchargées** (examen offline). Les cibles se lancent via `~/exam/exam-up.sh`.

### A.1 — Programmes / outils installés

| Catégorie | Outils |
|---|---|
| Fichiers / forensics | `exiftool`, `file`, `strings`, `binwalk`, `p7zip-full`, `zbar-tools` (zbarimg), `steghide`, `base64`, `xxd` |
| Réseau / scan | `nmap` (+ scripts NSE), `netcat`, `tcpdump`, `tshark` / **Wireshark**, `dnsutils` (dig), `whois` |
| Énumération | `smbclient`, client **MariaDB/MySQL**, `snmp` (snmpwalk), `redis-tools` |
| Web | **Firefox**, **Burp Suite CE**, `curl`, `sqlmap`, `ffuf`, `wordlists` (rockyou) |
| Mots de passe | `john` (jumbo) **ou** `hashcat` |
| Attaques réseau | `python3-scapy` |
| Exploitation | **Metasploit Framework** (`msfconsole`, `searchsploit`), copie **hors-ligne de GTFOBins** |
| Ingénierie sociale | **SET** (`setoolkit`) |
| Défense / intégrité *(Ex6 bonus)* | `sha256sum` (coreutils), Wireshark / `tshark` (déjà listés), **annexe D3FEND imprimée** (les 7 tactiques, en fin d'énoncé) |
| Conteneurs | `docker`, `docker-compose` |

### A.2 — Images Docker des cibles (pré-chargées)

| Image | Rôle dans l'examen |
|---|---|
| `nginx:alpine` | site vitrine + fichiers « médiathèque » (Ex1 forensics) |
| `httpd:2.4.49` | serveur web **vulnérable** CVE-2021-41773 (Ex2) |
| `mysql:8.0`, image **Samba**, `tandrup/snmpsim`, `redis:7` | services à énumérer (Ex2) |
| `handsonsecurity/seed-ubuntu:large` | labo d'attaque réseau ARP/DNS/TCP (Ex3) |
| `bkimminich/juice-shop` | application web vulnérable (Ex4, Ex5-A) |
| image **cible interne SSH + SUID** (serveur « monté » avec `find` SUID) | escalade de privilèges (Ex5-B) |

> **Remarque de conception :** toutes les cibles sont **locales** (réseaux Docker), donc l'examen est
> entièrement réalisable **sans Internet**. L'OSINT « en ligne » du TP1 est remplacé par du **forensic
> de fichiers locaux** (métadonnées / stéganographie), évaluable hors-ligne.
>
> **Ex6 bonus (Blue team, TP7) :** aucune image à lancer. La capture `incident.pcapng` et son empreinte
> `incident.pcapng.sha256` sont des **fichiers fournis** dans `~/exam/files/`. Nous les avons générées à
> l'avance dans un labo Docker jetable (`nicolaka/netshoot`, script `ressources/generer_incident.sh`).

---

## Partie B — Pare-feu de la VM d'examen : sites autorisés (reste bloqué par défaut)

**Politique : `deny by default`.** Tout le trafic sortant est **bloqué**, sauf les destinations
ci-dessous. L'examen étant offline, **aucun site externe** n'est nécessaire.

| Destination autorisée | Pourquoi |
|---|---|
| `127.0.0.1` / `localhost` | cibles publiées en local (ex. Juice Shop `127.0.0.1:3001`) |
| Réseaux Docker de l'examen : `172.30.0.0/24`, `172.31.0.0/24`, `10.9.0.0/24` | cibles conteneurisées (scan, attaques, pivot) |
| `http://scoreboard.exam.local` (hôte local, résolu par `/etc/hosts`) | tableau CTF **local** pour déposer les flags (si utilisé) |

> **Tout le reste est bloqué** (Internet, mises à jour, dépôts, moteurs de recherche, IA). Les images
> Docker et les wordlists sont **pré-installées** avant l'examen. Règle de validation : `curl https://google.com`
> doit **échouer**, `curl http://127.0.0.1:3001` doit **réussir**.
>
> **D3FEND (`d3fend.mitre.org`) n'est volontairement pas autorisé**, même pour l'Ex6. L'annexe imprimée
> donne les **7 tactiques**, et c'est suffisant : le cours ne demande de connaître ni les identifiants
> (D3-…, T…) ni les noms des ~270 techniques. Et chaque site autorisé ouvre une brèche de plus dans le
> `deny by default`.

---

## Partie C — Énoncé de l'examen (à remettre à l'étudiant)

### Scénario
Vous êtes mandaté·e pour un **audit de sécurité de MegaCorp**. Tout se passe **dans votre VM**, sur des
**cibles fictives locales** (aucune vraie machine, aucun Internet). Lancez l'environnement :
`cd ~/exam && ./exam-up.sh` (vérifiez avec `docker ps` que les cibles sont up).

### Consignes générales
- **Durée : 2 h. Barème : /20.** Travaillez dans l'ordre que vous voulez.
- Pour **chaque** question, rendez : **(1)** une **capture d'écran** du moment clé, **(2)** la **commande**
  (ou la requête) utilisée, **(3)** une **explication** de 2-4 phrases. **C'est l'explication qui rapporte
  le plus de points** — une commande qui réussit sans explication ne vaut que la moitié.
- Déposez vos réponses dans `~/exam/rendu/` (un dossier par exercice) ; un flag `MEGA{...}` confirme
  seulement que vous avez *trouvé* (il ne remplace pas l'explication).
- Rappel légal : ces techniques ne se rejouent **que** sur les cibles de l'examen.

---

### Exercice 1 — Les fichiers parlent (forensics)  ·  /3  ·  ~15 min  *(séance OSINT)*
Les fichiers publics de MegaCorp sont dans `~/exam/files/` (une photo, un PDF, un logo PNG, un QR, un `notes.txt`).

1. **(1 pt)** Où se trouve le **siège** de MegaCorp ? Donnez une **adresse** (pas juste des chiffres) et
   dites **quelle commande** vous l'a donnée.
2. **(1 pt)** Un des fichiers **n'est pas seulement ce qu'il prétend être** et un autre contient une **chaîne
   encodée**. Récupérez les **deux flags** `MEGA{...}` cachés et indiquez la méthode.
3. **(1 pt)** *Expliquez* : quelle différence entre **encoder** et **chiffrer** ? Pourquoi **ne jamais se
   fier à l'extension** d'un fichier ? Que risque-t-on à publier une photo prise au téléphone ?

---

### Exercice 2 — Cartographier et énumérer le réseau  ·  /4  ·  ~25 min  *(séance Reconnaissance)*
Le réseau interne de MegaCorp est `172.30.0.0/24`.

1. **(1 pt)** Faites la **découverte d'hôtes** puis identifiez **services et versions**. Donnez la **carte**
   (IP, port, service, version). Une machine répond au ping mais le scan ne lui trouve **aucun port** :
   que concluez-vous, et **qu'avez-vous oublié de tester** ?
2. **(1 pt)** Un service est **invisible au scan par défaut**. Trouvez-le et expliquez **pourquoi** il
   n'apparaissait pas.
3. **(1 pt)** Énumérez le partage **SMB** `public` (invité) et lisez-y un document ; dites quelle **donnée
   sensible** fuite. Puis, distinguez : une lecture **en invité**, avec un **compte fourni**, et un
   **secret exposé** — lesquels avez-vous réellement *prouvés* ?
4. **(1 pt)** Un serveur web annonce une **version vulnérable**. Donnez la **CVE** probable, puis
   **prouvez** la faille (lecture d'un fichier hors de la racine web). *Expliquez* : votre preuve
   démontre-t-elle un **shell** ? Pourquoi `%2e` ?

---

### Exercice 3 — Attaque réseau (au choix)  ·  /3  ·  ~20 min  *(séance Attaques réseau)*
Le labo `10.9.0.0/24` est lancé. **Choisissez UNE** des trois attaques et réalisez-la :

- **(A) ARP + MITM** : empoisonnez le cache d'une victime, placez-vous au milieu et **capturez des
  identifiants Telnet en clair**. Montrez le cache ARP **avant/après**.
- **(B) DNS cache poisoning** : faites en sorte qu'un `dig` depuis la machine utilisateur renvoie **la
  fausse adresse** de l'attaquant.
- **(C) SYN flood** : saturez la file d'attente de la victime et montrez qu'un **utilisateur légitime ne
  peut plus se connecter**, puis que la connexion **redevient possible** à l'arrêt.

Dans **tous les cas**, *expliquez* : **sur quelle confiance** repose le protocole trompé, **une défense**,
et **quel pilier CIA** (Confidentialité / Intégrité / Disponibilité) est menacé.

---

### Exercice 4 — Sécurité web : injection  ·  /4  ·  ~25 min  *(séance Web/OWASP 1)*
Cible : `http://127.0.0.1:3001`.

1. **(1,5 pt)** **Connectez-vous en administrateur sans son mot de passe** (SQL injection sur le login).
   Montrez la requête modifiée et la réponse.
2. **(1,5 pt)** Via la recherche produits, faites une **UNION** pour lire une table qui ne devrait pas
   s'afficher (par ex. les comptes). Indiquez **comment vous avez trouvé le nombre de colonnes**.
3. **(1 pt)** Déclenchez une **XSS**. *Expliquez* : **qui envoie le code, qui l'exécute et où** ? Quelle
   différence entre une XSS **réfléchie** et **stockée** ? Donnez **la défense** (côté dev).

---

### Exercice 5 — Contrôle d'accès & escalade de privilèges  ·  /4  ·  ~25 min  *(séances Web/OWASP 2 + Exploitation)*

**Partie A — Contrôle d'accès (2 pts)** — sur `http://127.0.0.1:3001`, réalisez **au choix** :
- une **IDOR** (accéder à une ressource d'un autre utilisateur), **ou**
- une **élévation de privilège** à l'inscription (**mass assignment** d'un champ `role`), **ou**
- l'usurpation d'identité via un **JWT `alg:none`**.

*Expliquez* **ce que le serveur aurait dû vérifier**.

**Partie B — Escalade locale (2 pts)** — vous disposez d'un **shell utilisateur** sur `172.31.0.10`
(SSH `student` / `student`). Listez les **binaires SUID**, repérez **celui qui n'a rien à faire là**, et
utilisez-le (aide : **GTFOBins**) pour **devenir root** et lire `/root/flag.txt`. *Expliquez* **pourquoi**
ce binaire SUID donne root, puis **la parade et le risque résiduel**.

---

### Exercice 6 — Défendre : lire une capture *(bonus)*  ·  /2  ·  ~15 min  *(séance Blue team)*
*Facultatif : à faire si vous avez fini le reste. Pendant la nuit, le SOC de MegaCorp a enregistré le
trafic du **serveur intranet** : `~/exam/files/incident.pcapng`. L'empreinte annoncée se trouve dans
`incident.pcapng.sha256`, **dans le même dossier**. Pour D3FEND, utilisez l'annexe en fin d'énoncé.*

1. **(0,5 pt)** **Avant** d'ouvrir la capture, vérifiez son empreinte SHA-256. *Expliquez* : l'empreinte
   est livrée **à côté** du fichier. Que prouve la comparaison, et que **ne** prouve-t-elle **pas** ?
2. **(1 pt)** Lisez la capture **comme un défenseur**. Quelles machines se parlent ? Laquelle a une
   activité **anormale**, et que fait-elle (une phrase **avec la preuve**) ? Combien de ports
   différents vise-t-elle, et en combien de temps ? Lesquels répondent, et que veut dire chaque type
   de réponse ? Dans quelle **tactique ATT&CK** rangez-vous cette activité, **compte tenu de l'endroit
   d'où elle part** ?
3. **(0,5 pt)** Proposez **une parade D3FEND qui l'aurait vue** et **une qui en aurait limité la
   portée**, chacune avec sa **tactique**. Donnez ensuite **une limite** de D3FEND.

---

### QCM théorique  ·  /2  ·  ~10 min
*Une seule bonne réponse par question.*

1. Laquelle **nécessite une clé** pour être inversée ? a) base64 b) chiffrement c) hachage MD5 d) l'extension du fichier
2. Un **SYN flood** menace surtout : a) la confidentialité b) l'intégrité c) la disponibilité
3. La reconnaissance **passive** : a) scanne les ports b) lit des sources publiques sans toucher la cible c) exploite une CVE
4. Les **SYN cookies** protègent parce que le serveur : a) chiffre le SYN b) n'alloue aucun état avant l'ACK c) bloque l'IP
5. Un jeton **JWT `alg:none`** doit être : a) accepté s'il est valide b) rejeté c) rechiffré
6. **DMARC `p=none`** : a) bloque l'usurpation b) ne fait que surveiller (n'empêche rien) c) chiffre le mail
7. Une **IDOR** relève de la catégorie de l'**OWASP Top 10 2025** : a) A01 Broken Access Control b) A05 Injection c) A04 Cryptographic Failures
8. Un binaire **SUID `find`** donne root car : a) find est chiffré b) son `-exec` hérite de l'euid du propriétaire (root) c) find ouvre un port
9. Un fichier et son empreinte SHA-256 sont téléchargés **sur le même site**, et les 64 caractères concordent. Cela prouve : a) que le fichier vient bien de son auteur b) que le fichier ne contient pas de malware c) que vous avez le même fichier que celui qui a servi au calcul
10. Un poste **interne déjà compromis** scanne les serveurs de son propre réseau. Tactique ATT&CK : a) Discovery b) Reconnaissance c) Impact

---

### Barème récapitulatif

| Exercice | Thème (séance) | Points | Temps |
|---|---|---|---|
| Ex1 | Forensics de fichiers (OSINT) | 3 | ~15 min |
| Ex2 | Reconnaissance & énumération | 4 | ~25 min |
| Ex3 | Attaque réseau (ARP/DNS/SYN) | 3 | ~20 min |
| Ex4 | Web : injection (SQLi, XSS) | 4 | ~25 min |
| Ex5 | Contrôle d'accès + escalade | 4 | ~25 min |
| QCM | Théorie | 2 | ~10 min |
| **Total** | **6 séances couvertes** | **/20** | **~120 min** |
| *Ex6 (bonus)* | *Défendre : capture + D3FEND (Blue team)* | *+2* | *~15 min, si temps* |

*Dans chaque exercice, la **réussite technique** vaut ~40 % des points et l'**explication** ~60 %
(cohérent avec l'esprit du cours : on évalue la compréhension, pas la récitation de commandes).
L'Ex6 est un **bonus** : il permet de rattraper des points perdus ailleurs, mais **la note reste
plafonnée à 20**.*

---

### Annexe — D3FEND en bref *(pour l'Ex6, aucun accès au site)*

D3FEND (MITRE) est le pendant défensif d'ATT&CK : la matrice des **parades**. Elle relie une attaque à
ses parades **par les artefacts** qu'elles touchent toutes les deux (un compte, un fichier, du trafic…).
Ses parades sont rangées en **7 tactiques** :

| Tactique | L'idée | Exemples de parades |
|---|---|---|
| **Model** | savoir ce qu'on défend (l'inventaire) | inventaire des nœuds réseau, cartographie des flux autorisés |
| **Harden** | rendre l'attaque plus dure, **avant** qu'elle arrive | MFA, mise à jour logicielle, politique de mots de passe |
| **Detect** | **voir** l'attaque | analyse du trafic réseau, connexion d'un compte à une heure ou depuis un lieu inhabituels |
| **Isolate** | **limiter** ce qu'elle atteint | filtrage du trafic entrant, segmentation réseau |
| **Deceive** | tromper l'attaquant | leurre : faux service, faux identifiant, honeynet |
| **Evict** | mettre l'attaquant **dehors** | verrouiller un compte, révoquer un identifiant |
| **Restore** | revenir à la normale | restaurer un fichier, une image disque, une configuration |

*Vous n'avez pas à connaître les identifiants (D3-…, T…). Pour l'Ex6, il suffit de nommer la parade avec
vos mots et de donner sa **tactique**.*
