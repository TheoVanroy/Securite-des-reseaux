# Corrigé & grille de correction — Examen Sécurité des réseaux (T3014)

**Auteurs : Vanroy Théo (HE202534) & Diego Ducamp (HE202573)** · *document enseignant — ne pas distribuer aux étudiants*

> Principe de notation : **réussite technique ≈ 40 %**, **explication ≈ 60 %**. Une bonne commande sans
> explication correcte ne vaut que la moitié des points de l'item.

---

## Exercice 1 — Les fichiers parlent  ·  /3

**1.1 Siège (1 pt).** `exiftool photo.jpg` affiche, en plus de **GPS Position** (≈ 50,6690 N, 4,6110 E),
les champs d'adresse **Location**, **City** et **Country** que la photo porte dans ses métadonnées.
L'adresse se lit donc directement, sans Internet : **Rue du Pare-Feu 42, 1348 Louvain-la-Neuve,
Belgique** (adresse fictive). *Attendu :* l'adresse (rue + ville) et la commande `exiftool`. — 0,5
commande / 0,5 adresse correcte.

**1.2 Deux flags (1 pt).**
- *Fichier piégé :* `file logo.png` répond « PNG image data », car `file` ne lit que le **début** du
  fichier. C'est `binwalk logo.png` qui montre un **ZIP collé après la fin du PNG** (après le bloc IEND).
  `unzip logo.png` (ou `7z x logo.png`) donne `secret.txt` = `MEGA{un_png_peut_cacher_un_zip}`. (0,5)
- *Chaîne encodée :* dans `notes.txt`, une chaîne **base64** → `base64 -d` →
  `MEGA{encoder_n_est_pas_chiffrer}`. (0,5)

**1.3 Explication (1 pt).**
- **Encoder ≠ chiffrer** : le base64 se **décode sans clé** (réversible par tous) ; chiffrer exige une
  **clé**. (0,4)
- **Extension non fiable** : l'extension n'est qu'un **nom**. `file` lit le **contenu**, mais seulement
  son début, et un fichier peut en **cacher un autre** (ici un ZIP dans un `.png`). (0,3)
- **Photo de téléphone** : embarque le **GPS (EXIF)** → fuite la localisation ; parade `mat2`. (0,3)

---

## Exercice 2 — Cartographier et énumérer  ·  /4

**2.1 Carte + hôte « sans port » (1 pt).** `nmap -sn 172.30.0.0/24` (hôtes) puis `nmap -sV <ip>` (versions).
Carte attendue :

| IP | Port | Service / version |
|---|---|---|
| 172.30.0.10 | 80/tcp | Apache httpd **2.4.49** |
| 172.30.0.11 | 3306/tcp (+ 6379/tcp, vu seulement avec `-p-`, cf. 2.2) | MySQL 8.0 (+ Redis 7) |
| 172.30.0.12 | 139/tcp, 445/tcp | Samba smbd 4.x |
| 172.30.0.13 | **aucun port TCP** ; 161/udp | SNMP |

L'hôte « vivant mais aucun port » est **172.30.0.13** : le scan par défaut ne teste **qu'une sélection de
1000 ports TCP**. Il fallait **tester l'UDP** : `nmap -sU -p 161 172.30.0.13` → SNMP ouvert, puis
`snmpwalk -v2c -c public 172.30.0.13`. (« hôte vivant » ≠ « service exposé ».) (0,5 carte / 0,5
explication)

**2.2 Service invisible (1 pt).** **Redis sur 172.30.0.11, port 6379/tcp.** Il est invisible au scan par
défaut car **6379 ne fait pas partie des 1000 ports TCP** que Nmap teste sans option. Trouvé avec
`nmap -p- 172.30.0.11`, confirmé avec `redis-cli -h 172.30.0.11 ping` → `PONG`. (0,5 trouvé / 0,5
pourquoi)

**2.3 SMB + conditions d'accès (1 pt).** `smbclient -L //172.30.0.12 -N` puis
`smbclient //172.30.0.12/public -N` → `get policy.txt`. Le document contient le **compte de sauvegarde
`svc_backup` et son mot de passe `Backup2026!` en clair**. (0,5)
Distinction attendue (0,5) :
- **lecture en invité** : **prouvée** (accès sans identifiants) ;
- **secret exposé** : **prouvé** (un mot de passe est écrit en clair dans un partage public) ;
- **compte fourni** : **non prouvé**. Lire un mot de passe ne prouve pas que le compte existe ni qu'il
  fonctionne, tant qu'on ne s'est pas connecté avec (`smbclient -U svc_backup`).

**2.4 CVE + path traversal (1 pt).** Bannière **Apache 2.4.49** → **CVE-2021-41773**. Preuve :
`curl --path-as-is '.../icons/.%2e/.%2e/.%2e/.%2e/etc/passwd'` → contenu de `/etc/passwd`. Explication :
cela prouve une **lecture de fichier**, **pas** un shell ; `%2e` = **encodage** d'un point pour contourner
le filtre (lien avec « encoder n'est pas chiffrer »). (0,5 preuve / 0,5 explication)

---

## Exercice 3 — Attaque réseau (au choix)  ·  /3
*Barème commun : réalisation 1,5 pt · explication (confiance trompée + défense + pilier CIA) 1,5 pt.*

- **(A) ARP + MITM.** Scapy envoie de fausses réponses ARP → le **cache de la victime** associe l'IP de la
  passerelle/pair à la **MAC de l'attaquant** (montrer **avant/après** avec `arp -n`) ; avec
  `ip_forward=1`, MITM → **capture Telnet** (login/mot de passe en clair). *Confiance :* ARP **n'authentifie
  personne**. *Défense :* Dynamic ARP Inspection, chiffrer (SSH). *CIA :* **C + I**.
- **(B) DNS poisoning.** L'attaquant **sniffe** la requête et renvoie une **fausse réponse plus rapide** ;
  `dig` côté victime renvoie l'**IP de l'attaquant**. *Confiance :* DNS (sans DNSSEC) croit la **1ʳᵉ
  réponse** valide. *Défense :* **DNSSEC**, port source aléatoire. *CIA :* **I**.
- **(C) SYN flood.** Scapy envoie des SYN à **IP sources aléatoires** → file **SYN_RECV** saturée → un
  utilisateur légitime **ne peut plus se connecter** (puis de nouveau à l'arrêt). *Confiance :* TCP **alloue
  un état dès le SYN**. *Défense :* **SYN cookies**. *CIA :* **D**.

---

## Exercice 4 — Web : injection  ·  /4

**4.1 SQLi login (1,5 pt).** Email = `' OR 1=1--` (ou `admin@…'--`) → la condition devient **toujours
vraie** et `--` **commente** la vérification du mot de passe → session **admin**. (0,75 réussite / 0,75
explication « saisie concaténée au SQL, exécutée côté base »)

**4.2 UNION (1,5 pt).** Trouver le **nombre de colonnes** via `ORDER BY n` ou l'**erreur** (« same number
of result columns ») ; puis `UNION SELECT …` plaçant e-mail/hash dans les colonnes affichées. (0,75 /
0,75 — nombre de colonnes justifié)

**4.3 XSS (1 pt).** Payload réfléchi ou stocké. Explication attendue : **l'utilisateur envoie** le code, **le
navigateur l'exécute** ; **réfléchie** = dans **ma** page (depuis mon URL) ; **stockée** = chez **un autre**
utilisateur (enregistrée côté serveur) → plus grave. **Défense :** **encodage en sortie** selon le contexte
(+ CSP, cookies HttpOnly). (0,5 réussite / 0,5 explication)

---

## Exercice 5 — Contrôle d'accès & escalade  ·  /4

**5.A Contrôle d'accès (2 pts).**
- **IDOR** : accéder à l'objet d'un autre via son identifiant → *le serveur aurait dû vérifier, à chaque
  requête, que l'objet appartient à l'utilisateur.*
- **Mass assignment** : ajouter `"role":"admin"` à l'inscription → *le champ `role` doit être fixé côté
  serveur (liste blanche des champs acceptés).*
- **JWT `alg:none`** : jeton forgé sans signature accepté → *la signature doit être vérifiée côté serveur ;
  un `alg:none` doit être rejeté.*

(1 pt réussite / 1 pt « ce que le serveur aurait dû vérifier »)

**5.B Escalade SUID (2 pts).** `find / -perm -4000 -type f 2>/dev/null` → repérer **`find`** (anormal).
Escalade (**GTFOBins**) : `find . -exec /bin/sh -p \;` → `id` montre **euid=0(root)** → lecture
`/root/flag.txt` = `MEGA{suid_find_donne_root}`. Explication : `find` **SUID root** s'exécute avec l'**euid du propriétaire (root)** et son
`-exec` en **hérite** (`-p` garde les privilèges). **Parade :** moindre privilège, **audit des SUID**,
`no_new_privs`. **Risque résiduel :** un autre binaire SUID/GTFOBins, ou une faille **noyau** (LPE).
(1 pt root obtenu / 1 pt explication + parade + risque résiduel)

---

## Exercice 6 (bonus) — Défendre : lire une capture  ·  +2 *(note plafonnée à 20)*

*Valeurs **réelles** de `ressources/incident.pcapng`, générée par `ressources/generer_incident.sh`
(2032 paquets, 10,2 s). Pour un examen blanc, régénérer le fichier puis relever les nouvelles valeurs :
l'empreinte et les temps changent, la structure reste la même.*

**6.1 Empreinte (0,5 pt).** `sha256sum incident.pcapng` (ou `sha256sum -c incident.pcapng.sha256`,
ou `Get-FileHash` sous Windows) → `1a4a2bb9…f81df82b`. Les 64 caractères sont identiques, donc c'est
bien le même fichier. (0,2)
*Explication attendue (0,3) :* la comparaison prouve que j'ai **le même fichier que celui qui a servi
au calcul**. Elle ne prouve **pas** son authenticité. L'empreinte est livrée **à côté** du fichier :
quelqu'un qui remplace le fichier peut remplacer l'empreinte en même temps. Pour prouver la
provenance, il faut une empreinte **de l'auteur**, venue **par un autre canal**, idéalement
**signée**. Un seul bit modifié change toute l'empreinte.

**6.2 Lecture de la capture (1 pt).** *Statistics > Conversations / Endpoints* (ou `tshark -z conv,ip`) :

| Machine | Rôle | Preuve |
|---|---|---|
| **172.30.0.20** | serveur intranet (là où la capture est prise) | présent dans toutes les conversations |
| **172.30.0.30** | poste **légitime** | 3 connexions TCP complètes vers le port 80 (`GET /` → `200 OK`), 30 paquets |
| **172.30.0.66** | poste **anormal** | **2002 paquets** en **1,10 s** (de t = 6,51 s à t = 7,62 s) |

- **Ce qu'il fait :** **172.30.0.66 fait un scan de ports TCP SYN (semi-ouvert) du serveur
  intranet.** Preuves : **1001 SYN** vers **1000 ports différents**. 1000 partent du port source
  50025 ; la relance vers 3306 part du port 50027. Les fenêtres font 1024 et le TTL varie, ce qui est la signature d'un paquet fabriqué par
  Nmap. Il **ne termine jamais** une poignée de main : ses 2 seuls paquets non-SYN sont des **RST**.
- **Combien, en combien de temps :** **1000 ports en ~1,1 s**. Seul 3306 est sondé deux fois (relance
  d'un port resté sans réponse).
- **Qui répond, et ce que ça veut dire :**
    - **SYN/ACK sur 22 et 80** → **ouverts**. Le scanner coupe aussitôt avec un **RST** : c'est le
    « semi-ouvert ».
    - **RST/ACK sur 997 ports** → **fermés** : la machine est là, mais rien n'écoute.
    - **Rien sur 3306** → **filtré** : un pare-feu jette le paquet en silence (ici `iptables DROP`).
- **Tactique ATT&CK : Discovery** (T1046 *Network Service Discovery*), **pas Reconnaissance**. Le scan
  part d'un **poste interne** (172.30.0.66) **du même réseau** que la cible : l'attaquant est déjà
  dedans et cartographie les services autour de lui. Le **même scan** lancé **depuis Internet**
  contre la cible serait de la Reconnaissance (T1595).
- *Barème :* machines + rôle (0,2) · phrase + preuve (0,2) · chiffres (0,2) · sens des 3 réponses (0,2)
  · **tactique justifiée par l'origine** (0,2). Si l'étudiant écrit « Discovery » sans dire d'où part
  le scan, il n'a que la moitié de l'item.

**6.3 Parades D3FEND (0,5 pt).** Réponses acceptées, entre autres :

- **Vue (Detect)** : *Connection Attempt Analysis* (« network scan detection » : une source, ~1000
  connexions échouées en 1 s) ou *Network Traffic Analysis*. (0,15)
- **Portée limitée (Isolate)** : *Inbound Traffic Filtering* ou une **segmentation** entre postes et
  serveurs. Un poste de travail n'a besoin que du port 80 de l'intranet. La capture montre déjà le
  principe : 3306 est filtré, donc le scanner n'apprend rien sur ce port. (0,15)
- *Aussi accepté :* **Evict** (isoler ou verrouiller le compte du poste compromis), **Deceive** (un
  faux service qui alerte dès qu'on le touche).
- **Une limite de D3FEND** (0,2), au choix :
    - **une technique sans parade** : l'*Offensive Lookup* de T1046 (et de T1595) ne renvoie
      **aucune** parade, car aucun artefact n'est défini ;
    - **des liens automatiques qui ratent l'essentiel** ;
    - **aucune priorité** entre les parades proposées.

---

## QCM  ·  /2  — *0,2 pt par bonne réponse (10 questions)*

| Q | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|---|---|
| **Réponse** | **b** | **c** | **b** | **b** | **b** | **b** | **a** | **b** | **c** | **a** |

*Q9 : l'empreinte vient du même endroit que le fichier, elle prouve « même fichier », pas l'auteur.
Q10 : scan depuis un poste interne compromis = **Discovery** (depuis l'extérieur, ce serait de la
Reconnaissance).*

---

## Récapitulatif des points

| Exercice | Points | Séance couverte |
|---|---|---|
| Ex1 Forensics | /3 | OSINT (séance 1) |
| Ex2 Reconnaissance | /4 | Reconnaissance (séance 2) |
| Ex3 Attaque réseau | /3 | Attaques réseau (séance 3) |
| Ex4 Injection web | /4 | Web/OWASP 1 (séance 4) |
| Ex5 Accès + escalade | /4 | Web/OWASP 2 (séance 5) + Exploitation (séance 6) |
| QCM | /2 | transversal |
| **Total** | **/20** | **6 séances** |
| *Ex6 Défendre (bonus)* | *+2, note plafonnée à 20* | *Blue team / détection (séance 7, hors des 6 obligatoires)* |

---

## Annexe — Fiche technique : ce que `exam-up.sh` doit lancer

*Les valeurs ci-dessous sont celles du corrigé : les respecter pour qu'il reste exact.*

| Réseau | Machine | Image | Configuration |
|---|---|---|---|
| `172.30.0.0/24` (Ex2) | 172.30.0.10 | `httpd:2.4.49` | mettre `Require all granted` sur `<Directory />` dans `httpd.conf`, sinon la preuve de l'Ex2.4 renvoie **403** |
| | 172.30.0.11 | `mysql:8.0` + `redis:7` | Redis partage le réseau du conteneur MySQL (`network_mode: "service:mysql"`), port 6379 par défaut |
| | 172.30.0.12 | image Samba | partage `public` en invité, contenant `policy.txt` (compte `svc_backup` / `Backup2026!`) |
| | 172.30.0.13 | `tandrup/snmpsim` | SNMP 161/udp, communauté `public`, aucun port TCP |
| `10.9.0.0/24` (Ex3) | labo SEED | `handsonsecurity/seed-ubuntu:large` | les 3 labos SEED (ARP, DNS, SYN) utilisent tous ce réseau : les réunir dans **un seul** `docker-compose` |
| `127.0.0.1:3001` (Ex4, Ex5-A) | — | `bkimminich/juice-shop` | `-p 127.0.0.1:3001:3000` |
| `172.31.0.0/24` (Ex5-B) | 172.31.0.10 | image SSH + SUID | utilisateur `student` / `student`, `chmod u+s /usr/bin/find`, `/root/flag.txt` = `MEGA{suid_find_donne_root}` lisible par root seul |
| local | — | `nginx:alpine` | site vitrine publié sur `127.0.0.1:8080`, hors de `172.30.0.0/24` (il n'apparaît donc pas dans la carte de l'Ex2) |

**Fichiers de `~/exam/files/` :**
- `photo.jpg` : GPS + adresse dans les métadonnées :
  `exiftool -GPSLatitude=50.6690 -GPSLatitudeRef=N -GPSLongitude=4.6110 -GPSLongitudeRef=E
  -XMP-iptcCore:Location="Rue du Pare-Feu 42, 1348 Louvain-la-Neuve" -XMP-photoshop:City="Louvain-la-Neuve"
  -XMP-photoshop:Country="Belgique" photo.jpg`
- `logo.png` : un vrai PNG suivi d'un ZIP. `secret.txt` contient `MEGA{un_png_peut_cacher_un_zip}`,
  puis `zip secret.zip secret.txt` et `cat logo_original.png secret.zip > logo.png`.
- `notes.txt` : contient la ligne `TUVHQXtlbmNvZGVyX25fZXN0X3Bhc19jaGlmZnJlcn0=`
  (`MEGA{encoder_n_est_pas_chiffrer}` en base64).
- un PDF et un QR code : fausses pistes, sans flag.
- `incident.pcapng` et `incident.pcapng.sha256` (Ex6) : copiés tels quels depuis `ressources/`.
