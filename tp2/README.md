# TP2 — Reconnaissance réseau (surface d'attaque d'ACME)

**Vanroy Théo — `HE202534`**
**Position :** mon poste **WSL (Ubuntu)** est l'hôte des deux réseaux Docker du labo —
`acme_dmz 172.21.0.0/24` et `acme_lan 172.22.0.0/24` — donc j'ai un accès direct aux deux segments,
**sans pare-feu entre les deux**. C'est justement ce qui est problématique (voir la synthèse).
**Outils :** `nmap`/NSE, `smbclient`, client `mysql`, `snmpwalk`, `tshark`, `curl`.

> Ma preuve d'identité `TP2 - HE202534` apparaît dans le `echo` en haut de chaque terminal capturé.

---

## 1. La carte — qui répond, et quoi

Je commence par un balayage d'hôtes (`nmap -sn`) puis un scan de versions (`nmap -sT -sV`) sur les
machines vivantes.

![Carte nmap](captures/01-carte-nmap.png)

| IP | Port | Service / version | Remarque |
|---|---|---|---|
| 172.21.0.10 | 80/tcp | **Apache httpd 2.4.69** | serveur web DMZ |
| 172.21.0.11 | 22/tcp | **OpenSSH 8.9p1 (Ubuntu)** | |
| 172.21.0.13 | 6379/tcp | **Redis 7.4.11** | **pas vu au scan par défaut** |
| 172.21.0.14 | — | hôte « discret » | répond au ping, **aucun port TCP** |
| 172.22.0.12 | 3306/tcp | **MySQL 8.0.43** | base RH |
| 172.22.0.13 | 139/445 | **Samba smbd 4** | |
| 172.22.0.14 | 161/udp | **SNMP** | **UDP → invisible en scan TCP** |

> Deux pièges que le TP veut faire comprendre : **« vivant » ≠ « exposé »** (172.21.0.14 répond mais
> n'offre aucun service), et le **scan par défaut ne teste qu'une sélection de ports TCP** → Redis
> (6379) et SNMP (161/UDP) passent sous le radar.

---

## 2. Les ports qu'on ne voit pas par défaut

En visant **explicitement** le port Redis et en passant l'**UDP** pour SNMP, les deux services
apparaissent.

![Ports cachés Redis + SNMP](captures/02-ports-caches-redis-snmp.png)

- **Redis 172.21.0.13 : sans authentification.** `--script redis-info` dump la version, l'OS, le
 rôle (`master`), les clients connectés — **sans aucun identifiant**. C'est de la fuite d'info pure.
- **SNMP 172.22.0.14 :** `nmap -sU -p161` confirme le `161/udp open`. SNMP voyage en UDP, d'où son
 absence des scans TCP. (`-sU` et les paquets SYN bruts demandent les droits `root`, d'où le `sudo`.)

> **Défense :** `requirepass` sur Redis + ne pas exposer 6379 ; SNMPv3 (auth + chiffrement) au lieu
> de la v2c en clair, et filtrage par IP.

---

## 3. SMB — invité vs compte nommé

![Partages SMB](captures/03-smb-partages.png)

- `smbclient -L` liste trois partages : `public`, `staff`, `IPC$`.
- En **invité** (`-N`), je lis le partage **`public`** → `policy.txt` : « les backups tournent avec le
 compte **adminservice** », « IT ne demandera JAMAIS votre mot de passe par e-mail ».
- Avec le compte **`jdoe / Summer2024!`**, j'accède au partage **`staff`** → `staff_roster.txt` :
 l'annuaire interne (jdoe, asmith, **adminservice**, mharrison) **et** une note qui dit que
 « le mot de passe de backup **ne devrait PAS** aussi être stocké dans la table MySQL `system_config` ».

C'est un bel exemple de **recoupement** : SMB me dit où chercher, MySQL (section suivante) confirme.

---

## 4. MySQL root — le secret en clair

Avec le compte **root fourni**, j'explore la base `employees`.

![MySQL root](captures/04-mysql-root.png)

- `SHOW DATABASES` / `SHOW TABLES` → base `employees` avec les tables `departments`, `employees`,
 **`salaries`** (colonnes `annual_salary`, `bank_account`, `confidential`) et **`system_config`**.
- C'est exactement dans `system_config` que dort le **`backup_pw` en clair** annoncé par la note SMB :
 le mot de passe d'un **compte de service** réutilisable, posé en base sans coffre.

> **Ce que ça prouve / ne prouve pas :** je lis avec **root** (compte fourni) → ça ne démontre pas
> qu'un invité y accède, ni que le mot de passe marche ailleurs. Ce qui est prouvé, c'est le
> **stockage en clair** d'un secret + des **données RH sensibles** à portée de root.
> **Défense :** secrets dans un coffre (jamais en base), **moindre privilège** (un compte applicatif
> n'est pas root et ne lit pas la table RH), rotation du mot de passe.

---

## 5. Apache 2.4.49 → CVE-2021-41773 (path traversal)

![Apache CVE-2021-41773](captures/05-apache-cve-2021-41773.png)

- `curl -I` annonce **`Server: Apache/2.4.49 (Unix)`** — une version précise, donc une CVE connue.
- Une requête normale `/etc/passwd` → **404** (attendu).
- Le **path traversal** `curl --path-as-is '…/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd'` → **200** et
 renvoie le **contenu de `/etc/passwd`** (`root:x:0:0:…`).

> Le `%2e` **encode** un point pour contourner le filtre — même logique « encoder ≠ chiffrer » qu'au
> TP1. Mais attention : je **lis un fichier**, je n'ai **pas** de shell et `/etc/passwd` ne contient
> pas de hash. **Lire ≠ contrôler.**
> **Défense :** patcher (≥ 2.4.51) et durcir la config (`Require all denied` hors racine web).
> *Vérif :* rejouer le traversal doit renvoyer **403/404**.

---

## 6. SNMP — lire le profil de l'équipement (community publique)

Le port 161/UDP est ouvert (section 2) ; avec la *community* **`public`** — un secret partagé trivial —
`snmpwalk` lit toute la carte d'identité de l'équipement.

![Profil SNMP](captures/06-snmp-profil.png)

- `snmpwalk -v2c -c public 172.22.0.14 1.3.6.1.2.1.1` → modèle **Cisco IOS ENUM-2901**, nom
  **`enum-edge-router-01`**, contact **`noc@enum.lab`**, localisation **« HQ Datacenter - Rack 12 »**.
- Autant de renseignements offerts à un attaquant : type de matériel, qui contacter, où il se trouve.

> **Défense :** **SNMPv3** (authentification + chiffrement), une community non triviale, un filtrage
> par IP. Une community « publique » n'est pas une protection.

---

## 7. La preuve réseau — la community en clair (PCAP)

SNMP v2c envoie la community **en clair** sur le réseau. Je le prouve avec une capture `tshark` sur le
bridge du LAN (30 s), pendant que je génère un `snmpwalk` et un scan `nmap -sS`.

![Community SNMP en clair + paquet SYN](captures/07-pcap-community-snmp.png)

- `tshark -r … -Y snmp -e snmp.community` → la community **`public`** apparaît **en clair** à chaque
  échange `172.22.0.1 ↔ 172.22.0.14`.
- `tshark -r … -Y 'tcp.flags.syn==1 && tcp.flags.ack==0'` → le **paquet SYN** du scan vers
  `172.22.0.13:445` est lui aussi visible dans la capture.

> **Oral / défense :** un observateur réseau lit la community **sans jamais voir mon terminal** → un
> secret *plus long* n'y changerait rien (il reste en clair). La seule vraie parade est **SNMPv3**
> (chiffrement). C'est l'illustration de « ce qui transite en clair » vs « ce que le chiffrement
> protège ».

---

## Synthèse — que corriger en premier ?

1. **Segmenter.** Mon poste atteint la DMZ **et** le LAN sans aucun filtrage : un pied en DMZ
 (web/ssh/redis) mène droit aux données internes (RH, SMB, SNMP). Un **pare-feu deny-by-default
 entre zones** est la priorité n1.
2. **Supprimer les secrets en clair** (`backup_pw` en base) + **moindre privilège**.
3. **Patcher** les versions vulnérables (Apache 2.4.49) et **authentifier/chiffrer** Redis & SNMP.

*Vérification sans casser l'usage légitime : après filtrage, le web public reste joignable, mais le
LAN RH n'est plus atteignable depuis la DMZ.*
