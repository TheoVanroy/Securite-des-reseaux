# TP6 — Exploitation & post-exploitation : entrer, pivoter, monter root

**Vanroy Théo — `HE202534`**
**Labo à deux réseaux :** une **DMZ** exposée (`172.23.0.0/24` : mon poste d'attaque + le serveur
ActiveMQ) et un réseau **interne** (`172.24.0.0/24` : SSH, portail, base MySQL, service de flag),
**injoignable directement**. Seul **ActiveMQ est dual-homed** (un pied dans chaque réseau) — c'est lui
qui va servir de rebond. Toute la chaîne est menée avec **Metasploit**, dans le conteneur
`tp6-attack`. **Objectif : 2 flags.**

> Ma preuve d'identité `TP6 - HE202534` apparaît dans le `echo` de la dernière capture.

---

## Mission 0 — Nommer le service exposé ✅

`nmap -sV -p61616 172.23.0.10` → **ActiveMQ OpenWire transport 5.17.3**.

![Version ActiveMQ](captures/01-activemq-version.png)

Cette version mène directement à **CVE-2023-46604** (désérialisation OpenWire), une faille au
**catalogue KEV de la CISA** (exploitée par des ransomwares). Module :
`exploit/multi/misc/apache_activemq_rce_cve_2023_46604`.

> Un scan par défaut **raterait** le service : 61616/8161 ne sont pas dans les 1000 ports courants.

---

## Mission 1 — Obtenir une session (RCE non authentifiée) ✅

L'exploit sert un fichier XML distant (via `FETCH_SRVHOST`) que la cible va charger (classe Spring),
ce qui déclenche l'exécution de code. Payload `cmd/linux/http/x64/meterpreter/reverse_tcp`.

![Exploit → Meterpreter root](captures/02-exploit-meterpreter-root.png)

**Résultat :** `Meterpreter session 1 opened` → je suis **root @ activemq** (`uid=0`), sans aucune
authentification.

> **Défense :** patch management, ne pas exposer 61616, WAF en amont.

---

## Mission 2 — Router et scanner l'interne (pivot) ✅

Depuis la DMZ, `172.24.0.0/24` est **injoignable en direct** (segmentation). Mais la machine
compromise est **dual-homed** : `post/multi/manage/autoroute` ajoute une **route vers 172.24.0.0/24
par la session**, puis un `portscan` **via le pivot** révèle le réseau interne.

![Pivot + portscan interne](captures/03-pivot-portscan.png)

- `172.24.0.3:22` (SSH), `172.24.0.4:80` (portail), `172.24.0.5:3306` (MySQL), `172.24.0.6:8080` (flag).

> **Défense :** segmentation réseau **deny by default** entre zones + bastion dédié. Un scan lancé
> **hors** de la session ne passerait pas — c'est tout l'intérêt du rebond.

---

## Mission 3 — Entrer sur le serveur interne + repérer le SUID ✅

`auxiliary/scanner/ssh/ssh_login` (via la route) avec les identifiants fournis **`jump / jump3r!`**
(mot de passe volontairement faible) → **shell `jump`** (`uid=1000`). J'ai alors deux sessions
(meterpreter root sur ActiveMQ + shell jump interne). `find / -perm -4000` liste les binaires SUID,
et l'intrus anormal est **`/usr/bin/find`**.

![SSH login + SUID find](captures/04-ssh-login-suid-find.png)

---

## Mission 4 — Monter root avec le SUID, lire la base ✅

Un binaire **SUID** s'exécute avec l'**euid de son propriétaire (root)**, et `find` sait lancer un
programme avec `-exec` (méthode **GTFOBins**, `-p` garde les privilèges) :

```
find / -exec /bin/sh -p -c 'id; cat /etc/shadow' \;
```

→ **`euid=0(root)`** et lecture de `/etc/shadow`. Puis `auxiliary/admin/mysql/mysql_sql`
(`172.24.0.5`, `root/int3rnal`, via la route) sort le **premier flag** :

![Root SUID + flag MySQL](captures/05-root-suid-mysql-flag.png)

> 🚩 **`FLAG{deep_dive_db_access}`**

---

## Mission 5 — Le service de flag ✅

Depuis la session, `exec 3<>/dev/tcp/172.24.0.6/8080; cat <&3` (bash ouvre un socket brut) sort le
**second flag** :

![Flag lateral movement](captures/06-flag-lateral-movement.png)

> 🚩 **`FLAG{lateral_movement_success}`**

---

## Mission 6 — La défense, étape par étape

| Étape | Ce qui l'a permise | Parade | Risque résiduel |
|---|---|---|---|
| **RCE ActiveMQ** | broker 5.17.3 exposé | **patch management**, non-exposition de 61616, WAF | 0-day sur le même service |
| **Pivot vers l'interne** | machine compromise sur **les deux réseaux** | **segmentation** deny-by-default, **bastion** | un service légitime inter-zones reste un chemin |
| **SSH interne** | mot de passe **faible**, pas de MFA | **creds forts**, **MFA**, fail2ban, restriction IP | vol de clé/jeton valide |
| **Escalade root** | **bit SUID** sur `find` | **moindre privilège**, audit des SUID, `no_new_privs` | autre binaire GTFOBins ; LPE noyau |

**À retenir pour l'oral :** une bannière (5.17.3) → une CVE (46604) → un module → une session (root) ;
un **pivot dual-homed** transforme un service exposé en rebond ; un **SUID + GTFOBins** donne root ;
et la **segmentation** est ce qui aurait cassé la chaîne au milieu.
