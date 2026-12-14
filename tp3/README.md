# TP3 — Attaques réseau : ARP, DNS, TCP

**Vanroy Théo — `HE202534`**
**Cadre :** labos **SEED** en Docker (réseau `10.9.0.0/24`), un labo à la fois, dans WSL/Docker, sur
des conteneurs fictifs. Fil conducteur : *sur quoi repose la confiance d'un protocole, et un attaquant
peut-il l'imiter ?*

---

## Exercice 1 — ARP cache poisoning → MITM Telnet ✅

**Hôtes :** A = victime `10.9.0.5`, B = `10.9.0.6`, M = attaquant `10.9.0.105`.

ARP n'a **aucune authentification** : n'importe qui sur le LAN peut répondre « c'est moi ». Depuis M,
j'empoisonne le cache des deux côtés (A↔B), j'active `ip_forward` pour relayer, et je capture le
trafic Telnet.

**Preuve 1 — le cache ARP de la victime est empoisonné.**
Dans le cache de A, `10.9.0.6` **et** `10.9.0.105` pointent vers la **même MAC** (celle de M) : A croit
parler à B, mais tout passe par M.

![Cache ARP empoisonné](captures/01-arp-cache-poisoned.png)

**Mise en place du MITM** — M lance une capture `tcpdump 'tcp port 23'`, puis `ip_forward=1` +
le script de poisoning :

| tcpdump sur M | ip_forward + poison |
|---|---|
| ![tcpdump](captures/02-mitm-tcpdump-demarrage.png) | ![poison](captures/03-mitm-ip-forward-poison.png) |

**La victime ouvre une session Telnet** vers B (login `seed`) — en clair, sans se douter du relais :

![Session telnet victime](captures/04-telnet-session-victime.png)

**Preuve 2 — M a tout capturé.** En relisant le pcap (`tcpdump -r … -A`), on retrouve la session
Telnet **en clair** : l'invite de login, les prompts `seed@…`, la sortie de `id`.

![Capture MITM telnet](captures/05-mitm-capture-telnet.png)

> **Ce qui aurait protégé :** du **chiffré** (SSH au lieu de Telnet) — M aurait vu passer des octets,
> mais illisibles. Côté réseau : **Dynamic ARP Inspection** et entrées ARP statiques.
> **CIA menacé : Confidentialité + Intégrité.**

---

## Exercice 2 — DNS cache poisoning ⚠️ (à finaliser)

**Hôtes :** user `10.9.0.5`, serveur DNS local `10.9.0.53`, attaquant qui sniffe le bridge.

**Principe :** l'attaquant **sniffe** la requête récursive du serveur DNS et **injecte une fausse
réponse plus rapide** que la vraie (il recopie le `txn id`, le labo fige le port source et désactive
DNSSEC pour rendre l'attaque facile). Résultat visé : le user résout `www.example.net` vers l'**IP de
l'attaquant** au lieu de la vraie.

**État capturé — le "avant" est correct :** `dig www.example.net @10.9.0.53` renvoie les **vraies**
IP (`104.20.21.8`, `172.66.175.59`), et le dump du cache BIND est sain.

![DNS avant + limite](captures/06-dns-avant-et-limite.png)

> **Limite rencontrée (vraie trouvaille) :** le PoC fourni `dns_sniff_spoof.py` a l'**interface de
> sniff codée en dur** (`iface='br-38b1b8105a8e'`), qui correspond à *une autre* machine. Sur mon
> poste, la bonne bridge Docker est **`br-c22f5cf3d94e`** (trouvée avec
> `ip -o -4 addr show | awk '/10\.9\.0\.1\//{print $2}'`). Tant que le script n'est pas édité avec la
> bonne interface, Scapy lève `OSError: No such device`. → il faut **corriger l'`iface` puis relancer**
> pour obtenir la réponse empoisonnée (`www.example.net → IP attaquant` + faux NS).

**Défense :** **DNSSEC** (réponses signées), **randomiser le port source + le txn id**, limiter la
récursion. **CIA menacé : Intégrité** (et Disponibilité si on redirige vers un faux service).

---

## Exercice 3 — SYN flood ✅

**Hôtes :** victime `10.9.0.5` (`tcp_syncookies=0`, désactivé par le labo), user `10.9.0.6`.

Un SYN flood (Scapy, **IP sources aléatoires**) remplit le **backlog** de connexions semi-ouvertes :
le serveur alloue une structure d'état **dès le SYN**, avant même l'ACK du client.

**Preuve — pendant le flood vs après.**
- Pendant : `netstat | grep SYN_RECV` = **129** connexions semi-ouvertes → la connexion légitime
  (`telnet 10.9.0.5 23`) **reste bloquée** (timeout).
- Après arrêt **et** avec `tcp_syncookies=1` : `SYN_RECV = 0`, et la connexion légitime **repasse**
  (`Connected to 10.9.0.5`).

![SYN flood SYN_RECV](captures/07-synflood-syn-recv.png)

> **Pourquoi les SYN cookies corrigent ça :** le serveur **n'alloue plus rien** à la réception du SYN ;
> il encode l'état dans le numéro de séquence du SYN-ACK → plus de backlog à saturer. C'est pour ça
> que le labo **désactive** cette protection au départ (sinon l'attaque serait invisible).
> **Défense :** SYN cookies, rate limiting, protection anti-DDoS. **CIA menacé : Disponibilité.**

---

## Ce que les trois attaques ont en commun

Les protocoles **font confiance à ce qu'on leur dit**, sans vérifier : ARP ne vérifie pas qui répond,
DNS (sans DNSSEC) ne vérifie pas qui envoie la réponse, TCP alloue de l'état avant de valider le client.
**Position de l'attaquant :** ARP & DNS demandent d'être **sur le LAN / au milieu** ; le SYN flood peut
venir **de n'importe où**. La parade commune : **authentifier / signer** (DAI, DNSSEC) et **ne pas
gaspiller de ressources sur une demande non prouvée** (SYN cookies).
