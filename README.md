# Sécurité des réseaux — Travaux pratiques

**EPHEC — BAC 3** · **Vanroy Théo** (`HE202534`)

Recueil de mes TP du cours de sécurité des réseaux : OSINT, reconnaissance, attaques réseau, sécurité
web et exploitation. Chaque dossier contient un **README** (mécanisme → preuve → défense) et **mes
captures d'écran** prises pendant le TP.

> **Cadre.** Tous les TP ont été réalisés sur mon poste en **WSL (Ubuntu) + Docker + Chrome**,
> contre des **cibles de laboratoire volontairement vulnérables et isolées** (conteneurs Docker,
> adresses privées / `localhost`). **Aucune action n'a visé un système réel ou un tiers.** Le seul
> domaine public touché (TP1) l'a été en **OSINT passif** — lecture de DNS public uniquement.
> Contenu à but **pédagogique**.

---

## Les TP

| # | TP | Thème | Points clés | Outils |
|---|----|-------|-------------|--------|
| 1 | [**OSINT & reconnaissance passive**](tp1/) | Fuite d'informations | 9 flags, métadonnées EXIF, fichiers piégés, phishing kit local | exiftool, binwalk, zbarimg, dig |
| 2 | [**Reconnaissance réseau**](tp2/) | Surface d'attaque | Carte de 7 cibles, CVE-2021-41773, secrets en clair | nmap/NSE, smbclient, mysql |
| 3 | [**Attaques réseau**](tp3/) | ARP · DNS · TCP | MITM telnet, DNS poisoning, SYN flood | scapy, tcpdump (labos SEED) |
| 4 | [**Sécurité web (1)**](tp4/) | Injections | SQLi (login + UNION), XSS DOM | curl, sqlmap, Juice Shop |
| 5 | [**Sécurité web (2)**](tp5/) | Contrôle d'accès | IDOR, mass assignment, JWT `alg:none` | curl, Juice Shop (CTF) |
| 6 | [**Exploitation & post-exploitation**](tp6/) | Chaîne d'intrusion | RCE → pivot → escalade root → 2 flags | Metasploit |
| 7 | *Blue team / forensic* | *(à venir)* | Analyse PCAP, MITRE / D3FEND | tshark, capinfos |

> **TP7** est en cours et sera ajouté ici une fois terminé.

---

## Le projet : concevoir l'examen

**[`projet/`](projet/)** — projet de groupe réalisé avec **Diego Ducamp** : concevoir l'examen du cours
(2 h, **sans Internet**, sur une VM d'examen), à partir de ce qui a été vu en TP.

- **Énoncé** ([PDF](projet/Examen_SecuReseaux_enonce.pdf)) : images Docker et outils de la VM, allowlist du
  pare-feu (`deny by default`), puis 5 exercices + un QCM qui couvrent les **6 séances**, et un **Ex6 bonus**
  blue team (lecture d'une capture, ATT&CK, D3FEND).
- **Corrigé et grille de correction** ([PDF](projet/Examen_SecuReseaux_corrige.pdf)) : réponses types,
  barème (explication ≈ 60 % des points) et fiche technique des cibles.
- **Ressources** : la capture `incident.pcapng` de l'Ex6, son empreinte SHA-256 et le
  [script](projet/ressources/generer_incident.sh) qui la régénère dans un labo Docker jetable.

---

## Le fil rouge

Un même principe revient d'un TP à l'autre : **ne jamais faire confiance par défaut**.

- **Une donnée fournie par le client n'est pas une instruction** (SQLi, XSS) ni une preuve d'identité
 (IDOR, mass assignment).
- **Un protocole sans authentification se laisse imiter** (ARP, DNS) ou **épuiser** (SYN flood).
- **Ce qui défend** est presque toujours la base : **vérifier l'origine**, **chiffrer**, **segmenter**,
 **appliquer le moindre privilège**, **patcher**, et ajouter la **MFA**.

---

## Organisation d'un dossier de TP

```
tpN/
├── README.md      → l'analyse (mécanisme · preuve · défense)
└── captures/      → mes captures d'écran, commentées dans le README
```

---
