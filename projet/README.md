# Projet — Conception de l'examen de Sécurité des réseaux (T3014)

**Auteurs : Vanroy Théo (HE202534) & Diego Ducamp (HE202573)**

Ce dossier répond au projet « **concevoir l'examen** du cours » (examen de 2 h, sans Internet, reflétant
les TP, couvrant 3 à 6 séances). Il contient notre proposition d'examen, son corrigé, et les deux listes
imposées (VM + pare-feu).

## Contenu du dossier
| Fichier | Rôle |
|---|---|
| [`Examen_SecuReseaux_enonce.pdf`](Examen_SecuReseaux_enonce.pdf) | **Énoncé** : Partie A (images Docker/programmes VM), Partie B (allowlist pare-feu), Partie C (examen étudiant) |
| [`Examen_SecuReseaux_corrige.pdf`](Examen_SecuReseaux_corrige.pdf) | **Corrigé** et **grille de correction** (document enseignant) |
| [`sources/enonce.md`](sources/enonce.md) · [`sources/corrige.md`](sources/corrige.md) | Sources **Markdown éditables** (énoncé, corrigé) |
| [`ressources/incident.pcapng`](ressources/incident.pcapng) + [`.sha256`](ressources/incident.pcapng.sha256) | Capture **réelle** fournie à l'étudiant pour l'**Ex6 bonus**, avec son empreinte |
| [`ressources/generer_incident.sh`](ressources/generer_incident.sh) | Script qui **régénère** cette capture (labo Docker jetable) |
| [`ressources/nmap_reference.txt`](ressources/nmap_reference.txt) | Sortie Nmap du scan enregistré (vérité de terrain pour le corrigé) |

## Logique de conception

**Couverture des séances (6/6).** Chaque exercice est rattaché à une séance de TP :
| Exercice | Séance | Compétence évaluée |
|---|---|---|
| Ex1 Forensics | OSINT | métadonnées, encoder≠chiffrer, type réel d'un fichier |
| Ex2 Reconnaissance | Reconnaissance active | nmap/énumération, limites d'un scan, version→CVE→preuve |
| Ex3 Attaque réseau | ARP/DNS/TCP | confiance trompée d'un protocole, défense, pilier CIA |
| Ex4 Injection | Web/OWASP 1 | SQLi & XSS, « qui exécute quoi, où », défense |
| Ex5 Accès + escalade | Web/OWASP 2 + Exploitation | contrôle d'accès côté serveur, SUID/GTFOBins, risque résiduel |
| QCM | transversal | CIA, OWASP, ATT&CK, concepts clés, empreintes |
| *Ex6 (bonus)* | *Blue team / détection (TP7)* | *lire une capture comme un défenseur, tactique ATT&CK selon l'origine, parade D3FEND, SHA-256* |

**Le TP7 (« Défendre ») est couvert par un exercice bonus, en plus du cœur de l'examen.** La consigne demande
3 à 6 séances, et le cœur en couvre déjà 6. L'Ex6 est donc un **bonus** : il récompense ceux qui
finissent plus tôt et ne fait pas dépasser la limite. Il s'intègre bien dans un examen **hors ligne** :
- la capture et son empreinte sont des **fichiers locaux** ;
- D3FEND n'a pas besoin d'Internet, puisqu'une annexe imprimée donne les 7 tactiques (le TP7 précise
  que les identifiants ne sont pas à connaître) ;
- la Partie B (pare-feu) n'autorise donc **aucun site de plus**.

Le TP7 utilisait le scan d'un hôte **public** (Reconnaissance). Notre capture montre au contraire un
**poste interne compromis** qui scanne le serveur intranet : la bonne tactique est **Discovery**.
L'étudiant ne peut donc pas recopier la réponse du TP, il doit raisonner « selon d'où part le scan ».
La capture contient aussi du **trafic légitime** (un poste qui consulte l'intranet) : il faut
**distinguer** le scanner, pas seulement le décrire.

**Contrainte « sans Internet » respectée.** Toutes les cibles sont **locales** (conteneurs Docker).
L'OSINT « en ligne » du TP1 (crt.sh, whois…) — non testable hors-ligne — est **remplacé par du forensic
de fichiers locaux** (métadonnées, stéganographie), qui évalue les mêmes réflexes sans réseau externe.
L'allowlist pare-feu est donc **quasi vide** (local uniquement), conformément au `deny by default`.

**Budget temps ≈ 2 h.** 15 + 25 + 20 + 25 + 25 min d'exercices + ~10 min de QCM (l'Ex6 bonus,
~15 min, n'est que pour ceux qui ont fini), pensé pour être
**réalisable** sans course contre la montre ; l'Ex3 propose **un choix** (ARP/DNS/SYN) pour ne pas pénaliser
une cible qui tarde à démarrer.

**Esprit du cours : on note l'explication, pas la récitation.** Chaque item demande *preuve + commande +
explication*, et le barème pondère l'explication à ~60 %. Aucun flag, aucune syntaxe exacte n'est à
connaître par cœur : ils ne sont qu'une **confirmation** de la découverte.

**Réutilisation des ressources des TP.** Comme le permettent les consignes, les cibles s'appuient sur les
images déjà utilisées en TP (nginx, seed-ubuntu, Juice Shop, httpd 2.4.49, SUID interne…), garantissant un
environnement **déjà éprouvé** et faisable en 2 h.

## Mise en place de l'examen
- L'énoncé se suffit à lui-même ; les réponses types sont dans le corrigé.
- Les cibles sont lancées par `~/exam/exam-up.sh`, décrit dans la **fiche technique en annexe du
  corrigé** (réseaux, IP, images, fichiers de l'Ex1, flags).
- Pour l'Ex6, il suffit de copier `ressources/incident.pcapng` et `.sha256` dans `~/exam/files/`.
