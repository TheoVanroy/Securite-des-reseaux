# TP1 — OSINT & reconnaissance passive (cible ACME-BE)

**Vanroy Théo — `HE202534`**
**Cible :** copie locale de la vitrine **ACME-BE** (`http://localhost:8080`), une PME fictive.
**Cadre :** OSINT **passif** uniquement — je lis ce qui est publié, je ne force rien. Le seul domaine
réel touché est `ephec.be`, et seulement en lecture de DNS public (`dig`). Tout le reste tourne en
local dans WSL/Docker.

Le but du TP : me mettre à la place d'un fraudeur qui prépare une **fraude au CEO** (faux virement
par e-mail) à partir de **tout ce que l'entreprise laisse traîner** en ligne.

---

## 1. Ce que le site donne déjà tout seul

En parcourant simplement les pages publiques, j'ai de quoi reconstruire l'organigramme et le format
des adresses mail.

| Accueil | Équipe |
|---|---|
| ![Vitrine ACME-BE](captures/01-vitrine-accueil.png) | ![Page équipe](captures/02-page-equipe.png) |

- **Qui :** Jean Lefevre (CEO), Sophie Maes (Responsable IT), Karim Haddad (Développeur).
- **Format e-mail déduit :** `initiale.nom@acme-be.example` → je peux reconstruire **toutes** les
  adresses sans jamais les avoir eues.

La page **Contact** me donne la personne qui paie les factures (et *quand*), et le **Blog** me dit
quand le patron est injoignable autrement que par mail — deux cadeaux pour un fraudeur.

| Contact (compta) | Blog (CEO absent) |
|---|---|
| ![Contact](captures/03-contact-compta.png) | ![Blog](captures/04-blog-ceo-absent.png) |

- **Nadia Peeters** (comptabilité) règle les factures **le vendredi**.
- Le **CEO est au salon EuroElec (17–20 nov.)**, « joignable uniquement par e-mail ».

---

## 2. Ce qui fuit sans que l'entreprise le veuille

### robots.txt qui *désigne* le dossier à cacher
`robots.txt` n'interdit rien : il **annonce** le dossier interne au lieu de le protéger.

![robots.txt](captures/05-robots-txt.png)

En suivant `/interne-old/`, je tombe sur une vieille sauvegarde laissée en ligne — avec un **flag**
et, bien pire, un memo qui dit que **webmail + VPN + session Windows partagent le même mot de passe**
et qu'il n'y a **pas de MFA**.

![interne-old](captures/06-interne-old-flag2.png)

> `ACME{robots_cache_le_backup}` — et la personne qui a « fixé le mot de passe admin partagé » :
> **M. Vandenberghe**, un admin qui n'apparaît nulle part sur le site public.

### Le portail webmail (la future cible du phishing)
Le portail de connexion est en **HTTP clair**, et son code source contient un commentaire interne
qui avoue que « HTTPS + MFA sont prévus *après* la migration ».

| Portail webmail | Code source (commentaire KH) |
|---|---|
| ![Webmail](captures/07-webmail-portail.png) | ![Source webmail](captures/08-webmail-source.png) |

---

## 3. Les fichiers piégés (/files/)

Le dossier `/files/` a le **directory listing** actif : tout est public, même ce qui n'est lié nulle
part. Et chaque fichier fuit plus que son contenu visible.

### Métadonnées EXIF + PDF
`exiftool` sur la photo du siège sort l'auteur (**Sophie Maes**), les **coordonnées GPS**
(50.6694 N, 4.6144 E → Louvain-la-Neuve) et un flag dans `UserComment`. Le PDF, lui, balance son
auteur `j.lefevre` et un autre flag.

![exiftool siege + pdf](captures/09-exif-siege-pdf.png)

### Un .docx est un .zip
En dézippant le `.docx` je récupère un chemin interne (flag) et le `creator` du document :
**m.vandenberghe** — le même admin fantôme.

![docx creator interne](captures/10-docx-creator-interne.png)

### Le flag qu'on ne « décode » pas : on le *regarde*
Sur la photo d'équipe, un **post-it** collé au tableau donne le Wi-Fi invités (`ACME-Guest`) et un
flag. Aucune commande, juste zoomer.

![post-it wifi](captures/11-postit-wifi.png)

### base64, binwalk, QR — trois cachettes différentes
Un jeton **base64** dans `notes.txt` (encoder ≠ chiffrer, ça se lit sans clé), une **archive ZIP
concaténée** après la fin du `logo.png` (`binwalk` la repère, `unzip` la sort), et un **QR code**
qui contient un flag (`zbarimg`).

![base64 binwalk qr](captures/12-base64-binwalk-qr.png)

---

## 4. OSINT passif sur `ephec.be`

Sans rien scanner, juste en lisant les enregistrements DNS publics, j'apprends que la messagerie
est sur **Microsoft 365**, que le **SPF** autorise plusieurs expéditeurs tiers, et surtout que le
**DMARC est en `p=none`** — c'est-à-dire qu'il *constate* l'usurpation sans la bloquer.

![OSINT ephec.be](captures/13-osint-ephec-dns.png)

> `p=none` ne protège pas : un mail usurpant le domaine passe quand même. Le passer en
> `quarantine`/`reject` est la parade.

---

## 5. Phishing kit — capture d'identifiants (Mission 6)

Équivalent pédagogique de **SET → Credential Harvester**. Je clone la page webmail locale et je la
sers sur `127.0.0.1:8081`. **Tout reste isolé**, identifiants **bidons**, aucun lien envoyé à qui
que ce soit (la page a même un bandeau rouge « LABO ISOLE »).

| Fausse page clonée (`127.0.0.1:8081`) | Identifiants capturés en clair |
|---|---|
| ![Page clonée](captures/14-phishing-page-clonee.png) | ![Credentials capturées](captures/15-phishing-credentials.png) |

La saisie `test@acme-be.example / test123` ressort **en clair** côté attaquant.

> **Ce qui trahit le faux :** l'**URL** (`127.0.0.1:8081` ≠ vrai portail) et l'**absence de HTTPS**.
> Le rendu visuel, lui, est identique.
> **Ce qui protège :** la **MFA** (le mot de passe seul ne suffit plus) et un **gestionnaire de
> mots de passe** (il ne remplit rien sur un mauvais domaine).

---

## Les 9 flags + la mission phishing

| # | Flag | Où | Comment |
|---|---|---|---|
| 1 | `ACME{html_source_oublie}` | `index.html` | Commentaire HTML (`Ctrl+U`) |
| 2 | `ACME{robots_cache_le_backup}` | `/interne-old/` | Repéré via `robots.txt` |
| 3 | `ACME{base64_facile_a_lire}` | `files/notes.txt` | `base64 -d` |
| 4 | `ACME{exif_garde_tout}` | `files/siege.jpg` | `exiftool` (`UserComment`) |
| 5 | `ACME{pdf_metadata_auteur}` | `files/rapport-2025.pdf` | `exiftool` (`Keywords`) |
| 6 | `ACME{binwalk_zip_planque}` | `files/logo.png` | `binwalk` → `unzip` |
| 7 | `ACME{qr_code_scanne}` | `files/qr.png` | `zbarimg` |
| 8 | `ACME{docx_chemin_interne}` | `files/procedure-vpn.docx` | dézip → `document.xml` |
| 9 | `ACME{zoom_sur_le_post_it}` | `files/equipe-2024.jpg` | Regarder la photo |
| — | *Mission 6 (phishing)* | `webmail.html` | Clone + capture `test/test123` |

**La personne cachée :** **M. Vandenberghe**, admin système — absent du site public, présent
seulement dans les métadonnées du `.docx`, dans `notes.txt` et dans `/interne-old/`.

---

## Le profil de la cible, vu par le fraudeur

| Sa question | Réponse | Source |
|---|---|---|
| Qui convaincre de payer ? | **Nadia Peeters** (compta, paie le **vendredi**) | `contact.html` |
| Au nom de qui écrire ? | **Jean Lefevre, CEO** | `equipe.html`, `blog.html` |
| Quelle adresse imiter ? | `j.lefevre@acme-be.example` | format déduit + auteur PDF |
| Quand frapper ? | **17–20 nov.** (CEO absent), un **vendredi** | `blog.html` + `contact.html` |
| Quel portail ? | `webmail.html`, **HTTP sans MFA** | `webmail.html`, `/interne-old/` |

**Le maillon le plus facile à casser :** une **double validation hors-bande** des virements (un
simple coup de fil sur un numéro connu casse la fraude au CEO) + la **MFA** sur le webmail.

---

## Recommandations pour ACME

1. **Anti-phishing / fraude au CEO** — MFA sur webmail + VPN, arrêter le mot de passe partagé
   (webmail = VPN = session Windows), **double validation hors-bande** de tout virement « urgent ».
2. **Métadonnées & fichiers publics** — nettoyer les métadonnées avant publication
   (`exiftool -all=`, `mat2`), **désactiver l'autoindex** de `/files/`, supprimer `/interne-old/`.
3. **Hygiène du site** — retirer les commentaires HTML internes, ne pas compter sur `robots.txt`
   (il *indique* au lieu de protéger), passer le portail en **HTTPS**.

*(Côté EPHEC, OSINT passif : passer **DMARC de `p=none` à `quarantine/reject`** réduit l'usurpation.)*
