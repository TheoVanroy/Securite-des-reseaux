# TP5 — Sécurité web (2) : quand l'application vous croit sur parole

**Vanroy Théo — `HE202534`**
**Cible :** **OWASP Juice Shop v20.3.0** en mode **CTF** (`http://127.0.0.1:3001`). Thème :
**contrôle d'accès** — ce que j'ai le droit de voir/faire une fois connecté. OWASP Top 10 : surtout
**A01 Broken Access Control** + **A07 Authentication Failures**. Requêtes avec `curl` depuis WSL.

![Juice Shop (CTF)](captures/01-home-ctf.png)

> **Authentification ≠ autorisation.** L'authentification prouve *qui je suis* ; l'autorisation décide
> *ce que j'ai le droit de faire*. Toutes les failles ci-dessous sont des défauts d'**autorisation** :
> le serveur fait confiance à une valeur fournie par le client au lieu de la vérifier.
>
> Ma preuve d'identité `TP5 - HE202534` apparaît dans les `echo` des terminaux. Je me procure d'abord
> un jeton de session (via le login) pour authentifier mes requêtes :
>
> ![Login + token](captures/02-login-token.png)

---

## Mission 1 — Regarder le panier d'un autre (IDOR) ✅

Chaque panier porte un **identifiant**. Avec **mon** jeton, j'appelle `GET /rest/basket/1` — le panier
d'un **autre** utilisateur — et le serveur répond **`status: success`** avec son contenu (`UserId: 1`).

![IDOR basket](captures/03-idor-basket.png)

> **Ce que le serveur aurait dû vérifier :** que l'objet demandé **appartient** à l'utilisateur
> connecté, **à chaque requête**. Un identifiant venu du client ne prouve rien. C'est une **IDOR**
> (Insecure Direct Object Reference), cas d'école d'**A01**.

---

## Mission 2 — Se connecter en admin (mot de passe faible + pas de rate limiting) ✅

Le mot de passe admin est **faible** et il n'y a **aucune limitation** des tentatives. Une petite
boucle teste une liste et tombe sur **`admin123`** → `HTTP 200`.

![Brute force admin](captures/04-bruteforce-admin.png)

> **Deux fautes cumulées :** mot de passe faible **+** absence de rate limiting.
> **Défense (A07) :** politique de mot de passe, **rate limiting**, **MFA**, pas de compte par défaut.

---

## Mission 2b — Se fabriquer un compte admin (Mass Assignment) ✅

À l'inscription (`POST /api/Users`), j'ajoute le champ `"role":"admin"` dans le JSON. Le serveur le
**recopie tel quel** → le compte créé (`id 25`) est **administrateur**.

![Mass assignment role admin](captures/05-mass-assignment-role-admin.png)

> **Défense :** le serveur ne doit **jamais recopier en bloc** les champs du client. Un champ sensible
> comme `role` se **fixe côté serveur**, avec une **liste blanche** des champs acceptés.
> (ATT&CK : se créer un compte pour garder la main = **T1136 Create Account**.)

---

## Mission 3 — La commande qui me rembourse (logique métier) ✅

L'écran interdit une quantité négative, mais l'API `PUT /api/BasketItems/1` **l'accepte** (`-100`).
La même capture montre au passage une **erreur trop bavarde** (page d'erreur avec la **stacktrace**
Sequelize/SQLite complète).

![Quantité négative](captures/06-negative-quantity.png)

> **Défense (A04 Insecure Design) :** valider le **type** ne suffit pas (un nombre reste un nombre) ;
> il faut vérifier la **règle métier côté serveur** (`quantité > 0`, `total ≥ 0`). C'est un défaut de
> **conception**, pas un oubli d'échappement.

---

## Jeton de session forgé (JWT `alg:none`) ✅

Un JWT n'est que du **base64** (pas du chiffrement). Je forge un jeton avec en-tête `{"alg":"none"}`,
l'e-mail `jwtn3d@juice-sh.op` et une **signature vide** — et l'application **l'accepte** (`whoami`
répond sans erreur).

![JWT alg none](captures/07-jwt-alg-none.png)

> **Défense :** un jeton doit être **signé** et sa signature **vérifiée côté serveur** ; `alg:none`
> doit être **rejeté** ; on ne met **jamais** de secret dans un jeton (il est lisible par tous).

---

## Deux fautes de config — erreur bavarde (A10) + métriques exposées (A02) ✅

- **A10 :** `GET /rest/qwertz` renvoie une page d'erreur qui divulgue un **chemin interne** (« Unexpected
  path »). Une appli en prod ne montre pas sa plomberie.
- **A02 :** `GET /metrics` sort les **métriques Prometheus** sans aucun contrôle d'accès — un endpoint
  interne laissé exposé.

![Erreur + metrics](captures/08-error-metrics.png)

---

## La défense en un tableau

| Attaque | Ce qui l'a permise | Défense (côté serveur) |
|---|---|---|
| Panier d'un autre (IDOR) | un identifiant client suffit à accéder à l'objet | vérifier la **propriété** de l'objet à chaque requête |
| Connexion admin | mot de passe faible + aucune limite | politique mdp, **rate limiting**, MFA |
| Compte admin fabriqué | le serveur recopie `role` du client | **liste blanche**, `role` fixé côté serveur |
| Commande truquée | quantité négative acceptée | **valider la règle métier** (quantité>0, total≥0) |
| Jeton forgé (JWT) | signature non vérifiée (`alg:none`) | **signer + vérifier**, rejeter `none` |
| Erreur bavarde / métriques | détails internes / endpoint exposés | erreurs avares, auth sur les endpoints internes |

**Le contrôle d'accès se décide côté serveur**, en **refusant par défaut** (*deny by default*) et en
**revérifiant à chaque requête**. Jamais sur parole du client.
