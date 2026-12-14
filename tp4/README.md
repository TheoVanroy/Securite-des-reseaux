# TP4 — Sécurité web (1) : quand une donnée devient une instruction

**Vanroy Théo — `HE202534`**
**Cible :** **OWASP Juice Shop v20.3.0** en local (`http://127.0.0.1:3001`, `NODE_ENV=unsafe`).
Requêtes rejouées avec `curl` (équivalent de Burp Repeater) + `sqlmap`, et le navigateur pour les
captures. Thème OWASP : surtout **A03/A05 Injection**.
**Preuve objective :** le **score board** interne de Juice Shop passe mes défis à *solved* tout seul
quand l'attaque réussit (voir la dernière capture).

---

## Mission 1 — Se connecter en admin sans son mot de passe (SQLi)

Le login construit, côté serveur, une requête du genre
`… WHERE email = '<saisie>' AND password = '<hash>'`. J'injecte dans l'email :

```
POST /rest/user/login   {"email":"' OR 1=1--","password":"x"}
```

Le `' OR 1=1` rend la condition **toujours vraie** et `--` **commente** la vérification du mot de passe.

![SQLi login admin](captures/01-sqli-login-admin.png)

**Résultat :** `HTTP 200`, un **JWT valide** et `umail: admin@juice-sh.op` dans la réponse — je suis
connecté en **admin** sans mot de passe (un login normal renverrait 401). Défi *Login Admin* = solved.

> **Où ça s'exécute :** côté **serveur**, dans la base (ma saisie est devenue du SQL).
> **Défense :** **requête paramétrée** (la saisie n'est jamais collée au code SQL) + compte DB à
> droits minimaux. Échapper à la main ne suffit pas.

---

## Mission 2 — Lire plus que la boutique n'affiche (UNION)

La recherche produit passe `q` dans une requête SQL. Je casse d'abord volontairement le **nombre de
colonnes** : l'appli renvoie `SQLITE_ERROR: SELECTs … do not have the same number of result columns`
→ elle m'avoue qu'il en faut un nombre précis. Avec le bon compte, un **UNION SELECT** sur la table
`Users` fait sortir les e-mails + hash de **tous** les comptes.

![Extraction UNION](captures/05-union-extraction.png)

**Résultat :** `… UNION SELECT 1,email,password,4,5,6,7,8,9,10 FROM Users--` → **25 utilisateurs**
(e-mail + hash MD5), dont `admin@juice-sh.op : 0192023a7bbd73250516f069df18b500`. C'est cette
extraction manuelle qui résout le défi **User Credentials**.

J'ai aussi lancé **sqlmap** en renfort :

![sqlmap check](captures/02-sqlmap-check.png)

> **Honnêteté sur sqlmap :** sur ce run (en `--technique=U` seul, avec une version de sqlmap un peu
> datée), sqlmap **n'a pas confirmé** l'injection automatiquement (erreurs 500, « not injectable »).
> C'est l'**injection UNION manuelle** qui a fonctionné et résolu le défi. Leçon : l'outil amplifie
> une hypothèse, il ne la remplace pas — et un scanner qui dit « rien » ne veut pas dire « sûr ».
>
> **Défense :** requête paramétrée **+ messages d'erreur avares** (une appli qui affiche son erreur
> SQL offre le nombre de colonnes à l'attaquant).
> **Bonus crypto (A02) :** les hash sont du **MD5 sans sel** → cassables au dictionnaire ; la parade
> est un hash **lent + salé** (**bcrypt/argon2**).

---

## Mission 3 — Faire exécuter mon code chez un autre (XSS)

Le champ de recherche réinjecte `q` **sans l'échapper** dans le DOM. Avec le payload
`<iframe src="javascript:alert(\`xss\`)">`, mon code **s'exécute** dans la page (pop-up « xss ») →
défi *DOM XSS* solved. En arrière-plan, on voit aussi les toasts *User Credentials* et *Error
Handling* passés en vert.

![DOM XSS + défis](captures/03-dom-xss-et-defis.png)

> **Qui exécute :** ici mon propre navigateur, depuis mon URL (XSS réfléchie). La variante **stockée**
> est plus grave : si on place le payload dans une donnée persistée (ex. l'e-mail d'un compte), il
> s'exécute **chez un autre** (l'admin qui ouvre la liste des utilisateurs), sans qu'il clique sur rien.
> **Défense :** **encoder la sortie selon le contexte** (HTML/attribut/JS), en appui **CSP** et cookies
> **HttpOnly/SameSite**. Les frameworks encodent par défaut — on ne désactive pas.

**La variante stockée — démontrée.** Je crée un compte dont l'**e-mail** contient le payload
(`POST /api/Users` — ce que le formulaire refuserait, mais que l'API accepte). Quand l'**admin** ouvre
la liste des utilisateurs (`/#/administration`), le code **s'exécute dans SON navigateur** : la pop-up
`xss-stored` apparaît côté admin, sans qu'il ait cliqué sur quoi que ce soit.

![XSS stockée chez l'admin](captures/06-stored-xss.png)

> **DOM (réfléchie) vs stockée :** la DOM ne touchait que **ma** page ; la stockée frappe **un autre
> utilisateur** (l'admin) via une donnée **persistée en base**. C'est ce qui la rend plus dangereuse.

---

## Preuve — le score board

Juice Shop ne marque un défi *solved* que si l'attaque a réellement abouti. Mon tableau affiche
**5/186** résolus (Score Board, Login Admin, User Credentials, Error Handling, DOM XSS) :

![Score board](captures/04-score-board.png)

---

## La défense en un tableau

| Attaque | Ce qui l'a permise | Défense (côté dev) |
|---|---|---|
| SQLi (login, UNION) | saisie **mélangée au code** de la requête | **requête paramétrée** + droits DB minimaux + erreurs avares |
| Hash faible (MD5) | hash **rapide, sans sel** | **bcrypt/argon2** (lent + sel unique) |
| XSS (DOM, stockée) | sortie **réaffichée sans encodage** | **output encoding** + **CSP** + cookies `HttpOnly`/`SameSite` |

**Le fil rouge :** une **donnée fournie par le client n'est jamais une instruction**. Dès qu'on la
recolle à du code (SQL) ou à du HTML (DOM) sans la neutraliser, elle s'exécute.
