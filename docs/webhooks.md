# Les webhooks

Deux réglages de la graine nomment chacun un webhook, appelé juste avant d'accepter auprès de Hydra :

- `login_accept_webhook_url`, avant l'accept du login (celui de la dernière étape, ou celui d'un skip) ;
- `consent_accept_webhook_url`, avant l'accept du consent.

Vide, pas d'appel. Le webhook reçoit ce que le dispatcher va envoyer à Hydra et peut le modifier (`overview.md`, « Les webhooks »).

## Trois formes

Celles du dispatcher Symfony :

- **une URL `https://`** (ou `http://` avec `tls.allow_http`) : un `POST` en JSON, signé ;
- **une URL `file://`** : le programme, lancé sans argument ;
- **sans schéma**, une ligne de commande, découpée sur les espaces (les guillemets doubles les protègent) et lancée sans shell.

L'image contient un shell (busybox) et jq : un script qui commence par `#!/bin/sh` tourne, jq seul aussi (`jq -c -f /etc/dispatcher/webhooks/login.jq`). Elle n'a pas de gestionnaire de paquets. Un autre outil se copie dans une image construite à partir de celle-ci (`COPY --from=`), en binaire statique ou avec ses bibliothèques.

## Ils doivent être idempotents

Un skip les rappelle sur ce que le cookie `dispatcher_remember` a gardé, qui est déjà passé par eux. Un webhook qui ajoute un groupe ou un préfixe l'ajouterait donc à chaque skip. Un rechargement après un échec les rappelle aussi.

## Par HTTP

- `secrets.webhook_signing_key` est requise.
- Le délai est de 5 s. Ni proxy de l'environnement, ni redirection suivie.
- Une connexion inactive est fermée après 30 s, comme vers Hydra, sous le délai des répartiteurs courants ; en HTTP/2, une connexion silencieuse est sondée par un ping.
- `webhooks.ca_file` remplace les autorités du système.

Chaque appel est signé :

```
X-Dispatcher-Timestamp: <secondes Unix>
X-Dispatcher-Signature: hex(HMAC-SHA256(clé, timestamp + "." + corps))
```

Le récepteur doit refuser une signature qui ne se vérifie pas, et un timestamp de plus de 5 minutes. Pour changer la clé : `rotation.md`.

## Par un programme

- Il reçoit la requête suivie d'un saut de ligne sur son entrée standard, répond sur sa sortie standard et sort avec le code 0.
- Il a `webhooks.process_timeout` pour le faire (5 s par défaut) ; au plus `webhooks.max_processes` tournent à la fois (32).
- Il tourne dans son propre groupe de processus, tué à sa fin comme au délai dépassé : ce qu'il laisse derrière lui meurt avec lui, un démon compris. Dans l'image, `tini` est le PID 1 et récolte les orphelins ; une image dérivée qui s'en passe se lance avec `docker run --init`.
- Il ne voit de l'environnement que `PATH`, `HOME`, `LANG`, `LC_ALL` et `TZ`. Il peut pourtant lire celui du dispatcher dans `/proc/1/environ` : c'est pourquoi un secret donné par une variable d'environnement est signalé au démarrage (`configuration.md`, « Comment elle se lit »).
- Ce qu'il écrit sur sa sortie d'erreur est perdu.
- Une sortie standard vide ne change rien.

## Ce qu'ils reçoivent et peuvent répondre

| Webhook | Reçoit | Peut répondre |
| --- | --- | --- |
| login | `challenge`, `subject`, `acr`, `amr`, `context`, `remember`, `remember_for`, `browser` (`ip`, `user-agent`), `client` (`client_id`, `client_name`, `logo_uri`, `tos_uri`, `policy_uri`) | `subject`, `acr`, `amr`, `context`, `remember`, `remember_for` |
| consent | `challenge`, `subject`, `acr`, `amr`, `context` (celui du login), `grant_scope`, `grant_access_token_audience`, `access_token`, `id_token`, `browser`, `client` | `grant_scope`, `grant_access_token_audience`, `access_token`, `id_token` |

Le `challenge` est celui de Hydra, d'environ 1,5 Ko depuis Hydra 2.2 : ne pas en vérifier le format.

Des scopes ou des audiences que le webhook de consent élargit empêchent le skip de la connexion suivante, qui doit demander les mêmes.

## La réponse

- Un membre absent reste tel quel ; un membre inconnu est ignoré.
- `null` retire `acr`, `remember` ou `remember_for`, et vide `context`.
- `[]` vaut un `context`, un `access_token` ou un `id_token` vide, ou une réponse vide.
- Par HTTP : un statut 200 et `application/json`.
- 1 Mio au plus, par HTTP comme sur la sortie standard.

Toute autre réponse arrête la connexion : un autre statut, un type faux, une liste non vide, un `subject` vide. L'usager voit la page E1006 ; rien n'est refusé auprès de Hydra, et un rechargement rappelle le webhook. La ligne `webhook.failed` du journal nomme l'hôte ou le programme, le statut ou le code de sortie, et le membre fautif, jamais une valeur.
