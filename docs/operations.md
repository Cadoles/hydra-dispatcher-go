# Exploiter le dispatcher

Ce document s'adresse à qui fait tourner le dispatcher : ce qu'il montre de lui (sondes, métriques, journaux, erreurs, traces), les alertes à poser, comment ouvrir un debug à chaud, et que faire devant chaque code d'erreur. Il suppose lus `overview.md` et `deployment.md`. La rotation des clés a son document, `rotation.md`.

## Les sondes

- **`/health`** : le processus répond. C'est la sonde de vie. La commande `hydra-dispatcher healthcheck` l'interroge, pour le `HEALTHCHECK` d'un conteneur. Elle trouve le port dans le fichier de `DISPATCHER_CONFIG` (`server.listen`) : dans un conteneur, donner le fichier par cette variable plutôt que par `-config`.
- **`/ready`** : 200 dès que l'instance sert, 503 seulement pendant son arrêt (`server.drain_delay`).
  - Sa réponse dit l'état de Hydra, de la base et de Redis, vérifiés en 2 s au plus. Le journal le dit aussi, à chaque changement, ainsi que la métrique `hydra_dispatcher_ready_check_up{check}`.
  - Ces vérifications ne changent pas le code de `/ready` : une dépendance commune à toutes les instances les retirerait toutes à la fois, alors qu'une instance qui reste montre à l'usager une page d'erreur claire (E1004 pour Hydra).
  - La sonde doit attendre plus de 2 s.

## Les métriques

`/metrics`, au format Prometheus (OpenMetrics sur demande), sur le port du service ou sur un port à part (`observability.metrics.listen`), joignable depuis `security.metrics_authorized_hosts`. Les valeurs sont celles de l'instance, en mémoire : une collecte ne touche ni Redis ni la base. Toutes commencent par `hydra_dispatcher_`.

| Métrique | Labels | Ce qu'elle compte |
| --- | --- | --- |
| **Les connexions** | | |
| `login_requests_total` | `flow`, `outcome` | les login : `displayed` (la page de choix), `accepted`, `invalid_challenge`, `session_missing`. Une session absente ou expirée n'a plus de flow : elle compte sous `flow="none"` |
| `consent_requests_total` | `flow`, `outcome` | les consent : `displayed`, `accepted`, `skip_accepted` (accepté par le skip, sans écran), `rejected`, `invalid_challenge`, `session_missing` |
| `flow_starts_total` | `flow`, `trigger` | les flows démarrés : par la page de choix, ou d'office |
| `auth_duration_seconds` | `outcome` | du début d'un flow à l'accept du login chez Hydra |
| `skip_total` | `kind`, `result` | les skips de Hydra, honorés ou non |
| `step_requests_total` | `app`, `kind`, `outcome` | le trafic des login apps sur l'API émulée |
| `step_skips_total` | `app`, `result` | les vérifications préalables d'une étape |
| `logout_propagations_total` | `app`, `result` | la déconnexion propagée aux apps |
| `consent_resubmits_total` | `result` | les retours sur un consent déjà fini |
| **Hydra** | | |
| `hydra_requests_total` | `operation`, `status_class` | les appels à l'admin de Hydra : `2xx`, `4xx`, `5xx`, `error` (une erreur de réseau), `canceled` (la requête de l'usager abandonnée) |
| `hydra_request_duration_seconds` | `operation` | leur latence |
| `hydra_errors_total` | `operation`, `flow` | les appels qui ont fait échouer une page |
| `hydra_rejected_total` | `reason` | les appels refusés par la contre-pression (`hydra.max_in_flight`) ou hors délai |
| `hydra_in_flight` | | les appels en cours |
| `challenge_validations_total` | `mode`, `result` | les challenges de Hydra lus : `decrypt` (déchiffrés) ou `fallback` (par l'admin) ; `ok`, `expired`, `invalid`, `decrypt_error` |
| **Le store d'état, la configuration, les webhooks** | | |
| `state_operation_duration_seconds`, `state_errors_total` | `op` | Redis : latence, erreurs |
| `state_conflicts_total` | | les écritures conditionnelles rejouées |
| `acr_values_unmet_total` | | les connexions dont aucun flow ne déclare les `acr_values` demandées, tous les flows offerts (`acr_values_mode: prefer`) ; le journal `flow.acr_values_unmet` dit lesquelles, et le client |
| `config_last_refresh_timestamp_seconds`, `config_refresh_errors_total` | | la dernière relecture réussie de la configuration (toutes les 60 s), les échecs |
| `encrypted_values` | `kid` | les valeurs chiffrées en base, par clé : dit quand plus rien n'est sous une ancienne clé (`rotation.md`) |
| `webhook_duration_seconds` | `kind`, `outcome` | les webhooks : latence, `ok` ou `error` |
| **Le HTTP, la sécurité, l'instance** | | |
| `http_requests_total` | `route`, `method`, `status_class` | le trafic par route |
| `http_request_duration_seconds` | `route` | la latence par route |
| `http_requests_in_flight` | | les requêtes en cours |
| `ip_filter_rejections_total` | `surface` | les refus des allowlists |
| `failure_rate_limited_total` | `surface` | les refus de la limite des échecs |
| `admin_rate_limited_total` | | les refus de la limite de l'API d'administration |
| `audit_dropped_total` | | les lignes du journal d'audit perdues |
| `ready_check_up` | `check` | 1 si la dépendance répond (`hydra`, `database`, `state`) |
| `build_info` | `version`… | la version déployée |

Un label qui dépasserait `observability.metrics.max_label_values` valeurs distinctes (200) prend la valeur `other`, pour borner la cardinalité.

## Les alertes

Le dépôt livre des règles d'alerte Prometheus, `deploy/prometheus/alerts.yaml`, vérifiées par `promtool check rules`, et leurs tests, `promtool test rules deploy/prometheus/alerts_test.yaml`. Leurs seuils sont des propositions, à régler d'après la charge mesurée sur le bench.

| Alerte | Quand | Que faire |
| --- | --- | --- |
| `HydraDispatcherHydraErrors` | plus de 5 % d'appels à Hydra en échec, 5 min | les usagers voient E1004. Regarder Hydra, son admin, sa base |
| `HydraDispatcherHydraSaturated` | des appels à Hydra refusés, 5 min | Hydra répond trop lentement pour la charge : le regarder, puis seulement relever `hydra.max_in_flight` ou `hydra.timeout` |
| `HydraDispatcherSlow` | p99 des pages et de l'API émulée au-dessus de 500 ms, 10 min | chercher la dépendance lente : `hydra_request_duration_seconds`, `state_operation_duration_seconds`, `webhook_duration_seconds` |
| `HydraDispatcherDependencyDown` | `ready_check_up` à 0, 5 min | la dépendance nommée ne répond pas |
| `HydraDispatcherStateErrors` | Redis en erreur, 5 min | les connexions en cours échouent (E1000). Regarder Redis, `state.redis_dsn` |
| `HydraDispatcherStateConflicts` | plus d'une écriture rejouée par seconde, 10 min | beaucoup de requêtes concurrentes sur les mêmes flows (doubles envois, rechargements) ; un excès durable finit en E1007 |
| `HydraDispatcherDecryptErrors` | des challenges indéchiffrables | `hydra.system_secrets` ou `hydra.version` ne suivent plus Hydra (`rotation.md`). Rien ne casse : ces challenges passent par l'admin de Hydra |
| `HydraDispatcherConfigStale` | une instance n'a pas relu sa configuration depuis 5 min | la base ne lui répond plus : les changements de l'admin ne l'atteignent pas |
| `HydraDispatcherFlowAbandons` | plus de 10 % des login d'un flow reviennent sur un flow fini, 15 min (hors `flow="none"`) | une login app du flow renvoie mal ses usagers, ou ils reviennent en arrière |
| `HydraDispatcherSessionsLost` | plus de 10 % des login, tous flows confondus, perdent leur session, 15 min | les usagers voient E1002 : leur demande a expiré chez Hydra avant leur retour (son `ttl.login_consent_request`), ou une login app renvoie mal. Un `challenge_ttl` dépassé, lui, renvoie l'usager au client sans E1002 |
| `HydraDispatcherWebhookErrors` | un webhook échoue, 5 min | les usagers voient E1006 : regarder le récepteur |
| `HydraDispatcherAuditDropped` | des lignes d'audit perdues | la sortie de l'audit bloque ou échoue (`observability.audit.output`) |

Le tableau de bord Grafana viendra avec la mesure de charge du bench. Il suivra le parcours : trafic et résultats par flow, durée des authentifications, Hydra, Redis, webhooks, santé des instances.

## Les journaux

Trois journaux en lignes JSON, sur la sortie standard, distingués par `log_type`. Chaque ligne d'une requête porte son `trace_id`.

- **`app`**, le service : démarrage, configuration, erreurs, avertissements (`config.warning`). Son niveau est `observability.log_level` (`info` par défaut).
- **`access`**, une ligne par requête, sauf les sondes et `/metrics`. Sa part est réglée par `observability.access_log_sample`.
- **`audit`**, pour un SIEM :
  - ce qu'il trace : les authentifications réussies ou échouées, les skips, un subject qui change entre deux étapes, les déconnexions, les refus d'adresse, les changements de configuration et de comptes de l'admin ;
  - les adresses y sont complètes ;
  - les subjects sont pseudonymisés par un HMAC (`secrets.audit_key`), sauf `observability.audit.pseudonymize_subject: false` ;
  - sa sortie : `stdout`, `file:<chemin>` ou `syslog` (`observability.audit.output`) ;
  - une sortie qui bloque perd des lignes plutôt que de retenir les requêtes : `audit_dropped_total` les compte.

Aucun journal ne contient de secret, de jeton, de cookie, de challenge complet ni de valeur de claim. Les adresses des journaux `app` et `access` sont tronquées par défaut (`observability.log_ip`).

## Sentry et les traces

- **Sentry** (`observability.sentry.dsn`) reçoit ce qui demande une action : les pages E1000 et E1004 à E1007, une panique, une ligne d'erreur. C'est au plus `max_events_per_minute` par instance, regroupé par code et opération. Jamais un subject, un claim, un challenge, un cookie ni une query string. Les lignes `info` et `warn` d'une requête deviennent ses fils d'Ariane.
- **Les traces** OpenTelemetry (`observability.tracing`, ou les variables `OTEL_*` standard, prioritaires), exportées en OTLP gRPC ou HTTP :
  - un span par requête, nommé par sa route ;
  - un span par appel à Hydra ou à un webhook, et par opération sur Redis ;
  - le `traceparent` d'un proxy ou d'une login app continue sa trace.

  Désactivées par défaut, pour un coût presque nul.

## Le debug à chaud

Pour voir les lignes `debug` du journal `app` sans redéployer, une **fenêtre de debug** s'ouvre sur toutes les instances à la fois, le temps choisi : 15 min par défaut, au plus `observability.debug_max_duration` (1 h). Elle peut se limiter à un flow, une app ou une trace : les champs `flow`, `app` et `traceId` de l'API. Puis le niveau configuré revient.

- Par l'écran : `/admin/log-level`, avec le rôle `admin`.
- Par l'API : `PUT /admin/v1/log-level`, avec le scope `admin:debug`.

  ```json
  { "debug": { "duration": "15m", "flow": "sql-2fa" } }
  ```

  `{"debug": null}` la ferme.

Les lignes de debug portent des noms, jamais de valeurs.

## Les codes d'erreur

Une page d'erreur montre un code et l'identifiant de trace de la requête : chercher ce `trace_id` dans les journaux mène à la cause. Un usager isolé n'a qu'à recommencer depuis l'application. Ce qui demande une action, c'est un code qui revient en nombre.

| Code | HTTP | Cause | En nombre |
| --- | --- | --- | --- |
| E1000 | 500 | erreur interne, le plus souvent Redis | `state_errors_total`, le journal `app` |
| E1001 | 400 | challenge invalide : forgé, ou scellé par un secret que Hydra a retiré | une attaque (`failure_rate_limited_total`), ou une rotation des `secrets.system` trop rapide |
| E1002 | 400 | session absente ou expirée : connexion trop longue, autre navigateur, retour en arrière, cookie perdu | les alertes `HydraDispatcherSessionsLost` et `HydraDispatcherFlowAbandons` |
| E1003 | 400 | skip invalide : la mémoire du skip ne correspond pas à la demande de Hydra | rare : le journal `app` |
| E1004 | 502 | Hydra injoignable, ou sa réponse inexploitable | l'alerte `HydraDispatcherHydraErrors` |
| E1005 | 500 | configuration incohérente : un flow nomme une app qui n'existe pas | l'admin : corriger le flow |
| E1006 | 502 | un webhook a échoué | l'alerte `HydraDispatcherWebhookErrors` : le récepteur |
| E1007 | 500 | état d'un flow invalide, ou conflit d'écriture qui persiste | l'alerte `HydraDispatcherStateConflicts`, le journal `app` |
| E1008 | 403 | jeton CSRF invalide : page ouverte trop longtemps, cookies bloqués | une page d'un autre site qui poste vers le dispatcher |

## Les limites

- **Les échecs par adresse** : au-delà de `security.failure_rate_limit` (20 par minute par défaut), une adresse qui forge des challenges ou des jetons CSRF reçoit 429 pendant 5 min. Le compte est en mémoire, par instance ; une adresse IPv6 compte par /64. Ne comptent pas : un challenge expiré, les appels de l'API émulée (une login app y porte le challenge de n'importe quel navigateur), ni ce que la page d'un autre site fait charger (`Sec-Fetch-Dest` autre que `document`).
- **L'API d'administration** : `admin.api.rate_limit_per_minute` par adresse (100).
- **Hydra** : `hydra.max_in_flight` appels simultanés (512). Au-delà, l'appel n'est pas fait : page E1004, en 503, et `hydra_rejected_total` compte le refus.

## L'arrêt et la configuration

- **À l'arrêt** (SIGTERM), une instance répond 503 sur `/ready` pendant `server.drain_delay` en servant encore. Elle laisse ensuite 6 s aux requêtes en cours, puis coupe les autres.
- **La configuration** de la base est relue au démarrage, puis toutes les 60 s ; l'instance qui écrit un changement l'applique aussitôt.
- **Les commandes utiles**, par `kubectl exec deploy/hydra-dispatcher -- /hydra-dispatcher …` :
  - `config dump` : la configuration de la base, au format de la graine ;
  - `config diff` : ce que `bootstrap -force` changerait ;
  - `secrets status` : les valeurs chiffrées et leur clé ;
  - `admin list`, `client list` : les comptes et les clients de l'API, sans secret.
