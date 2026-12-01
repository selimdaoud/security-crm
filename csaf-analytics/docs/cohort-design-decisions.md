# Cohortes : réflexion, décisions et stratégies de retour

Date : 3 novembre 2026. Statut : expérimentation de concept, non validée pour
prendre automatiquement des décisions d'exposition ou de déploiement de correctifs.

## Objectif

Réduire les vérifications répétées par le client. Une cohorte doit réunir des
vulnérabilités pour lesquelles une même question d'exposition peut être évaluée
sur un périmètre d'actifs défini. Le regroupement doit rester explicable et
conserver les différences entre CVE, produits, versions et composants.

Critère directeur : **une même réponse client peut-elle réellement servir pour
les différents membres de cette cohorte ?** Si la réponse demande tantôt une
vérification de service entrant, tantôt une vérification de client sortant,
le protocole commun ne suffit pas.

## Historique et constat de départ

La première version regroupait principalement par vecteur d'accès et protocole.
Le catalogue YAML rendait ce fonctionnement simple, déterministe et modifiable.
Cependant, « HTTP services and clients » réunissait 1 097 CVE, 172 produits et
2 963 findings sur le CPU d'octobre 2026. Le transport HTTP ne décrit pas, à lui
seul, une question d'exposition suffisamment précise pour des applications
client/serveur.

La phrase Oracle « network access via HTTP » peut décrire l'accès au produit
sans préciser la fonctionnalité atteinte ni le rôle du composant vulnérable.
Un nom de bibliothèque ne permet pas davantage d'établir son usage réel.

Les corrections précédentes restent indispensables : associer les descriptions
au bon produit/composant/version, conserver plusieurs descriptions quand elles
concernent la même entrée, ne pas copier un score CVSS d'un autre produit, et
garder une catégorie de revue lorsque les descriptions ne permettent pas une
affectation cohérente.

## Décision expérimentale : scénarios d'exposition

Le protocole reste un attribut consultable. Le regroupement principal repose
désormais sur des scénarios ou, faute de détails, sur les conditions d'accès
explicitement connues.

| Famille de scénarios | Vérification client recherchée |
|---|---|
| Fonctionnalités recevant des requêtes | Fonction déployée, sources autorisées, authentification et droits |
| Administration et gestion | Accès à la fonction identifiée, comptes et opérations de gestion |
| Connexions sortantes | Opération cliente, destinations, influence possible sur le pair ou l'URL |
| Applications clientes et entrées non fiables | Sources de contenu/code, contexte utilisateur et isolation |
| Traitement de fichiers, contenu ou code non fiables | Fonction de traitement, origine des entrées, identité d'exécution |
| Action d'une autre personne nécessaire à l'attaque | Personne concernée, action requise et origine du déclencheur |
| Accès réseau avec ou sans privilèges, rôle à préciser | Fonction réelle et comptes concernés, sans inventer de rôle |
| Exécution locale, réseau adjacent, accès physique | Permissions locales, proximité réseau ou accès matériel |
| Scénario à préciser | Informations manquantes ou contradictoires à examiner |

Le catalogue définit 16 cohortes, dont des distinctions d'authentification pour
les services entrants et de privilèges pour les groupes réseau provisoires.
Une cohorte sans finding n'est pas affichée dans le rapport.

## Stratégies adoptées

1. **Demander une preuve pour un rôle précis.** Une règle de rôle s'appuie sur
   une formulation explicite de la description ou un libellé précis de
   fonctionnalité, par exemple « HTTP Listener » ou « Management Console ».
   Ces libellés restent des indices de classement, à confirmer côté client.
2. **Ne pas transformer une métrique en architecture.** `AV:N` ne prouve pas
   une exposition Internet ; `PR:H` ne prouve pas une interface d'administration ;
   `UI:R` ne prouve pas un navigateur ou un client de messagerie.
3. **Conserver des groupes provisoires utiles.** Quand le rôle manque, distinguer
   accès sans privilèges, privilèges limités, privilèges élevés et action humaine.
   Les questions demandent alors explicitement de préciser le rôle et la fonction.
4. **Garder la priorité indépendante.** KEV, EPSS, scores, vecteurs et priorités
   P1–P4 sont conservés depuis les findings et le report-data d'entrée. Une
   nouvelle affectation de cohorte ne recalcule pas la priorité.
5. **Une affectation principale par finding.** La première règle applicable gagne.
   Un CVE peut rester présent dans plusieurs cohortes via des produits différents.
   Le modèle ne gère pas encore plusieurs questions indépendantes par finding.
6. **Respecter les descriptions multiples.** Chaque note est classée avec son
   propre composant, jamais avec les composants concaténés des autres notes.
   Une affectation commune est acceptée seulement si les cohortes et vecteurs
   d'accès concordent. Les divergences restent visibles ou nécessitent une revue.
7. **Conserver les inconnues.** Aucun score, vecteur, rôle, actif installé ou
   contrôle de sécurité client n'est inventé. Aucun enrichissement réseau ou
   classement par IA n'a été ajouté pour cette expérience.

Les règles spécifiques précèdent les règles générales. Dans une règle, les
champs se combinent par ET ; plusieurs expressions d'un même champ se combinent
par OU. Les comparaisons de protocole et les expressions sont insensibles à la
casse. Les métriques structurées conservent leur priorité sur la prose.

## Fichiers et versions

- Catalogue expérimental par défaut :
  [`oracle-cohorts.yaml`](../src/csaf_analytics/rules/oracle-cohorts.yaml),
  `schema_version: 2`, `rule_version: 2`.
- Catalogue protocolaire conservé sans modification :
  [`oracle-cohorts-protocol-v1.yaml`](../src/csaf_analytics/rules/oracle-cohorts-protocol-v1.yaml),
  `schema_version: 1`, `rule_version: 1`.
- Le moteur accepte les deux formats. Le format 2 ajoute `privileges`,
  `interaction`, `description_matches` et `component_matches` aux conditions.
- `classification_version: 3` identifie le moteur de cette expérience.
- Le texte ayant justifié un scénario précis apparaît dans `scenario_evidence`
  et dans le détail du finding. Les identifiants de règles, versions et empreintes
  restent enregistrés dans les sorties.

## Résultat observé sur le CPU d'octobre 2026

Entrée commune : `output/20261103T093855Z_cpuoct2026csaf_multicomponent`.
Les 5 076 findings affectés, 1 694 CVE et 202 produits sont conservés. Les
descriptions, scores, vecteurs et priorités sont identiques entre les essais.

| Cohorte v2 peuplée | CVE distinctes | Produits | Findings |
|---|---:|---:|---:|
| Accès réseau sans privilèges, fonction à préciser | 721 | 113 | 2 897 |
| Accès réseau avec privilèges limités, fonction à préciser | 370 | 107 | 605 |
| Applications clientes et entrées non fiables | 98 | 4 | 544 |
| Exécution et connexion locales | 257 | 70 | 423 |
| Opérations réseau avec privilèges élevés, fonction à préciser | 89 | 30 | 323 |
| Attaques réseau nécessitant l'action d'une autre personne | 154 | 56 | 224 |
| Réseau adjacent | 29 | 14 | 54 |
| Accès physique | 3 | 3 | 4 |
| Administration et gestion | 2 | 2 | 2 |

Les nombres de CVE et produits ne sont pas additifs. Les findings le sont ici,
puisqu'ils ont chacun une cohorte principale.

**Limite importante :** le plus grand groupe contient encore 57,1 % des findings.
Les groupes réseau dont le rôle reste à préciser en contiennent environ 79,8 %.
L'essai ne démontre donc pas que la granularité est résolue. Il distingue mieux
les conditions connues et rend explicite le manque de contexte. Les seuls groupes
de rôle précis alimentés par ce corpus sont les applications clientes et la
gestion ; les autres restent définis mais vides. Nous n'avons pas forcé leur
remplissage à partir des noms de produits.

L'ancienne cohorte HTTP et le nouveau groupe réseau sans privilèges n'ont pas
exactement le même périmètre : la v2 traverse les protocoles. Comparer leurs
tailles sert à examiner la concentration, pas à mesurer un transfert direct.
Le fichier `output/cohorts-cpuoct2026/cohort-comparison.json` conserve les
effectifs et les migrations agrégées de findings entre les deux taxonomies.

## Comparer et revenir en arrière

Le rapport courant est dans `output/cohorts-cpuoct2026/cohort-view.html`.
Le témoin v1 est préservé dans
`output/cohorts-cpuoct2026-protocol-v1/cohort-view.html`, avec son JSON, son CSV et
la copie exacte de ses règles. Les quatre animations sont régénérées sur la v2.
Le témoin et les bundles CSAF d'entrée ne sont pas modifiés.

Pour reproduire la v1 sans toucher au rapport courant :

```sh
csaf-analytics/.venv/bin/python csaf-analytics/cohort_report.py \
  csaf-analytics/output/20261103T093855Z_cpuoct2026csaf_multicomponent \
  --rules csaf-analytics/src/csaf_analytics/rules/oracle-cohorts-protocol-v1.yaml \
  --output-dir csaf-analytics/output/cohorts-cpuoct2026-protocol-restored
```

Pour rétablir la v1 comme configuration par défaut, copier le catalogue v1 sur
`oracle-cohorts.yaml`, puis régénérer le rapport. Le moteur sait toujours lire ce
format ; aucun retour arrière du code ni modification des données n'est requis.
Conserver une copie de la v2 avant cette opération si l'on veut poursuivre les
deux essais en parallèle. Ne pas utiliser un reset Git global : le dépôt contient
d'autres travaux indépendants.

## Prochaines décisions à prendre après revue

Examiner des exemples réels de chaque groupe avec un responsable de service.
Évaluer la réutilisation des réponses, les corrections de classement et les
exceptions importantes. Ajouter des règles à partir de cas récurrents vérifiés,
avec des exemples positifs et négatifs dans les tests. Une couverture élevée ne
constitue pas une preuve de qualité.

Si les descriptions restent trop pauvres, envisager des éléments explicites de
guidance fournisseur ou une correspondance de fonctionnalités revue et versionnée.
Ne pas élargir silencieusement les expressions jusqu'à remplir les groupes de
rôles. La gestion de plusieurs questions et réponses réutilisables par finding
reste une évolution possible, non implémentée dans cet essai.

## Correction de présentation : plages de versions (3 novembre 2026)

CVE-2026-66010 figurait sur trois entrées Oracle APEX correspondant aux plages
24.1.0–24.1.19, 24.2.0–24.2.18 et 26.1.0–26.1.2. Ce sont trois périmètres
affectés distincts, pas trois occurrences à dédupliquer. L'extracteur ne
reprenait pas le libellé source des branches `product_version_range`, ce qui
laissait les versions vides et rendait les cartes identiques.

Le libellé publié par Oracle est désormais conservé et la ligne du CVE indique
le nombre d'entrées produit/version. Les identifiants de findings, affectations
de cohortes et priorités restent inchangés. Le rapport courant utilise le bundle
`output/20261103T103506Z_cpuoct2026csaf_versionranges`. Les témoins historiques
sont conservés dans leur état d'origine, avec leurs limites de présentation.

## Navigation : famille, produit/version, CVE (3 novembre 2026)

L'exploration d'une cohorte suit désormais famille de produits → produit/version
→ CVE → détails des findings. La pagination des CVE est propre à chaque
produit/version. La version est toujours associée au produit : des libellés de
version identiques pour des produits différents ne sont pas fusionnés. Sans
version connue, les identifiants CSAF distincts restent séparés.

Le nombre de CVE d'une famille reste dédupliqué ; un CVE affectant plusieurs
versions apparaît sous chacune. Le score CVSS affiché dans le détail d'une
version provient de ses propres findings, tandis que la priorité de référence
reste celle du report-data. Ce changement concerne la navigation à l'écran ;
l'export PDF conserve l'organisation cohorte → produit → CVE demandée lors de
sa création, avec les findings et leurs versions sous chaque CVE.

## Périmètre partagé de produits/versions (3 novembre 2026)

La vue et les exports partagent un filtre multi-sélection portant sur les paires
exactes famille/produit/version publiée. Une sélection A/version 1 et B/version 2
ne sélectionne ni A/version 2 ni B/version 1. Les labels de versions inconnues
restent séparés par identifiant produit CSAF.

Le sélecteur autorise les produits entiers, les plages individuelles, la
recherche et les sélections partielles. Appliquer modifie le périmètre ; fermer
annule le brouillon. Le périmètre est conservé en mémoire pendant la navigation,
sans stockage de profils nommés. `null` représente toutes les versions ; un
ensemble vide représente explicitement zéro résultat. Réinitialiser remet
toutes les versions et ne supprime pas les autres filtres de recherche.

Les compteurs et cartes de cohortes reflètent le périmètre. Le PDF reprend les
paires sélectionnées sur toutes leurs cohortes ; le CSV reprend les findings
du périmètre dans la cohorte ouverte, avec ses filtres de recherche/priorité/
famille. Le sélecteur PDF est prérempli depuis le même périmètre, et générer le
PDF applique cette sélection à la vue. Les données de classification, les scores
et les vecteurs ne sont pas recalculés par ces filtres.

## Organisation du dépôt (4 novembre 2026)

L'extraction, le transport HTTP, l'enrichissement, le modèle de priorisation et
le rendu ont été séparés. `phase0.py` reste l'orchestrateur et réexporte les API
existantes. Les templates HTML et les assets CSS/JavaScript sont désormais des
ressources du package, intégrées aux rapports à la génération. Les variantes
animées partagent une implémentation dans le namespace `experiments`.

Le CLI regroupe les commandes et utilise une racine de données configurable.
Les rapports ont été consolidés sous `var/reports/` avec des liens de
compatibilité ; l'état SQLite existant est lié en place. Le manifeste de
migration permet de rétablir les anciens chemins sans supprimer les rapports.
Les anciens chemins de ce journal restent donc utilisables dans le workspace
migré. Le [guide de structure](repository-layout.md) documente les commandes et
les limites exactes du retour arrière.

Cette réorganisation ne change pas la taxonomie ni les règles. Les sorties
HTML de référence sont comparées octet par octet, en plus des tests fonctionnels
et des contrôles de hashes des bundles sources.


## Published baseline availability

The workspace migration and animation history above is retained for context.
Those local tools are not part of the published clean-clone baseline. The
[layout guide](repository-layout.md) describes the actual available paths; the
[scope inventory](../../docs/development/baseline-scope.md) records deferred tools.
No historical migration command or compatibility symlink is required for setup.
