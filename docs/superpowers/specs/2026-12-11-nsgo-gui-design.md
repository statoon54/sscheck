# sscheck — Interface de bureau native avec NSGo

Date : 2026-12-11 · Statut : approuvé le 2026-12-11

## Intention

Donner à sscheck une interface graphique native (fenêtre de bureau macOS, Windows, Linux) construite avec NSGo, pour :

1. **importer une liste de serveurs** à analyser sans passer par la ligne de commande ;
2. **régler les options d'analyse** (nombre de workers et toutes les options du CLI) dans un **écran de configuration qui sauvegarde la config** ;
3. lancer l'analyse et consulter les résultats ;
4. voir un **récapitulatif** de l'ensemble des serveurs analysés ;
5. **exporter** les résultats vers un classeur Excel.

L'application propose un thème clair et un thème sombre, et porte une identité visuelle propre (logo : gopher policier, insigne « S » entrelacé d'une coche).

La configuration sauvegardée par l'écran sert aussi au CLI : on règle une fois, les deux l'utilisent.

## Objectifs

- Nouveau binaire `sscheck-gui` (paquet `cmd/sscheck-gui`), application NSGo de bureau.
- Quatre écrans : **Import**, **Configuration**, **Résultats**, **Récapitulatif**.
- Thème **Système / Clair / Sombre**, choisi dans la Configuration (et via le sélecteur rapide de la barre latérale), enregistré dans la config.
- Export Excel (`.xlsx`, bibliothèque `github.com/xuri/excelize/v2`) depuis Résultats et Récapitulatif, et depuis le CLI (`--xlsx <fichier>`).
- Logo et icône d'application livrés dans le dépôt (`assets/logo/`).
- Mettre le barème au niveau de Mozilla Observatory actuel et **surveiller** ses évolutions (voir « Règles Observatory »).
- Fichier de configuration partagé, écrit par l'écran Configuration, lu par le CLI et la GUI.
- Le CLI lit ce fichier comme valeurs par défaut ; un flag passé explicitement l'emporte.

## Non-objectifs

- Remplacer ou modifier le mode `-i` (Bubbletea) : il reste tel quel.
- Cible NSGo terminal, mobile ou web.
- Persister la liste de serveurs importée entre deux lancements (liste de session).
- Historique des analyses : le récapitulatif porte sur la dernière analyse de la session ; pour garder une trace, on exporte vers Excel.
- Autres formats d'export depuis la GUI (CSV, JSON, PDF) ; le CLI garde son `--json`.
- ~~Empaquetage/release de la GUI~~ : levé le 2026-12-13 — la GUI est publiée pour macOS arm64 (DMG signé ad hoc) et Linux x64 (.deb, Arch, AppImage) dans la release GitHub du tag, construite par `nsgo build` dans un job macOS (pas par GoReleaser, qui garde le CLI).
- Annulation d'une analyse en cours (le `checker` n'a pas de `context`) — le bouton « Analyser » est simplement désactivé pendant l'analyse.

## Anti-objectifs

- Casser le comportement actuel du CLI : sans fichier de config, `sscheck` doit se comporter exactement comme avant (mêmes valeurs par défaut, mêmes sorties, tests existants verts).
- Dupliquer la logique d'analyse dans la GUI : elle appelle `internal/checker`, rien d'autre.
- Un écran de config qui « sauvegarde » sans le faire : une erreur d'écriture doit être visible, jamais un faux succès.

## Contraintes

- NSGo exige Go ≥ 1.27.5 : la directive `go` de `go.mod` passe de `1.27` à `1.27.5` (la machine a déjà go1.27.5).
- NSGo est jeune, API instable : utiliser la dernière version (`go get github.com/nsgo-dev/nsgo@latest`, outil `go get -tool github.com/nsgo-dev/nsgo/cmd/nsgo@latest`) et lire la source correspondante avant chaque API (le cache local contient v0.6.0).
- La GUI se vérifie et se teste avec `go tool nsgo check` / `go tool nsgo test`, pas `go test` direct (catalogues, plugins). Le reste du module garde `go test ./...` / `make`.
- Textes visibles de la GUI dans `locales/` (catalogues YAML ICU), jamais en dur. Langues : `en` et `fr`.
- Couleurs depuis le thème (`ui.ColorsOf(cx)`), pas de hex en dur.
- I/O (lecture du fichier importé, écriture de la config, analyse réseau) hors du goroutine moteur ; retour via `cx.Post`.
- Contrastes du thème sombre vérifiés (texte ≥ 4.5:1), y compris le texte blanc sur l'accent.

## Approches envisagées

1. **Fenêtre de bureau native, binaire séparé `cmd/sscheck-gui`** — *choisie.* Contrôles natifs (sélecteur de fichiers système, formulaire, tableau), le CLI et `-i` restent intacts, partage de `internal/checker` et d'un nouveau `internal/config`.
2. **NSGo en cible terminal à la place de Bubbletea** — écartée : pas de sélecteur de fichiers natif, styles en cellules, réécriture de `-i`.
3. **Même code NSGo pour bureau + terminal** — écartée : double effort de test et limites du terminal sur chaque écran pour un gain non demandé.

## Conception

### `internal/config` (nouveau)

```go
type Config struct {
    Workers         int               `yaml:"workers"`          // défaut 10
    Method          string            `yaml:"method"`           // défaut "HEAD"
    Timeout         int               `yaml:"timeout"`          // secondes, défaut 10
    Port            string            `yaml:"port,omitempty"`
    Proxy           string            `yaml:"proxy,omitempty"`
    Cookie          string            `yaml:"cookie,omitempty"`
    Headers         map[string]string `yaml:"headers,omitempty"`
    DisableSSL      bool              `yaml:"disable_ssl"`
    FollowRedirects bool              `yaml:"follow_redirects"` // défaut true
    ShowInfo        bool              `yaml:"show_info"`
    ShowCache       bool              `yaml:"show_cache"`
    ShowDeprecated  bool              `yaml:"show_deprecated"`
    ShowCookies     bool              `yaml:"show_cookies"`
    ShowCORS        bool              `yaml:"show_cors"`
    NoSummary       bool              `yaml:"no_summary"`
    Theme           string            `yaml:"theme"`            // system | light | dark, défaut system (GUI seulement)
}
```

- `Default() Config` : exactement les valeurs par défaut actuelles des flags.
- `Path() (string, error)` : `os.UserConfigDir()/sscheck/config.yaml`.
- `Load(path) (Config, error)` : fichier absent → `Default()` sans erreur ; champs absents → valeur par défaut ; YAML invalide → erreur.
- `Save(path, Config) error` : crée le dossier, écrit dans un fichier temporaire puis `os.Rename` (écriture atomique), permissions `0600` (le cookie et les en-têtes peuvent contenir un jeton).
- `Validate() error` : workers 1–100, timeout 1–300, méthode ∈ {HEAD, GET, POST, PUT, DELETE}, port vide ou 1–65535, proxy vide ou URL `http`/`https`/`socks5` analysable, noms d'en-têtes non vides.
- `Options() checker.Options` : conversion (méthode en majuscules).
- Bibliothèque YAML : `go.yaml.in/yaml/v3`.

Les options purement CLI (`--json`, `-i`, `--hfile`) ne sont pas dans la config.

### CLI (`cmd/root.go`)

- Nouveau flag `--config <chemin>` (défaut : `config.Path()`).
- Au démarrage : `config.Load`, puis chaque flag **explicitement passé** (`cmd.Flags().Changed(name)`) écrase la valeur chargée. `-H` passés s'ajoutent aux en-têtes de la config (le flag gagne en cas de même nom).
- Config invalide ou illisible → message d'erreur clair et sortie 1 (pas de repli silencieux).
- La lecture de fichier de cibles (`loadTargetsFromFile`) est déplacée dans `internal/targets` pour être partagée.

### `internal/targets` (nouveau)

- `Parse(r io.Reader) ([]string, error)` : une cible par ligne, ignore lignes vides et `#`, supprime les espaces (comportement actuel de `--hfile`).
- `Dedupe([]string) []string` : conserve l'ordre, compare sans tenir compte de la casse ni du `/` final.

### GUI (`cmd/sscheck-gui`)

Maquette de référence (clair, sombre, logo) : https://claude.ai/artifact/ETJpwLb4vXRoE1N9iiP4NG

Fenêtre unique, navigation par `ui.SidebarShell` ; en tête de barre latérale l'icône et le nom « sscheck », en pied le résumé de la config active et le sélecteur Clair/Sombre :

```
┌──────────────┬─────────────────────────────────────────────┐
│ ⬇ Import     │  Import                                     │
│ ⚙ Config     │  [Ouvrir un fichier…]  [Coller]  [Vider]    │
│ ▶ Résultats  │  ┌─────────────────────────────────────┐    │
│              │  │ https://example.com            [×]  │    │
│              │  │ github.com                     [×]  │    │
│              │  └─────────────────────────────────────┘    │
│              │  2 serveurs (1 doublon ignoré)  [Analyser ▶]│
└──────────────┴─────────────────────────────────────────────┘
```

**État partagé** (signaux au niveau racine) : liste des cibles (`core.NewCollection`), config courante (chargée au démarrage via `config.Load`), état d'analyse (en cours, progression, résultats).

**Écran Import**
- « Ouvrir un fichier… » : `cx.PickFiles` (filtre `.txt`, plusieurs fichiers autorisés), lecture et `targets.Parse` sur un goroutine, ajout à la liste puis dédoublonnage.
- « Coller » : `ui.Input` multiligne + bouton « Ajouter » qui passe le texte par `targets.Parse`.
- Liste avec bouton de suppression par ligne, « Vider ».
- Compteur et nombre de doublons ignorés ; erreurs de lecture affichées (toast ou message), la liste existante n'est pas perdue.
- « Analyser » (désactivé si liste vide ou analyse en cours) → lance l'analyse et bascule sur Résultats.

**Écran Configuration** (`ui.FormSection` / `ui.FormRow`)
- Sections : *Exécution* (workers `ui.NumberInput`, timeout, méthode `ui.Select`), *Connexion* (port, proxy, désactiver SSL, suivre les redirections), *Requête* (cookie, en-têtes personnalisés : liste éditable nom/valeur), *Affichage* (info, cache, deprecated, cookies, CORS).
- Le formulaire édite une copie ; « Enregistrer » → `Validate()`, puis `config.Save` hors moteur. Succès : toast « Configuration enregistrée » et la copie devient la config courante. Échec de validation : message sur le champ concerné, rien n'est écrit. Échec d'écriture : erreur affichée, config courante inchangée.
- « Rétablir les valeurs par défaut » remplit le formulaire avec `Default()` (sans enregistrer).
- Indicateur « modifications non enregistrées » ; l'analyse utilise toujours la config **enregistrée**.
- Affiche le chemin du fichier de config.

**Thème**
- Deux jeux de couleurs (clair, sombre) définis comme thèmes NSGo (`core.ParseTheme` depuis des YAML embarqués), appliqués à la racine avec `cx.SetTheme`. « Système » suit l'apparence de l'OS. Les composants prennent leurs couleurs via `ui.ColorsOf(cx)`, jamais en dur.
- Changer de thème s'applique immédiatement et est enregistré dans la config (même chemin que « Enregistrer », sans toucher aux autres champs modifiés non enregistrés).

**Écran Récapitulatif** (sur la dernière analyse de la session)
- Indicateurs : serveurs analysés (réussis / erreurs), score moyen et note correspondante, meilleur site, nombre de sites notés D ou moins.
- Répartition des notes par famille (A, B, C, D, F), en barres d'une seule couleur avec la valeur affichée (`base/plot` ou vues simples).
- En-têtes manquants les plus fréquents (nombre de sites concernés / sites joignables).
- Points d'attention : sites notés D ou moins et sites en erreur, avec leurs problèmes principaux ; un clic ouvre le détail dans Résultats.
- État vide identique à Résultats.

**Écran Résultats**
- Barre de progression `n / total (✓ ok | ✗ erreurs)` alimentée par `checker.CheckAllWithProgress` (callback → `cx.Post`).
- Tableau (`base/datatable`) : Site, Statut HTTP, Score, Note, Erreur ; moyenne des scores en pied.
- Sélection d'une ligne → panneau de détail : en-têtes présents/manquants avec leurs problèmes, règles de score appliquées, et selon la config : info, cache, cookies, CORS, redirection.
- État vide : « Aucune analyse — importez des serveurs ».

### Export Excel (`internal/export`, nouveau)

- `WriteXLSX(w io.Writer, results []*checker.Result, cfg config.Config, at time.Time) error`, construit avec excelize (pur Go, compatible avec les cibles sans cgo de NSGo).
- Classeur à quatre feuilles :
  1. **Récapitulatif** : date de l'analyse, options utilisées (méthode, workers, timeout…), indicateurs (serveurs, réussis, erreurs, score moyen et note), répartition des notes A–F, en-têtes manquants les plus fréquents.
  2. **Résultats** : une ligne par serveur — cible, URL effective, statut HTTP, score, note, en-têtes sûrs / manquants (nombres), liste des en-têtes manquants, erreur.
  3. **En-têtes** : une ligne par serveur × en-tête — présent ou non, valeur, problèmes détectés, sévérité.
  4. **Règles** : une ligne par serveur × règle de score — description, modificateur, appliquée ou non (bonus sous 90).
- Mise en forme : ligne d'en-tête figée et en gras, filtres automatiques, largeurs de colonnes ajustées, note colorée (mise en forme conditionnelle), scores en nombres (pas en texte) pour permettre tris et formules.
- GUI : bouton « Exporter vers Excel… » → `cx.SaveFile` (nom proposé `sscheck-AAAA-MM-JJ-HHMM.xlsx`) ; écriture hors moteur ; toast de succès ou d'erreur. Désactivé tant qu'aucune analyse n'est terminée.
- CLI : flag `--xlsx <fichier>` (compatible avec la sortie texte ou `--json`) ; écrit le classeur après l'analyse, erreur → message et code de sortie 1.

### Logo

- `assets/logo/sscheck-icon.svg` : logo du README (gopher policier, casquette avec insigne « S » + coche), 512×512, coins arrondis.
- `assets/logo/sscheck-app-icon.svg` : icône d'application (décision du 2026-12-12) — l'écusson au S entrelacé de la barre latérale, tissage redessiné pour les grandes tailles ; rendu 1024 px dans `cmd/sscheck-gui/assets/Icon.png`.
- `assets/logo/sscheck-mark.svg` : emblème seul (bouclier, S entrelacé d'une coche) pour 16–32 px et le favicon.
- Brancher l'icône dans `nsgo.yaml` (icône d'app), l'afficher dans la barre latérale, l'ajouter au README.
- Le gopher est un personnage dessiné pour sscheck (inspiré du gopher de Go de Renée French, CC BY 4.0) : mentionner l'attribution dans le README.

### Règles Observatory

Comparaison du barème de `internal/checker/scoring.go` avec la table de score de mdn/mdn-http-observatory (`src/grader/charts.js`, v1.7.2 du 2026-10-26). Règles absentes ou différentes chez sscheck :

| Test | Observatory | sscheck aujourd'hui |
|---|---|---|
| COOP (nouveau, v1.7.0, 2026-09) | +10 `same-origin` / `same-origin-allow-popups` / `noopener-allow-popups`, −5 invalide | non noté |
| COEP (nouveau, v1.7.0, 2026-09) | +10 `require-corp` / `credentialless`, −5 invalide | non noté |
| Redirection HTTP→HTTPS | −20 absente ou pas vers HTTPS, −10 pas HTTPS dès la 1re redirection, −5 hors hôte | non noté |
| CSP bonus | +10 sans unsafe avec `default-src 'none'`, +5 sans unsafe | absent |
| CSP schéma non sécurisé | −20 (actif), −10 (passif uniquement), −25 en-tête invalide | partiel |
| Cookies | −20 SameSite invalide, −20 anti-CSRF sans SameSite, −10 session sans Secure mais HSTS | absent |
| SRI | −20 / −50 scripts externes chargés en HTTP | seulement −5 / +5 |
| HSTS | +5 seulement si le domaine est **dans la liste preload** ; −20 en-tête invalide | +5 dès la directive `preload` |
| X-Frame-Options | +5 aussi via CSP `frame-ancestors` | à vérifier |
| CORP | `same-site` +10 ; en-têtes dupliqués = invalide (v1.7.0) | dupliqués non traités |
| Referrer-Policy | −5 en-tête invalide | absent |
| HTML non analysable | −20 | absent |

Ce chantier touche `internal/checker` et ses tests, indépendamment de la GUI : **il fera l'objet de son propre plan**, après la GUI. Chaque règle ajoutée reprend l'identifiant Observatory (ex. `coop-implemented-with-same-origin`) dans `ScoreRule` pour faciliter les comparaisons.

**Décisions (2026-12-13)** :

- **HSTS preload** : vérification dans la liste de préchargement **en option, désactivée par défaut** (`--hsts-preload-check`, `hsts_preload_check` dans la config, case dans Configuration). Elle interroge `https://hstspreload.org/api/v2/status?domain=<hôte>`, un service tiers qui reçoit alors chaque domaine analysé : le README et l'aide le disent. Désactivée, le bonus +5 reste accordé dès la directive `preload` (avec `includeSubDomains`), comme avant, et la règle l'indique (« non vérifié »).
- **Redirection HTTP→HTTPS** : vérifiée **par défaut** (une requête de plus vers `http://<hôte>` par site) ; `--no-redirect-check` / `redirect_check: false` / case dans Configuration la coupent. Coupée, aucune règle de redirection n'est notée.
- `html-not-parseable` n'est pas reprise : le parseur HTML de Go (`golang.org/x/net/html`) accepte tout document, comme jsdom ; l'instantané la liste parmi les règles ignorées, avec la raison.
- **Méthode par défaut : GET** (décidé le 2026-12-13), comme Observatory : en HEAD, les règles SRI ne peuvent pas s'appliquer et certains serveurs envoient d'autres en-têtes. HEAD reste disponible (`-m HEAD`, `method: HEAD`) ; une config déjà enregistrée garde sa méthode. Le corps n'est lu que pour une réponse HTML, au plus 2 Mio.
- Les règles HTML (SRI) restent réservées au mode GET.

**Surveillance** : un workflow GitHub Actions hebdomadaire (`observatory-watch.yaml`) récupère la dernière release de mdn/mdn-http-observatory, extrait la table de score de `src/grader/charts.js` et la compare à un instantané versionné (`internal/checker/testdata/observatory-score-table.json`). En cas d'écart, il ouvre (ou met à jour) une issue « Barème Observatory modifié » listant les règles ajoutées, retirées ou modifiées. Aucune modification automatique du code.

### Tests

- `internal/config` : défauts, aller-retour Save/Load, fichier absent, YAML invalide, champs partiels, validation (table-driven), permissions 0600.
- `internal/targets` : parsing (commentaires, vides, espaces), dédoublonnage.
- `cmd` : priorité flag > config > défaut ; sans fichier, comportement identique à aujourd'hui.
- `internal/export` : relire le classeur produit avec excelize — noms et ordre des feuilles, en-têtes de colonnes, une ligne par serveur, score numérique, ligne d'erreur pour un serveur en échec, liste vide gérée.
- GUI (`nsgotest`, headless) : import par collage + dédoublonnage + suppression ; config enregistrée puis relue (dossier temporaire) ; validation refusée ; analyse contre un `httptest.Server` local remplissant le tableau.

### Outillage

- `nsgo.yaml` et `locales/` pour l'application GUI.
- Makefile : cibles `gui` (`go tool nsgo build`), `gui-dev` (`go tool nsgo dev`), `gui-test` (`go tool nsgo test ./cmd/sscheck-gui/...`).
- CI : ajouter une étape `go tool nsgo check` + `go tool nsgo test` pour la GUI ; les étapes existantes restent.
- README : section « Interface graphique » et « Fichier de configuration ».

## Laissé au constructeur

- Emplacement exact de `nsgo.yaml`/`locales/` selon ce que NSGo accepte pour un main package non racine (`cmd/sscheck-gui`). Si NSGo impose l'app à la racine d'un module, basculer sur un module imbriqué `gui/` (avec `replace` vers le module parent) — à signaler avant de le faire.
- Choix des icônes (lucide), dimensions de la fenêtre, mise en page fine du détail.
- Contenu exact des messages dans les catalogues.

## Décisions prises par Claude (à vérifier)

- Fichier de config en YAML dans `os.UserConfigDir()/sscheck/config.yaml`, permissions 0600, partagé avec le CLI.
- Flag `--config` et règle « un flag explicite l'emporte ».
- Bornes de validation (workers 1–100, timeout 1–300 s).
- Liste importée non persistée ; pas d'annulation ni d'export dans cette version.
- Interface en anglais et français.
- Thème « Système » par défaut ; palette sombre de la maquette.
- Récapitulatif limité à la dernière analyse de la session (pas d'historique) — décidé avec toi, avec l'export Excel comme trace.
- Export Excel aussi dans le CLI (`--xlsx`) et structure du classeur en quatre feuilles.
- Mise à jour du barème Observatory traitée dans un second plan ; surveillance par issue GitHub hebdomadaire, sans modification automatique.
