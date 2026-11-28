//! server::sauvegarde_planifiee — L'ORDONNANCEUR DE SAUVEGARDE NATIF du démon (`OPS NATIVE #1`) : ce qui
//! rend `docker run` et le binaire host self-backup sans sidecar ni init-container. Porte le réglage
//! (`PLUME_BACKUP_*`, intervalle 0 = désactivé donc aucun thread), la résolution FAIL-CLOSED d'une
//! destination objet `s3://…` sous la fonctionnalité `s3_backup`, le CYCLE testable
//! `scheduled_backup_cycle` (backup B1 compressé -> fichier temporaire -> rename atomique -> rétention
//! KEEP-N) et le signal de posture que la publication d'une archive doit émettre.
//! Sous-module de `server` (cf. `server/mod.rs`), qui ré-exporte sa surface `pub(crate)` sous les
//! chemins d'origine — `crate::server::spawn_backup_scheduler` et `crate::server::scheduled_backup_cycle`
//! restent valides.
use super::*;

// OPS NATIVE #1 — SCHEDULER DE BACKUP IN-DAEMON. Rend `docker run` / le binaire host self-backup TURNKEY
// (zéro sidecar shell, zéro mc/S3, zéro init-container). Gaté sur `PLUME_BACKUP_INTERVAL` (secondes) :
//   - 0 / absent  -> DÉSACTIVÉ : aucun thread spawné -> comportement byte-identique. (`deploy/k3s.yaml` POSE
//     cette variable dans son unique conteneur — lu le 2026-08-22 ; il n'y a plus de sidecar shell mc/S3.)
//   - > 0         -> boucle : (optionnel backup-on-start) puis toutes les INTERVAL s : backup B1 compressé
//     (`backup_compressed`, MÊME code B1 que la CLI/sidecar -> fidélité round-trip prouvée ; streaming, RAM
//     bornée, 2 Go-safe) vers un fichier TEMP dans DEST puis RENAME ATOMIQUE en `plume-<TS>.db.age` -> rétention
//     KEEP-N (`backup_keep_recent_plan`) -> log. BEST-EFFORT : toute erreur logge + continue (jamais de crash).
// Sink LOCAL par défaut (`PLUME_BACKUP_DEST`, défaut `<dir(db)>/backups`) = le besoin host/Docker (monter un
// volume suffit). `s3://…` : voir le bloc « DESTINATION OBJET » ci-dessous — implémenté SOUS LA FEATURE
// `s3_backup` (OFF par défaut), refusé avec un log clair sans elle. Dans les deux cas, JAMAIS un faux backup
// local silencieux sous un nom de destination distante.
//
// REND LA POIGNÉE DU FIL LANCÉ, `None` quand l'ordonnanceur est désactivé (aucun fil). L'appelant de
// production (`boucles_de_fond.rs`) ignore cette valeur : la poignée est lâchée aussitôt, et la lâcher ne
// demande PAS l'arrêt — le fil reste détaché et vit autant que le processus, comme avant.
pub(crate) fn spawn_backup_scheduler(conf: HashMap<String, String>, db_path: String) -> Option<FilDuPlanificateur> {
        let interval: u64 = cfg(&conf, "PLUME_BACKUP_INTERVAL", "0").parse().unwrap_or(0);
        if interval == 0 { return None; } // DÉSACTIVÉ (défaut) -> aucun thread -> byte-identique.
        let arret = std::sync::Arc::new(ArretDuPlanificateur::default());
        let arret_du_fil = std::sync::Arc::clone(&arret);
        let fil = std::thread::spawn(move || {
            let _arme = demarrer_le_planificateur(conf, db_path, interval, &arret_du_fil);
        });
        Some(FilDuPlanificateur { arret, fil })
}

/// LA POIGNÉE DU FIL DE L'ORDONNANCEUR, rendue par `spawn_backup_scheduler` quand il est armé.
///
/// CE QU'ELLE NE CHANGE PAS : aucun `Drop` n'est écrit. Lâcher la poignée — ce que fait la production —
/// ne demande pas l'arrêt et n'attend rien ; le fil continue, détaché, exactement comme lorsque la
/// fonction ne rendait rien. Hors tests, personne ne lit ses champs, d'où l'`allow` ci-dessous.
///
/// CE QU'ELLE REND POSSIBLE : ARRÊTER le fil puis ATTENDRE SA FIN avant de détruire le répertoire où il
/// écrit. Sans elle, un test qui lançait l'ordonnanceur sur un temporaire possédé ne pouvait que détruire
/// le temporaire pendant que le fil y écrivait encore. MESURÉ le 2026-09-24 : la destination objet refusée
/// fait ouvrir la base source par le fil pour y poser le signal « sauvegarde sans archive », donc créer
/// `plume.db` puis — `PRAGMA journal_mode=WAL` de `db/schema.sql` — `plume.db-wal` et `plume.db-shm`, et
/// jouer toute la chaîne de migrations. Quand l'un de ces fichiers naît entre l'inventaire et le `rmdir` du
/// nettoyage récursif, le `rmdir` échoue (répertoire non vide) et le nettoyage l'ignore ; la base, elle, a
/// été déliée, et SQLite, qui voit sa base déliée, ne fait pas de point de reprise à la fermeture et ne
/// supprime ni `-wal` ni `-shm` (vérifié à part : base déliée -> les deux restent ; base intacte -> aucun).
/// Le répertoire reste, avec le journal de toute la migration. Sous charge (24 exécutions parallèles du
/// test, huit tours, sur un système de fichiers FUSE dont le `rmdir` élargit la fenêtre), 86 répertoires
/// `adv-objet-src` sont restés, avec `-wal` et/ou `-shm` et jamais `plume.db` ; sans charge, 0 sur 60.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct FilDuPlanificateur {
    arret: std::sync::Arc<ArretDuPlanificateur>,
    fil: std::thread::JoinHandle<()>,
}

impl FilDuPlanificateur {
    /// Demande l'arrêt, puis ATTEND la fin du fil. Une attente en cours est écourtée ; un travail en
    /// cours (préparation, signal de posture, cycle) n'est PAS interrompu au milieu d'une écriture : il va
    /// jusqu'au bout, et c'est lui qu'on attend. Au retour `Ok`, le fil a fini : plus rien ne peut écrire.
    ///
    /// Le délai ne mesure rien : il transforme en échec NOMMÉ ce qui serait sinon une suite pendue (un fil
    /// qui ne rendrait jamais la main parce qu'une attente aurait cessé d'écouter l'arrêt).
    #[cfg(test)]
    pub(crate) fn arreter_et_attendre(self) -> Result<(), String> {
        const DELAI_AVANT_D_ACCUSER: Duration = Duration::from_secs(120);
        self.arret.demander();
        let limite = std::time::Instant::now() + DELAI_AVANT_D_ACCUSER;
        while !self.fil.is_finished() {
            if std::time::Instant::now() >= limite {
                return Err(format!(
                    "le fil de l'ordonnanceur n'a pas rendu la main {DELAI_AVANT_D_ACCUSER:?} après la demande \
                     d'arrêt : une de ses attentes n'écoute plus l'arrêt"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.fil.join().map_err(|_| "le fil de l'ordonnanceur a paniqué".to_string())
    }
}

/// LE SIGNAL D'ARRÊT DU FIL : un drapeau sous verrou et sa condition de réveil. Toutes les attentes du fil
/// passent par lui au lieu de `std::thread::sleep`. Sans demande d'arrêt — la production n'en fait jamais —
/// une attente dure exactement sa durée, comme le sommeil qu'elle remplace ; avec une demande, elle rend la
/// main tout de suite.
#[derive(Default)]
struct ArretDuPlanificateur {
    demande: std::sync::Mutex<bool>,
    reveil: std::sync::Condvar,
}

impl ArretDuPlanificateur {
    /// Attend `duree`, ou moins si l'arrêt est demandé ; rend `true` quand l'arrêt est demandé. Le prédicat
    /// est re-testé à chaque réveil : un réveil sans notification ne raccourcit pas l'attente.
    fn attendre_ou_etre_arrete(&self, duree: Duration) -> bool {
        let demande = self.demande.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (demande, _) = self.reveil
            .wait_timeout_while(demande, duree, |demande| !*demande)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *demande
    }

    #[cfg(test)]
    fn demander(&self) {
        *self.demande.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.reveil.notify_all();
    }
}

/// `P9.4-a` — PRÉPARER, PUIS BOUCLER, EN DEUX FONCTIONS. La préparation rend sa cause d'échec comme VALEUR
/// (`?` sur chaque lecture) ; c'est ici, à l'unique point de décision, qu'un planificateur qui ne pourra
/// JAMAIS publier le DIT par le signal de `P9.4-b` (événement SOC durable, non purgeable) et non par une
/// seule ligne de journal d'hôte — puis rend `false` : il n'est pas armé. La boucle, elle, ne décide rien
/// et ne rend la main que sur un arrêt DEMANDÉ, ce que seule la poignée des tests fait.
fn demarrer_le_planificateur(conf: HashMap<String, String>, db_path: String, interval: u64, arret: &ArretDuPlanificateur) -> bool {
        let pret = match preparer_le_planificateur(&conf, &db_path, interval) {
            Ok(p) => p,
            Err(cause) => {
                eprintln!("[backup-sched] {cause} -> scheduler DÉSACTIVÉ, et c'est signalé (aucune archive ne sera publiée)");
                signaler_qu_aucune_archive_n_a_ete_publiee(&db_path, db_key().as_deref(), "destination", &cause);
                return false;
            }
        };
        boucle_du_planificateur(db_path, pret, arret);
        true
}

/// Ce que la boucle a besoin de savoir, résolu UNE fois au démarrage (cf. `P9.4-a` : ces scalaires ne
/// sont jamais relus — c'est écrit dans le corpus des trois modes).
struct PlanificateurPret {
    dest: String,
    keep: usize,
    interval: u64,
    on_start: bool,
    #[cfg(feature = "s3_backup")]
    sink_objet: Option<std::sync::Arc<sink_s3::CibleS3>>,
    /// `P7.20-f` — la racine des jours-files froids à mettre à l'abri après chaque cycle (même dérivation que
    /// l'aging et `cold-backup-plan` : `cold_root`), résolue une fois comme le reste.
    #[cfg(feature = "cold_tier")]
    cold_dir: std::path::PathBuf,
}

/// Lit les réglages et prépare la destination. `Err(cause)` = le planificateur ne pourra JAMAIS publier
/// (destination objet non compilée ou irrésoluble, répertoire impossible à créer) — chaque échec est
/// PROPAGÉ, aucune branche ne se tait. Le gate d'activation (`PLUME_BACKUP_INTERVAL`) reste chez l'appelant.
fn preparer_le_planificateur(conf: &HashMap<String, String>, db_path: &str, interval: u64) -> Result<PlanificateurPret, String> {

        // DEST par défaut = `<dir(db_path)>/backups` : À CÔTÉ de la base -> déjà sur le volume monté, zéro config.
        let default_dest = std::path::Path::new(db_path).parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| d.join("backups").to_string_lossy().into_owned())
            .unwrap_or_else(|| "backups".to_string());
        let dest = cfg(conf, "PLUME_BACKUP_DEST", &default_dest);
        let keep: usize = cfg(conf, "PLUME_BACKUP_KEEP", "24").parse().unwrap_or(24).max(1);
        let on_start = cfg(conf, "PLUME_BACKUP_ON_START", "0") == "1";

        // ─── DESTINATION OBJET (`s3://…`) ────────────────────────────────────────────────────────────
        // SANS la feature `s3_backup` : le module `sink_s3` n'existe pas dans ce binaire, et la branche
        // ci-dessous est celle qui a toujours été là — refus explicite, scheduler désactivé. C'est ce qui
        // rend le profil par défaut inchangé (aucun `s3://` accepté, aucune socket, aucun thread).
        #[cfg(not(feature = "s3_backup"))]
        if dest.starts_with("s3://") {
            return Err(format!(
                "PLUME_BACKUP_DEST={dest} : sink S3 natif-Rust NON COMPILÉ dans ce binaire (feature `s3_backup`, \
                 OFF par défaut) ; utilisez un répertoire LOCAL (volume monté), recompilez avec \
                 `--features s3_backup`, ou passez par un dépôt objet externe"));
        }
        // AVEC la feature : la destination objet est RÉSOLUE MAINTENANT, au démarrage, pas au premier cycle.
        // Une configuration incomplète arrête l'ordonnanceur ici avec sa cause NOMMÉE — elle ne le laisse
        // JAMAIS écrire en local sous un nom de destination distante, ce qui ferait croire à des sauvegardes
        // hors du nœud alors qu'il n'y en aurait aucune. Les identifiants passent par `cfg_secret` (donc
        // `_FILE`/`_REF` -> `vault:`/`file:`/`env:`) et aucune de leurs valeurs n'entre dans une ligne de
        // journal (cf. le type `Matiere` de `sink_s3`).
        #[cfg(feature = "s3_backup")]
        let sink_objet: Option<std::sync::Arc<sink_s3::CibleS3>> = if dest.starts_with("s3://") {
            let c = sink_s3::depuis_reglages(conf, &dest)
                .map_err(|e| format!("PLUME_BACKUP_DEST={dest} : {e} (fail-closed ; aucune sauvegarde locale ne sera écrite sous ce nom)"))?;
            eprintln!("[backup-sched] destination OBJET résolue : {c:?}");
            Some(std::sync::Arc::new(c))
        } else {
            None
        };
        // ZONE DE PRÉPARATION LOCALE : un dépôt objet envoie un FICHIER, il faut donc l'écrire quelque part
        // d'abord. Ce répertoire porte aussi la rétention KEEP-N locale, qui reste le filet quand le dépôt
        // distant échoue. La rétention DISTANTE, elle, n'est pas implémentée : c'est une règle de cycle de vie
        // du bucket, mécanisme natif de tous les fournisseurs (cf. l'en-tête de `sink_s3`).
        #[cfg(feature = "s3_backup")]
        let dest = if sink_objet.is_some() { cfg(conf, sink_s3::CLE_S3_STAGING, &default_dest) } else { dest };

        preparer_la_destination(&dest)?;
        Ok(PlanificateurPret {
            dest,
            keep,
            interval,
            on_start,
            #[cfg(feature = "s3_backup")]
            sink_objet,
            #[cfg(feature = "cold_tier")]
            cold_dir: crate::cold_store::cold_root(conf, db_path),
        })
}

/// La boucle du planificateur, dans son fil : mise en route, première attente DÉRIVÉE, puis un cycle par
/// intervalle. Elle ne décide rien — tout ce qui pouvait échouer a été résolu par `preparer_le_planificateur`.
/// Elle ne rend la main que sur un arrêt DEMANDÉ, entendu pendant une attente : un cycle commencé va au bout.
fn boucle_du_planificateur(db_path: String, pret: PlanificateurPret, arret: &ArretDuPlanificateur) {
        let PlanificateurPret { dest, keep, interval, on_start, .. } = pret;
        eprintln!(
            "[backup-sched] ACTIF : intervalle={interval}s dest={dest} keep={keep} on_start={on_start} \
             (B1 age(zstd), rename atomique, rétention KEEP-N, best-effort)");
        // laisse passer le bind + la liveness (comme les autres boucles)
        if arret.attendre_ou_etre_arrete(Duration::from_secs(90)) { return; }
        // UN SEUL point d'appel du cycle, quel que soit le sink -> le chemin local et le chemin objet ne
        // peuvent pas diverger sur la cadence, le démarrage à chaud ou la rétention.
        #[cfg(feature = "s3_backup")]
        let sink_objet = pret.sink_objet;
        // `P7.20-f` — LES JOURS FROIDS SONT MIS À L'ABRI APRÈS CHAQUE CYCLE, à côté des archives : résolu une
        // fois, dit une fois au démarrage, joué par `mettre_a_l_abri_les_jours_froids_apres_le_cycle`.
        #[cfg(feature = "cold_tier")]
        let cold_dir = pret.cold_dir;
        #[cfg(feature = "cold_tier")]
        {
            #[cfg(feature = "s3_backup")]
            let note_objet = if sink_objet.is_some() {
                " — destination OBJET : chaque copie est ensuite DÉPOSÉE sous sa clé et confirmée ; une copie sans dépôt confirmé est retirée et rejouée au cycle suivant (P7.20-m)"
            } else {
                ""
            };
            #[cfg(not(feature = "s3_backup"))]
            let note_objet = "";
            eprintln!(
                "[backup-sched] escrow froid ACTIF : les jours-files scellés de {} sont copiés verbatim sous {dest}/{} \
                 après chaque cycle (incrémental, jamais de suppression){note_objet}",
                cold_dir.display(),
                crate::cold_store::escrow_local::RACINE_DE_L_ESCROW
            );
        }
        #[cfg(feature = "s3_backup")]
        let cycle = |db: &str, d: &str, k: usize| {
            match sink_objet.as_deref() {
                Some(cible) => {
                    run_scheduled_backup_objet(db, d, k, cible);
                }
                None => run_scheduled_backup(db, d, k),
            }
            #[cfg(feature = "cold_tier")]
            {
                let rendu = mettre_a_l_abri_les_jours_froids_apres_le_cycle(db, &cold_dir, d);
                // `P7.20-m` — avec une destination objet, les copies faites à ce tour sont déposées une par une.
                // Les trois autres issues sont NOMMÉES : rien de neuf à déposer, escrow local non joué (sa
                // cause est dite par l'escrow lui-même), destination locale (le dépôt n'existe pas).
                match (sink_objet.as_deref(), rendu) {
                    (Some(cible), Some(rendu)) if !rendu.copies_faites.is_empty() => {
                        let depot = sink_s3::deposer_les_jours_froids(cible, &rendu.copies_faites, &fmt_backup_ts(now()));
                        for l in &depot.lignes { eprintln!("[backup-sched-objet] jour froid {l}"); }
                        eprintln!("[backup-sched-objet] escrow froid : {}", depot.phrase());
                    }
                    (Some(_), Some(_)) => {} // aucune copie neuve ce tour : rien à déposer, et l'escrow local l'a déjà dit s'il y avait à dire
                    (Some(_), None) => eprintln!("[backup-sched-objet] aucun dépôt des jours froids ce cycle : l'escrow local n'a pas été joué (cause dite ci-dessus)"),
                    (None, _) => {} // destination locale : la zone de préparation EST la destination, il n'y a pas de dépôt
                }
            }
        };
        #[cfg(not(feature = "s3_backup"))]
        let cycle = |db: &str, d: &str, k: usize| {
            run_scheduled_backup(db, d, k);
            #[cfg(feature = "cold_tier")]
            mettre_a_l_abri_les_jours_froids_apres_le_cycle(db, &cold_dir, d);
        };
        // `P9.4-a` — LA PREMIÈRE ATTENTE EST DÉRIVÉE DE LA DERNIÈRE ARCHIVE, JAMAIS D'UN INTERVALLE ENTIER.
        // Avant : « on_start ? cycle : rien », puis un intervalle ENTIER de sommeil — chaque redémarrage
        // repoussait la sauvegarde d'un intervalle, en silence, et un processus qui redémarre plus souvent
        // que son intervalle n'en produisait JAMAIS. Le planificateur lit désormais ce qu'il écrit lui-même :
        // la plus récente archive RÉGULIÈRE de la destination. Aucune -> tout de suite ; une archive plus
        // ancienne que l'intervalle -> tout de suite ; une archive fraîche -> le reste de l'intervalle.
        // `PLUME_BACKUP_ON_START=1` reste le geste qui FORCE une sauvegarde même devant une archive fraîche.
        let mesure = premiere_attente_derivee(&dest, interval, now());
        let premiere = if on_start { 0 } else { mesure.secondes };
        eprintln!(
            "[backup-sched] première sauvegarde dans {premiere}s — dérivée de {} archive(s) régulière(s) de {dest}{}{} \
             (intervalle {interval}s, on_start={on_start}) ; un redémarrage ne repousse plus la cadence",
            mesure.archives_regulieres,
            if mesure.repertoire_lisible { "" } else { " — RÉPERTOIRE ILLISIBLE, donc tout de suite" },
            if mesure.entrees_illisibles > 0 { format!(", {} entrée(s) illisible(s) ignorée(s)", mesure.entrees_illisibles) } else { String::new() },
        );
        if arret.attendre_ou_etre_arrete(Duration::from_secs(premiere)) { return; }
        loop {
            cycle(&db_path, &dest, keep);
            if arret.attendre_ou_etre_arrete(Duration::from_secs(interval)) { return; }
        }
}

/// La destination des archives, créée si besoin. Rend la CAUSE d'un échec comme valeur (aucune branche
/// n'abandonne rien ici) : c'est l'appelant qui décide ce qu'un cycle impossible doit dire.
fn preparer_la_destination(dest: &str) -> Result<(), String> {
        std::fs::create_dir_all(dest).map_err(|e| format!("création DEST {dest} impossible : {e}"))
}

/// `P9.4-a` — CE QUE LA PREMIÈRE ATTENTE A LU, ET CE QU'ELLE N'A PAS PU LIRE. Une lecture abandonnée se COMPTE,
/// elle ne se tait pas (`check_coverage_loss_is_never_silent`) : le journal de démarrage publie ces comptes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PremiereAttente {
    /// Secondes à attendre avant le premier cycle (0 = tout de suite).
    pub(crate) secondes: u64,
    /// Archives RÉGULIÈRES lues (nom classé régulier ET instant de fichier lisible).
    pub(crate) archives_regulieres: u32,
    /// Entrées du répertoire qu'on n'a pas pu lire (entrée, métadonnées ou instant illisibles) — IGNORÉES, et dites.
    pub(crate) entrees_illisibles: u32,
    /// Le répertoire lui-même s'est-il laissé lister ? Sinon `secondes` vaut 0 : quand on ne sait pas, on sauvegarde.
    pub(crate) repertoire_lisible: bool,
}

/// `P9.4-a` — Secondes à attendre avant le PREMIER cycle, dérivées de la plus récente archive RÉGULIÈRE
/// (`plume-<TS>.db.age`, classée par `classify_backup_name` — la SEULE fonction qui connaît les formes de
/// nom, jamais une seconde écriture du motif) présente dans `dest_dir` : `max(0, dernière + interval − now)`,
/// borné par `interval`. AUCUNE archive lisible, répertoire absent ou illisible -> 0 : quand on ne sait pas,
/// on sauvegarde — l'inverse (attendre un intervalle entier faute de savoir) est exactement le défaut fermé —
/// et ce qui n'a pas pu être lu est COMPTÉ dans la mesure rendue, jamais avalé.
/// L'instant de l'archive est celui de son FICHIER (mtime), pas celui de son nom : le nom porte la seconde de
/// la prise, le fichier porte celle de la publication, et c'est la publication qui compte pour la cadence.
/// PURE sur le système de fichiers : testable avec un répertoire fabriqué et des mtimes posés.
pub(crate) fn premiere_attente_derivee(dest_dir: &str, interval: u64, now_ts: i64) -> PremiereAttente {
        let mut mesure = PremiereAttente { secondes: 0, archives_regulieres: 0, entrees_illisibles: 0, repertoire_lisible: true };
        let entrees = match std::fs::read_dir(dest_dir) {
            Ok(e) => e,
            Err(_) => {
                mesure.repertoire_lisible = false; // COMPTÉ et publié : « tout de suite », et le journal dit pourquoi
                return mesure;
            }
        };
        // Le plus récent instant lu, ou aucun : `archives_regulieres` en tient le compte, la valeur suit.
        let mut derniere: i64 = i64::MIN;
        for entree in entrees {
            let e = match entree {
                Ok(e) => e,
                Err(_) => { mesure.entrees_illisibles += 1; continue; }
            };
            if !matches!(classify_backup_name(&e.file_name().to_string_lossy()), ParsedBackup::Regular(_)) { continue; }
            let instant = match e.metadata().and_then(|md| md.modified()) {
                Ok(t) => t,
                Err(_) => { mesure.entrees_illisibles += 1; continue; }
            };
            let secondes_epoch = match instant.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_secs() as i64,
                Err(_) => { mesure.entrees_illisibles += 1; continue; }
            };
            mesure.archives_regulieres += 1;
            derniere = derniere.max(secondes_epoch);
        }
        if mesure.archives_regulieres > 0 {
            mesure.secondes = (derniere + interval as i64 - now_ts).clamp(0, interval as i64) as u64;
        }
        mesure
}

/// Un CYCLE du scheduler natif (résout clé+destinataire depuis l'ENV `PLUME_DB_KEY` / `PLUME_BACKUP_AGE_RECIPIENT`,
/// EXACTEMENT comme la CLI/sidecar) puis délègue au cœur testable `scheduled_backup_cycle`.
fn run_scheduled_backup(db_path: &str, dest_dir: &str, keep: usize) {
        let recipient = backup_age_recipient();
        scheduled_backup_cycle(db_path, dest_dir, keep, db_key().as_deref(), recipient.as_deref());
}

/// MÊME cycle, suivi du DÉPÔT sur la destination objet. Trois propriétés, toutes portées par le code et non
/// par cette phrase :
///   1. si le cycle ne PUBLIE rien (backup échoué, rename impossible), il n'y a rien à déposer et on le DIT —
///      on ne dépose surtout pas l'artefact d'un cycle PRÉCÉDENT, ce qui rendrait une ligne verte pour une
///      sauvegarde qui n'a pas été prise ;
///   2. le verdict du dépôt est celui du type `IssueDepot` (déposé et confirmé / refusé / impossible) — cette
///      fonction ne le résume pas, elle l'imprime ;
///   3. l'archive locale n'est PAS supprimée quand le dépôt n'aboutit pas : la rétention KEEP-N locale reste
///      le filet, et un dépôt raté ne coûte pas la sauvegarde.
///
/// REND le nom de l'artefact soumis au dépôt, `None` si ce cycle n'a rien publié (`P4.1-r` : la branche
/// « rien à déposer » rend une valeur et le journal la nomme ; elle ne se contente plus de rendre la main).
#[cfg(feature = "s3_backup")]
fn run_scheduled_backup_objet(db_path: &str, staging: &str, keep: usize, cible: &sink_s3::CibleS3) -> Option<String> {
        let recipient = backup_age_recipient();
        let Some(nom) = scheduled_backup_cycle(db_path, staging, keep, db_key().as_deref(), recipient.as_deref())
        else {
            eprintln!("[backup-sched-objet] aucun artefact publié par ce cycle -> RIEN n'est déposé \
                       (un dépôt annoncé sans sauvegarde prise serait un faux succès)");
            return None;
        };
        let chemin = std::path::Path::new(staging).join(&nom);
        let issue = sink_s3::deposer_fichier(cible, &nom, &chemin, &fmt_backup_ts(now()));
        eprintln!("[backup-sched-objet] {nom} -> {issue}");
        if !issue.est_depose() {
            eprintln!("[backup-sched-objet] l'archive locale {} est CONSERVÉE (rétention KEEP-N) — elle est \
                       la seule copie de ce cycle", chemin.display());
        }
        Some(nom)
}

/// `P7.20-f` — APRÈS chaque cycle, que l'archive ait été publiée ou non, les jours-files froids scellés sont
/// mis à l'abri sous `<dest>/cold` : un jour-file est déjà immuable et chiffré, sa mise à l'abri ne dépend pas
/// de l'archive de la base. La base s'ouvre par la même porte que les signaux, avec la clé de l'environnement
/// comme le cycle lui-même. Le journal ne parle que s'il y a eu quelque chose à copier, un échec ou une entrée
/// illisible : un cycle sans jour froid neuf reste silencieux. Un contrat non satisfait ne joue rien et le DIT.
/// Le plan est borné par la rétention à l'heure courante (configuration relue ici, même source que la passe) ;
/// un index non lu, une rétention illisible ou des jours expirés écartés font parler le journal.
#[cfg(feature = "cold_tier")]
fn mettre_a_l_abri_les_jours_froids_apres_le_cycle(db_path: &str, cold_dir: &std::path::Path, dest_dir: &str) -> Option<crate::cold_store::EscrowFroidRendu> {
        let key = db_key();
        match PreparedDb::open_keyed_with_prelude(db_path, key.as_deref(), |c| { let _ = c.busy_timeout(Duration::from_secs(5)); }) {
            Ok(conn) => {
                let conf = crate::load_config();
                let rendu = crate::cold_store::mettre_a_l_abri_les_jours_froids(&conn, &conf, now(), cold_dir, "default", std::path::Path::new(dest_dir));
                if rendu.a_quelque_chose_a_dire() {
                    eprintln!("[backup-sched] escrow froid : {}", rendu.phrase());
                }
                Some(rendu)
            }
            Err(e) => { eprintln!(
                "[backup-sched] escrow froid NON joué ce cycle (la base n'a pas passé le contrat de schéma : {e}) — un jour \
                 froid scellé depuis la dernière mise à l'abri attend le cycle suivant"); None }
        }
}

/// P8.25-a + P8.26-a — CE QU'UNE ARCHIVE PUBLIÉE IMPLIQUE, DIT PAR LE CYCLE NATIF. Deux signaux de posture
/// ont le même moment juste — « une archive vient d'être publiée » — et la même condition d'écriture, une
/// connexion au contrat : (1) la posture SYMÉTRIQUE (`signal_backup_symmetric_if_needed` : destinataire
/// absent -> le nœud déchiffre ses propres archives, dédup horaire) ; (2) l'exercice de restauration DÛ
/// (`exercice_de_restauration::signal_apres_sauvegarde` : jamais éprouvée, périmée ou éprouvée sur un autre
/// chemin que celui du séquestre, dédup quotidienne). Une SEULE porte pour les deux : ouvrir la base deux fois
/// à côté de l'écrivain du démon serait un coût sans contrepartie.
///
/// Le cycle n'a pas de connexion sous la main : il reçoit un chemin et une clé EXPLICITE (`key`, jamais
/// l'environnement — c'est ce qui le rend testable hermétiquement), et `backup_compressed` ouvre et referme la
/// sienne. Les signaux, eux, ÉCRIVENT un événement SOC : ils passent donc par la porte (`PreparedDb`), avec la
/// clé du cycle et non celle de l'env, et avec `busy_timeout` posé en PRÉLUDE parce que ce fil tourne à côté de
/// l'écrivain du démon (le contrat, avant toute lecture, attendrait sinon zéro seconde sur un verrou
/// transitoire). Best-effort DANS LES DEUX SENS, comme dans `main.rs` : un contrat non satisfait ne casse pas
/// l'archive déjà publiée, mais il n'écrit rien non plus — il le DIT. Même sémantique que la sous-commande
/// `backup` : `escrow_asymetrique` est dérivé du destinataire de CETTE archive, pas de l'environnement. Sur la même
/// porte, une archive au destinataire publiée NON signée lève son signal de posture (`signature` : ce que CETTE
/// archive porte, `emettre_le_signal_d_archive_non_signee`).
fn signaler_ce_qu_implique_l_archive_publiee(db_path: &str, key: Option<&str>, recipient: Option<&str>, signature: &SignatureEcrite) {
        match PreparedDb::open_keyed_with_prelude(db_path, key, |c| { let _ = c.busy_timeout(Duration::from_secs(5)); }) {
            Ok(conn) => {
                let maintenant = now();
                let _ = signal_backup_symmetric_if_needed(&conn, recipient, maintenant);
                let escrow_asymetrique = recipient.is_some_and(|r| !r.is_empty());
                let _ = exercice_de_restauration::signal_apres_sauvegarde(&conn, escrow_asymetrique, maintenant);
                let _ = emettre_le_signal_d_archive_non_signee(&conn, signature, escrow_asymetrique, maintenant);
            }
            Err(e) => eprintln!("[backup-sched] signaux de posture NON émis (la base n'a pas passé le contrat de schéma : {e})"),
        }
}

/// `P9.4-b` — CE QU'UN CYCLE SANS ARCHIVE IMPLIQUE, DIT PAR LE CYCLE NATIF. JUMEAU EXACT de
/// `signaler_ce_qu_implique_l_archive_publiee`, à l'autre bout du cycle : la branche de SUCCÈS lève des
/// signaux de posture NON PURGEABLES, la branche d'ÉCHEC écrivait UNE ligne sur la sortie d'erreur et
/// rendait la main. Le produit savait donc parler d'une sauvegarde qui a eu lieu, et se taisait quand il
/// n'y en avait jamais eu — alors que `docker-compose.yml` et `deploy/k3s.yaml` ARMENT ce cycle en
/// laissant `PLUME_DB_KEY` vide, ce qui fait REFUSER `backup_compressed` à chaque passage.
///
/// LA PORTE EST LA MÊME, POUR LA MÊME RAISON : le signal ÉCRIT un événement SOC, il passe donc par
/// `PreparedDb`, avec la clé DU CYCLE (jamais celle de l'environnement — c'est ce qui rend le cycle
/// testable hermétiquement) et `busy_timeout` posé en PRÉLUDE, ce fil tournant à côté de l'écrivain du
/// démon. BEST-EFFORT DANS LES DEUX SENS : un contrat non satisfait n'invente pas de signal, il le DIT.
///
/// CE QUE CETTE PORTE NE PEUT PAS FAIRE, ÉCRIT ICI PLUTÔT QUE SOUS-ENTENDU : quand la cause de l'échec
/// est une clé FAUSSE, la base ne s'ouvre pas plus pour le signal que pour la sauvegarde, et il ne reste
/// que la ligne de journal. Ce n'est pas le cas visé : le cas visé est la clé VIDE, où la base est en
/// clair et s'ouvre sans clé — c'est précisément le déploiement conteneur/cluster par défaut.
fn signaler_qu_aucune_archive_n_a_ete_publiee(db_path: &str, key: Option<&str>, etape: &str, cause: &str) {
        match PreparedDb::open_keyed_with_prelude(db_path, key, |c| { let _ = c.busy_timeout(Duration::from_secs(5)); }) {
            Ok(conn) => { let _ = emit_backup_cycle_failed_signal(&conn, etape, cause, now()); }
            Err(e) => eprintln!("[backup-sched] cycle SANS ARCHIVE, et le signal n'a PAS pu être émis (la base n'a pas passé le contrat de schéma : {e}) — le seul témoin de ce cycle est cette ligne"),
        }
}

/// CŒUR d'un cycle du scheduler natif : backup B1 -> rename ATOMIQUE -> rétention KEEP-N. BEST-EFFORT de bout
/// en bout (tout échec logge + retourne ; JAMAIS de panic/crash daemon). Réutilise VERBATIM `backup_compressed`
/// (même code B1 que la CLI et le sidecar -> même fidélité round-trip, même chiffrement age asym/sym) et
/// `backup_keep_recent_plan` (rétention PURE testée). Le fichier TEMP porte un suffixe `.tmp.<pid>` (donc
/// `classify_backup_name`=Unparseable) -> il n'est NI servi NI pruné tant que le rename atomique n'a pas publié
/// le nom canonique `plume-<TS>.db.age` -> zéro backup partiel exposé. `key`/`recipient` passés explicitement
/// (testable hermétiquement, sans dépendance à l'env global).
///
/// REND LE NOM DE L'ARTEFACT PUBLIÉ par ce cycle, `None` si aucun ne l'a été. Ce n'est pas un ornement : un
/// consommateur en aval (le dépôt sur destination objet) doit pouvoir distinguer « ce cycle a produit CET
/// artefact » de « ce cycle n'a rien produit » sans relire le répertoire, où l'artefact d'un cycle PRÉCÉDENT
/// le ferait conclure au succès. Le chemin local ignore cette valeur, et son comportement — journaux
/// compris — est inchangé.
pub(crate) fn scheduled_backup_cycle(db_path: &str, dest_dir: &str, keep: usize, key: Option<&str>, recipient: Option<&str>) -> Option<String> {
        let ts = fmt_backup_ts(now());
        let final_path = format!("{dest_dir}/plume-{ts}.db.age");
        // TEMP dans le MÊME répertoire que la cible finale -> rename ATOMIQUE (même filesystem, jamais cross-device).
        let tmp_path = format!("{dest_dir}/.plume-{ts}.db.age.tmp.{}", std::process::id());
        match backup_compressed(db_path, &tmp_path, key, recipient) {
            Ok(st) => {
                if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
                    eprintln!("[backup-sched] rename {tmp_path} -> {final_path} : {e} (cycle ABANDONNÉ)");
                    let _ = std::fs::remove_file(&tmp_path); // pas de temp orphelin.
                    // P9.4-b — la sauvegarde a été PRODUITE mais jamais PUBLIÉE : rien n'est servi, rien
                    // n'est prunable, ce cycle n'a donc rien laissé. Le dire là où la posture se dit.
                    signaler_qu_aucune_archive_n_a_ete_publiee(
                        db_path, key, CYCLE_SANS_ARCHIVE_PUBLICATION_IMPOSSIBLE,
                        &format!("rename {tmp_path} -> {final_path} : {e}"));
                    return None;
                }
                // P8.25-a + P8.26-a — L'ARCHIVE EST PUBLIÉE (le rename a réussi) : c'est ICI, et pas avant, que
                // ce cycle SAIT qu'une sauvegarde existe. Un `backup_compressed` réussi suivi d'un rename raté
                // n'a rien publié, et la branche ci-dessus sort sans passer ici. Même sémantique que la
                // sous-commande `backup` (`main.rs`) : destinataire absent -> signal SOC de posture non
                // purgeable, dédupliqué à l'heure ; exercice de restauration dû -> signal SOC non purgeable,
                // dédupliqué au jour. Les deux sur UNE porte.
                signaler_ce_qu_implique_l_archive_publiee(db_path, key, recipient, &st.signature);
                eprintln!(
                    "[backup-sched] écrit {final_path}  {}  clair-sur-disque={}",
                    st.phrase_des_tailles(),
                    if st.wrote_plaintext_to_disk { "OUI (chemin historique)" } else { "non" });
            }
            Err(e) => {
                eprintln!("[backup-sched] backup B1 échoué : {e} (best-effort -> on continue)");
                let _ = std::fs::remove_file(&tmp_path); // pas de temp partiel/orphelin.
                // P9.4-b — LE POINT DE SORTIE DU DÉFAUT : sans `PLUME_DB_KEY`, `backup_compressed` refuse
                // dès sa première instruction, et c'est ce que livrent les deux déploiements conteneurisés.
                // « best-effort » qualifie la SUITE du cycle (on ne casse pas le démon), pas le SILENCE.
                signaler_qu_aucune_archive_n_a_ete_publiee(
                    db_path, key, CYCLE_SANS_ARCHIVE_SAUVEGARDE_REFUSEE, &e);
                return None;
            }
        }
        // RÉTENTION KEEP-N : liste DEST, calcule les plus vieux à supprimer (fonction pure), supprime un par un.
        match std::fs::read_dir(dest_dir) {
            Ok(rd) => {
                // Un listing PARTIEL ne vaut pas un listing : une entrée illisible est une sauvegarde que le
                // plan ne verrait pas, et un plan keep-N calculé sur un inventaire tronqué peut supprimer une
                // sauvegarde qu'un inventaire complet aurait gardée. Sur la moindre entrée illisible, la
                // rétention de CE cycle est sautée et dite — ne rien effacer est toujours sûr, effacer sur une
                // connaissance partielle ne l'est jamais (même prudence que le garde-fou clock-skew ci-dessous).
                let mut names: Vec<String> = Vec::new();
                let mut listing_complet = true;
                for entree in rd {
                    match entree {
                        Ok(e) => match e.file_name().into_string() {
                            Ok(n) => names.push(n),
                            Err(brut) => {
                                eprintln!("[backup-sched] rétention : nom non-UTF8 dans {dest_dir} ({brut:?}) -> rétention de ce cycle SAUTÉE");
                                listing_complet = false;
                            }
                        },
                        Err(e) => {
                            eprintln!("[backup-sched] rétention : entrée illisible dans {dest_dir} : {e} -> rétention de ce cycle SAUTÉE");
                            listing_complet = false;
                        }
                    }
                }
                if !listing_complet {
                    return Some(format!("plume-{ts}.db.age"));
                }
                // GARDE-FOU CLOCK-SKEW : ne JAMAIS pruner le backup écrit CE cycle, même si le plan
                // l'inclut (un backup FUTUR-daté déjà présent — NTP reculé / import d'un host à horloge rapide —
                // aurait un TS plus grand -> notre frais aurait le plus petit TS et serait pruné avec un keep bas
                // = perte du snapshot le plus frais). Ce fichier est PUBLIÉ (rename ci-dessus réussi) -> intouchable.
                let just_written = format!("plume-{ts}.db.age");
                for name in &backup_keep_recent_plan(&names, keep) {
                    if *name == just_written {
                        eprintln!("[backup-sched] rétention : skip {name} (backup de ce cycle — garde-fou clock-skew)");
                        continue;
                    }
                    let p = format!("{dest_dir}/{name}");
                    match std::fs::remove_file(&p) {
                        Ok(_) => eprintln!("[backup-sched] rétention : supprimé {p}"),
                        Err(e) => eprintln!("[backup-sched] rétention : suppression {p} échouée : {e} (on continue)"),
                    }
                }
            }
            Err(e) => eprintln!("[backup-sched] rétention : lecture DEST {dest_dir} échouée : {e} (on continue)"),
        }
        // L'artefact a été PUBLIÉ (le rename a réussi) et le garde-fou clock-skew interdit à la rétention de
        // ce cycle de le supprimer -> le nommer ici ne peut pas désigner un fichier absent.
        Some(format!("plume-{ts}.db.age"))
}
