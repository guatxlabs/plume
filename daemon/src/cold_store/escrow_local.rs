//! cold_store::escrow_local — `P7.20-f` : L'EXÉCUTANT DU PLAN D'ESCROW FROID, DANS LE DÉMON.
//!
//! Le plan (`backup.rs`, `cold_backup_plan`) existait avec sa sous-commande `cold-backup-plan`, et AUCUNE unité
//! ni composition de ce dépôt ne le jouait : la sauvegarde native ne prenait que la base, `plume-backup.timer`
//! aussi. Un exploitant qui allumait le tier froid déplaçait donc des jours vers des fichiers qu'aucun mode ne
//! mettait à l'abri — et dont rien ne revient vers le chaud. Ce module joue le plan LÀ OÙ la sauvegarde est
//! déjà écrite : la destination de sauvegarde (`PLUME_BACKUP_DEST` pour le planificateur natif, le répertoire
//! que `plume-backup.timer` passe à `cold-escrow` en mode hôte). Un jour-file scellé est copié VERBATIM (il
//! est déjà zstd + age, immuable) sous `<destination>/cold/<tenant>/<env>/<AAAA-MM-JJ>-<NNNN>.parquet` — la
//! clé objet du plan devient un chemin relatif à la destination, de sorte que ce qui expédie la destination
//! (volume monté, dépôt objet, rsync) expédie aussi les jours froids sans rien savoir d'eux.
//!
//! CE QUI EST TENU : incrémental — les clés déjà présentes sous `<destination>/cold` SONT le `remote_keys` du
//! plan, la destination est la mémoire des CLÉS ; atomique ET durable par fichier (copie vers
//! un temporaire caché, taille vérifiée, temporaire synchronisé, renommage, répertoire synchronisé) ; JAMAIS de
//! suppression sous la destination d'une copie qu'un tour précédent a publiée (l'immutabilité
//! et la rétention de l'archive sont du ressort de la destination, pas de ce module) ;
//! `P10.34-t` — LE CONTENU, PAS SEULEMENT LA CLÉ : chaque copie est vérifiée PENDANT la copie contre le condensé que
//! la ligne `cold_seal` porte (un fichier local qui n'est pas celui scellé n'est jamais copié), et une copie vérifiée
//! et durable est notée dans l'index (`escrow_condense`). Une clé présente dont le contenu n'est pas noté (jour
//! rescellé avec un autre contenu, copie faite ailleurs) est jugée sur le condensé de la copie : celui du sceau, elle
//! est notée ; un autre, elle est MISE DE CÔTÉ sous la destination (jamais supprimée) et le fichier scellé est
//! recopié — une recopie qui ne publie rien remet la copie d'avant sous sa clé, non confirmée. Une ligne scellée avant le condensé garde le comportement d'avant : ni rejugée, ni recopiée, comptée ; chaque échec et chaque
//! entrée illisible sont COMPTÉS et nommés, jamais avalés ; ce que le plan n'a pas pu établir (index non lu,
//! rétention illisible) ou a écarté (jours au-delà de la rétention) est recopié dans le rendu et dit, comme ce que
//! le disque oppose à l'index (fichier présent sans ligne `cold_seal`, ligne dont le fichier manque).
//! DESTINATION OBJET (`s3://`, fonctionnalité `s3_backup`, `P7.20-m`) : les copies faites à ce tour sont rendues
//! (`copies_faites`) pour que le planificateur les DÉPOSE une par une ; une copie dont le dépôt n'est pas
//! confirmé est retirée de la zone de préparation, si bien que « présente ici » veut dire « déposée là-bas »
//! et que le tour suivant la rejoue.
use super::*;
use super::backup::{ColdBackupItem, ContenuDuPlan, EcartsIndexDisque, EtatDuPlan};
use std::collections::HashSet;
use std::path::Path;

/// Sous-répertoire de la destination de sauvegarde sous lequel les jours froids sont mis à l'abri : le premier
/// segment de la clé objet du plan (`cold/<tenant>/<env>/…`), donc la clé EST le chemin relatif.
pub(crate) const RACINE_DE_L_ESCROW: &str = "cold";

/// Ce qu'une mise à l'abri a fait, compté : ce qui était déjà là, ce qu'il y avait à copier, ce qui l'a été,
/// et ce qui a échoué ou n'a pas pu être lu — chaque échec avec sa clé et sa cause.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct EscrowFroidRendu {
    pub(crate) deja_a_l_abri: usize,
    pub(crate) a_copier: usize,
    pub(crate) copies: usize,
    pub(crate) octets_copies: u64,
    pub(crate) entrees_illisibles: usize,
    pub(crate) echecs: Vec<String>,
    /// Ce que le plan n'a pas pu établir ou a écarté (`backup::EtatDuPlan`), recopié tel quel.
    pub(crate) plan: EtatDuPlan,
    /// Ce que le disque oppose à l'index (`backup::EcartsIndexDisque`), recopié tel quel.
    pub(crate) ecarts: EcartsIndexDisque,
    /// Les copies FAITES à ce tour, (clé, copie locale) : ce qu'un dépôt objet a encore à déposer (`P7.20-m`).
    pub(crate) copies_faites: Vec<(String, std::path::PathBuf)>,
    /// `P10.34-t` — ce que le plan sait du contenu (`backup::ContenuDuPlan`), recopié ; `copies_non_confirmees` y
    /// compte, après jugement par ce module, les copies présentes que ce tour n'a ni confirmées ni remplacées.
    pub(crate) contenu: ContenuDuPlan,
    /// `P10.34-t` — copies présentes dont le condensé n'était pas celui du sceau (jour rescellé avec un autre contenu,
    /// copie faite ailleurs) : remplacées à ce tour par le fichier scellé (comptées dans `a_copier`).
    pub(crate) recopies: usize,
    /// `P10.34-t` — copies établies (vérifiées contre le condensé du sceau) dont la mention dans l'index n'a pas pu
    /// être écrite : rejugées au cycle suivant, jamais tenues pour établies.
    pub(crate) confirmations_non_ecrites: usize,
}

impl EscrowFroidRendu {
    /// Un cycle sans jour froid neuf et sans incident n'a rien à dire au journal. Un aveu du plan est un incident, un
    /// écart entre l'index et le disque aussi.
    pub(crate) fn a_quelque_chose_a_dire(&self) -> bool {
        self.a_copier > 0
            || !self.echecs.is_empty()
            || self.entrees_illisibles > 0
            || self.plan != EtatDuPlan::default()
            || self.ecarts != EcartsIndexDisque::default()
            || self.contenu != ContenuDuPlan::default()
            || self.confirmations_non_ecrites > 0
    }

    /// Code de sortie de la sous-commande `cold-escrow` : 1 si au moins une copie a échoué OU si l'index n'a pas
    /// été lu (rien n'a pu être planifié : ce n'est pas « rien à copier »), 0 sinon.
    pub(crate) fn code_de_sortie(&self) -> i32 {
        if !self.echecs.is_empty() || self.plan.index_non_lu.is_some() { 1 } else { 0 }
    }

    pub(crate) fn phrase(&self) -> String {
        let mut s = format!(
            "{} jour(s) froid(s) déjà à l'abri, {} à copier, {} copié(s) ({} octets)",
            self.deja_a_l_abri, self.a_copier, self.copies, self.octets_copies
        );
        if self.recopies > 0 {
            s.push_str(&format!(
                ", dont {} recopie(s) : la destination portait sous la même clé un autre contenu que celui scellé",
                self.recopies
            ));
        }
        if self.entrees_illisibles > 0 {
            s.push_str(&format!(", {} entrée(s) de la destination illisible(s) — ignorée(s), et dite(s)", self.entrees_illisibles));
        }
        if self.confirmations_non_ecrites > 0 {
            s.push_str(&format!(
                ", {} copie(s) vérifiée(s) dont la confirmation n'a pas pu être écrite dans l'index cold_seal — rejugée(s) au cycle suivant",
                self.confirmations_non_ecrites
            ));
        }
        for aveu in self.plan.aveux().into_iter().chain(self.ecarts.aveux()).chain(self.contenu.aveux()) {
            s.push_str(", ");
            s.push_str(&aveu);
        }
        if !self.echecs.is_empty() {
            s.push_str(&format!(", {} ÉCHEC(S) : {}", self.echecs.len(), self.echecs.join(" ; ")));
        }
        s
    }
}

/// Les clés DÉJÀ à l'abri sous `<destination>/cold` : chaque fichier régulier, en chemin relatif à la destination
/// avec `/`, et le COMPTE des entrées qu'on n'a pas pu lire. Les entrées cachées (`.…`) sont les temporaires
/// d'une copie interrompue : jamais une clé, la copie est rejouée. Une racine `cold` absente rend un relevé vide
/// et zéro illisible : c'est le premier cycle.
pub(crate) fn cles_deja_a_l_abri(destination: &Path) -> (HashSet<String>, usize) {
    let mut cles = HashSet::new();
    let mut illisibles = 0usize;
    let racine = destination.join(RACINE_DE_L_ESCROW);
    if !racine.exists() {
        return (cles, 0);
    }
    let mut pile = vec![racine];
    while let Some(dir) = pile.pop() {
        let entrees = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => { illisibles += 1; continue; }
        };
        for entree in entrees {
            let e = match entree {
                Ok(e) => e,
                Err(_) => { illisibles += 1; continue; }
            };
            let nom = e.file_name().to_string_lossy().into_owned();
            if nom.starts_with('.') {
                continue; // temporaire d'une copie interrompue : pas une clé
            }
            if est_un_nom_mis_de_cote(&nom) {
                continue; // `P10.34-t` — copie d'un autre contenu mise de côté par une recopie : pas une clé
            }
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => pile.push(p),
                Ok(t) if t.is_file() => match p.strip_prefix(destination) {
                    Ok(rel) => {
                        let segments: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
                        cles.insert(segments.join("/"));
                    }
                    Err(_) => illisibles += 1,
                },
                Ok(_) => {}
                Err(_) => illisibles += 1,
            }
        }
    }
    (cles, illisibles)
}

/// Joue le plan d'escrow contre la destination : relevé de ce qui y est déjà, plan incrémental borné par la
/// rétention à l'instant `n` (`cold_backup_plan`), copie verbatim atomique et durable de chaque jour-file à copier.
/// Ne supprime jamais une copie publiée. Rend le compte, jamais un simple booléen.
pub(crate) fn mettre_a_l_abri_les_jours_froids(
    conn: &Connection,
    conf: &HashMap<String, String>,
    n: i64,
    cold_dir: &Path,
    tenant_prefix: &str,
    destination: &Path,
) -> EscrowFroidRendu {
    mettre_a_l_abri_avec(conn, conf, n, cold_dir, tenant_prefix, destination, &mut GestesDuDisque)
}

/// Le corps de `mettre_a_l_abri_les_jours_froids`, avec les gestes de durabilité injectés (le disque en
/// production ; un témoin qui les relève dans les tests).
pub(super) fn mettre_a_l_abri_avec(
    conn: &Connection,
    conf: &HashMap<String, String>,
    n: i64,
    cold_dir: &Path,
    tenant_prefix: &str,
    destination: &Path,
    gestes: &mut dyn GestesDeCopie,
) -> EscrowFroidRendu {
    let (deja, entrees_illisibles) = cles_deja_a_l_abri(destination);
    let plan = cold_backup_plan(conn, conf, n, cold_dir, tenant_prefix, &deja);
    let mut rendu = EscrowFroidRendu {
        // `P10.34-t` — une clé présente dont le contenu n'est pas établi n'est pas « déjà à l'abri » : jugée ci-dessous.
        deja_a_l_abri: deja.len() - plan.a_confirmer.len(),
        a_copier: plan.items.len(),
        entrees_illisibles,
        plan: plan.etat,
        ecarts: plan.ecarts,
        contenu: ContenuDuPlan { copies_non_confirmees: 0, ..plan.contenu },
        ..Default::default()
    };
    // `P10.34-t` — LES COPIES PRÉSENTES DONT LE CONTENU N'EST PAS ÉTABLI. La destination est un répertoire local : le
    // condensé de la copie (lu en flux) tranche. Celui du sceau -> établie (notée dans l'index, comptée à l'abri) ;
    // un autre, ou une copie illisible -> remplacée par le fichier scellé, copié en vérifiant son condensé. Une
    // recopie qui ne publie rien (fichier local qui n'est pas celui scellé, temporaire non synchronisé, renommage
    // refusé) remet la copie d'avant sous sa clé : la clé ne disparaît jamais de la destination, et la copie est
    // comptée non confirmée, dite.
    for item in &plan.a_confirmer {
        let cible = destination.join(&item.key);
        if condense_d_un_fichier(&cible).ok() == item.condense {
            rendu.deja_a_l_abri += 1;
            noter_la_copie_etablie(conn, item, &mut rendu);
            continue;
        }
        rendu.a_copier += 1;
        // La copie d'un autre contenu n'est pas écrasée : mise de côté sous la destination, comme l'écrivain met de côté
        // un fichier sans ligne. Refusée -> rien n'est recopié, la copie d'avant reste en place, non confirmée.
        let cote = match mettre_de_cote_la_copie(&cible, gestes) {
            Ok(cote) => cote,
            Err(cause) => {
                rendu.echecs.push(format!("{} : {cause}", item.key));
                rendu.contenu.copies_non_confirmees += 1;
                continue;
            }
        };
        if copier_l_item(conn, item, destination, gestes, &mut rendu) {
            rendu.recopies += 1;
        } else {
            rendu.contenu.copies_non_confirmees += 1;
            if let Err(cause) = remettre_la_copie_d_avant(&cote, &cible, gestes) {
                rendu.echecs.push(format!("{} : {cause}", item.key));
            }
        }
    }
    for item in &plan.items {
        copier_l_item(conn, item, destination, gestes, &mut rendu);
    }
    rendu
}

/// `P10.34-t` — LA COPIE D'UN AUTRE CONTENU EST MISE DE CÔTÉ, JAMAIS SUPPRIMÉE : renommée sous le premier nom libre
/// `paths::chemin_mis_de_cote`, dans son répertoire de la destination. Ce nom n'est pas une clé (`cles_deja_a_l_abri`
/// l'ignore). La synchronisation du répertoire qui suit la recopie rend le renommage durable.
fn mettre_de_cote_la_copie(cible: &Path, gestes: &mut dyn GestesDeCopie) -> Result<std::path::PathBuf, String> {
    let cote = (0..u32::MAX)
        .map(|n| chemin_mis_de_cote(cible, n))
        .find(|p| matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound))
        .ok_or_else(|| "aucun nom de mise de côté libre pour la copie d'un autre contenu : non recopiée, la copie d'avant reste en place".to_string())?;
    gestes.renommer(cible, &cote).map_err(|e| {
        format!("copie d'un autre contenu non mise de côté ({e}) : non recopiée, la copie d'avant reste en place")
    })?;
    Ok(cote)
}

/// `P10.34-t` — LA RECOPIE N'A RIEN PUBLIÉ : la copie mise de côté revient sous sa clé, puis le répertoire est
/// synchronisé. Seulement si le nom de la clé est libre (une recopie qui n'a rien publié le laisse libre ; un nom
/// occupé n'est jamais écrasé). Refusé : `Err`, la copie d'avant reste sous son nom de mise de côté, dit avec ce nom.
fn remettre_la_copie_d_avant(cote: &Path, cible: &Path, gestes: &mut dyn GestesDeCopie) -> Result<(), String> {
    let nom = cote.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !matches!(std::fs::symlink_metadata(cible), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Err(format!("nom de la clé occupé après une recopie refusée : la copie d'avant reste sous `{nom}`"));
    }
    gestes.renommer(cote, cible).map_err(|e| format!("copie d'avant non remise sous sa clé ({e}) : elle reste sous `{nom}`"))?;
    match cible.parent() {
        Some(dir) => gestes
            .synchroniser_le_repertoire(dir)
            .map_err(|e| format!("copie d'avant remise sous sa clé, synchronisation du répertoire : {e} — sa durabilité n'est pas établie")),
        None => Ok(()),
    }
}

/// Copie UN fichier du plan sous la destination (`copier_verbatim`, condensé du sceau vérifié pendant la copie),
/// range l'issue dans le rendu et, si la copie est publiée et durable avec un condensé scellé, la note établie.
/// Rend vrai si la copie est publiée.
fn copier_l_item(conn: &Connection, item: &ColdBackupItem, destination: &Path, gestes: &mut dyn GestesDeCopie, rendu: &mut EscrowFroidRendu) -> bool {
    match copier_verbatim(&item.local, &destination.join(&item.key), item.condense.as_ref(), gestes) {
        Ok((n, durabilite_non_etablie)) => {
            rendu.copies += 1;
            rendu.octets_copies += n;
            rendu.copies_faites.push((item.key.clone(), destination.join(&item.key)));
            match durabilite_non_etablie {
                Some(cause) => rendu.echecs.push(format!("{} : {cause}", item.key)),
                None => noter_la_copie_etablie(conn, item, rendu),
            }
            true
        }
        Err(cause) => {
            rendu.echecs.push(format!("{} : {cause}", item.key));
            false
        }
    }
}

/// `P10.34-t` — NOTE DANS L'INDEX QUE LA DESTINATION PORTE LE CONTENU SCELLÉ (`escrow_condense`), seulement si la ligne
/// porte toujours CE condensé (un rescellement concurrent garde sa ligne neuve non confirmée). Une ligne sans
/// condensé n'est jamais notée. Écriture refusée ou ligne changée : comptée et dite, la copie sera rejugée.
fn noter_la_copie_etablie(conn: &Connection, item: &ColdBackupItem, rendu: &mut EscrowFroidRendu) {
    let Some(condense) = item.condense else { return };
    let (env_id, day, seq) = &item.sceau;
    match conn.execute(
        "UPDATE cold_seal SET escrow_condense=?4 WHERE env_id=?1 AND day=?2 AND seq=?3 AND condense=?4",
        rusqlite::params![env_id, day, seq, condense.as_slice()],
    ) {
        Ok(1) => {}
        _ => rendu.confirmations_non_ecrites += 1,
    }
}

/// `P10.34-t` — la cause d'une copie refusée parce que le fichier local n'est pas celui que sa ligne a scellé.
pub(crate) const CONTENU_LOCAL_DIFFERENT_DU_SCEAU: &str =
    "contenu du fichier local différent de celui que sa ligne cold_seal a scellé : non copié, la copie à l'abri n'est pas remplacée";

/// LES TROIS GESTES DE DURABILITÉ d'une copie, injectables : sans eux, une copie publiée par `rename` peut ne pas
/// survivre à une coupure (contenu encore en cache, entrée de répertoire non écrite), et `cles_deja_a_l_abri`, qui
/// tient tout fichier final pour « déjà à l'abri », ne la rejouerait jamais.
pub(super) trait GestesDeCopie {
    /// Le contenu du temporaire, écrit sur le disque.
    fn synchroniser_le_temporaire(&mut self, tmp: &Path) -> std::io::Result<()>;
    /// La publication sous le nom final.
    fn renommer(&mut self, de: &Path, vers: &Path) -> std::io::Result<()>;
    /// L'entrée de répertoire du nom final, écrite sur le disque.
    fn synchroniser_le_repertoire(&mut self, dir: &Path) -> std::io::Result<()>;
}

/// Les gestes de production, sur le disque.
pub(super) struct GestesDuDisque;

impl GestesDeCopie for GestesDuDisque {
    fn synchroniser_le_temporaire(&mut self, tmp: &Path) -> std::io::Result<()> {
        std::fs::OpenOptions::new().write(true).open(tmp)?.sync_all()
    }
    fn renommer(&mut self, de: &Path, vers: &Path) -> std::io::Result<()> {
        std::fs::rename(de, vers)
    }
    fn synchroniser_le_repertoire(&mut self, dir: &Path) -> std::io::Result<()> {
        std::fs::File::open(dir)?.sync_all()
    }
}

/// Copie atomique ET durable : temporaire CACHÉ dans le répertoire cible, taille vérifiée contre la source,
/// temporaire SYNCHRONISÉ, renommage, répertoire SYNCHRONISÉ — dans cet ordre (le renommage d'un temporaire non
/// synchronisé publierait un nom final dont le contenu peut se perdre à la coupure). Un temporaire laissé par une
/// copie interrompue n'est jamais une clé (`cles_deja_a_l_abri`) : la copie est rejouée au cycle suivant et le
/// renommage l'écrase. Un échec de synchronisation du temporaire est un échec de copie : le temporaire est retiré,
/// rien n'est publié, le cycle suivant rejoue. Un échec de synchronisation du RÉPERTOIRE, lui, survient APRÈS la
/// publication : le fichier est sous son nom final et n'est JAMAIS retiré (en-tête du module) — « absent au
/// relevé » ne veut pas dire « absent de la destination » : un répertoire qu'on ne peut pas lire (droits `-wx`)
/// cache au relevé une copie publiée à un tour précédent, que le renommage vient de remplacer, et la retirer
/// détruirait la seule copie. La copie est donc rendue FAITE (un dépôt objet doit encore la déposer) avec sa cause
/// (`Ok((octets, Some(cause)))`) : l'appelant la compte en échec, sortie 1, parce que sa durabilité n'est pas
/// établie — et le cycle suivant, qui la verra, la tiendra pour à l'abri (dit dans la cause).
/// `P10.34-t` — `condense_scelle` (celui de la ligne qui désigne la source) est comparé au condensé des octets copiés,
/// calculé pendant la copie : différent, le temporaire est retiré et rien n'est publié — un fichier local qui n'est
/// pas celui que le sceau désigne ne remplace jamais une copie à l'abri.
fn copier_verbatim(source: &Path, cible: &Path, condense_scelle: Option<&Condense>, gestes: &mut dyn GestesDeCopie) -> Result<(u64, Option<String>), String> {
    let parent = cible.parent().ok_or_else(|| "cible sans répertoire".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("création de {} : {e}", parent.display()))?;
    let nom = cible.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = parent.join(format!(".{nom}.tmp.{}", std::process::id()));
    let attendu = std::fs::metadata(source).map_err(|e| format!("source {} : {e}", source.display()))?.len();
    let (copie, condense) = copier_en_condensant(source, &tmp).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("copie vers {} : {e}", tmp.display())
    })?;
    if copie != attendu {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("taille copiée {copie} ≠ source {attendu}"));
    }
    if condense_scelle.is_some_and(|scelle| *scelle != condense) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CONTENU_LOCAL_DIFFERENT_DU_SCEAU.to_string());
    }
    gestes.synchroniser_le_temporaire(&tmp).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("synchronisation du temporaire : {e} — temporaire retiré, copie rejouée au cycle suivant")
    })?;
    gestes.renommer(&tmp, cible).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("renommage vers {} : {e}", cible.display())
    })?;
    let durabilite_non_etablie = gestes.synchroniser_le_repertoire(parent).err().map(|e| {
        format!(
            "synchronisation du répertoire : {e} — copie publiée laissée en place (jamais retirée), sa durabilité n'est pas établie ; le cycle suivant la tiendra pour à l'abri"
        )
    });
    Ok((copie, durabilite_non_etablie))
}
