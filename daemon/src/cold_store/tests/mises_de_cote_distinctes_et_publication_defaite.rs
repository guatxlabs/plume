// `P10.34-t` — UNE MISE DE CÔTÉ N'EN ÉCRASE JAMAIS UNE AUTRE ; CHAQUE BRAS QUI DÉFAIT UNE PUBLICATION OU REMET UNE COPIE
// D'AVANT EST JOUÉ PAR SA VOIE.
//
// L'écrivain et l'escrow local prennent, pour un fichier mis de côté, le premier nom libre : un arrêt du démon entre le
// renommage de publication et la ligne laisse un fichier sans ligne à chaque arrêt, et chacun garde son nom. La
// publication défaite ne retire jamais un fichier qu'une ligne désigne, ni un fichier dont la ligne n'a pas pu être
// relue ; un renommage refusé après une mise de côté remet le fichier mis de côté au nom final. La copie d'avant
// remise sous sa clé est rendue durable, et n'écrase jamais un nom de clé occupé. La copie à l'abri garde les droits
// du fichier scellé. Seul un nom de jour-file suivi du suffixe est un nom mis de côté. Une lecture de l'index dont
// l'énoncé d'avant le condensé ne se prépare pas est une lecture ratée, jamais « aucun sceau ». La sous-commande du
// plan nourrie de clés seules, après la montée de version, ne recopie rien et sort comme avant.

use super::contenu_d_un_jour_froid_lie_au_sceau::{
    cx_cle, cx_ecrire, cx_escrow, cx_froid, cx_jour, cx_p, cx_seals_valides, Cx, CX_AVEU_UNE_NON_CONFIRMEE, CX_J,
};
use super::*;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const CX2_AVEU_TROIS_MIS_DE_COTE: &str = "3 fichier(s) froid(s) mis de côté (nom en `.mis-de-cote-<n>`) : un fichier sans ligne cold_seal occupait le nom d'une publication — jamais servi(s) par une lecture ni mis à l'abri ; le démon n'en retire que les doublons de contenu, le reste est à examiner puis retirer par l'exploitant";

fn cx2_sans_autorisateur(f: &Cx) {
    f.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
}

fn cx2_crochet_de_publication(crochet: Option<Box<dyn FnMut(&Path)>>) {
    super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| *h.borrow_mut() = crochet);
}

// ---- (A) UNE MISE DE CÔTÉ N'EN ÉCRASE JAMAIS UNE AUTRE --------------------------------------------------------------

/// (1) TROIS ARRÊTS ENTRE LE RENOMMAGE DE PUBLICATION ET LA LIGNE (panique au crochet : ni la ligne ni la défaite ne
/// s'exécutent, comme un arrêt du démon), chacun sur un CONTENU DISTINCT (une ligne chaude du fichier changée avant
/// chaque arrêt), puis la reprise par le vieillissement réel, sur un contenu encore distinct. Chaque passage met de
/// côté le fichier laissé par le précédent sous le nom libre suivant : trois fichiers mis de côté, chacun avec les
/// octets de son arrêt, comptés et dits par le plan ; la reprise publie et scelle le jour, le chaud est retiré. (Des
/// arrêts sur le même contenu, ou sur celui du jour-file scellé, ne laissent après la passe de dédoublonnage qu'un
/// fichier par contenu distinct de celui du jour-file scellé : `mises_de_cote_bornees_par_le_contenu`.)
#[test]
fn cx2_arret_entre_renommage_et_ligne_un_fichier_mis_de_cote_par_arret_aucun_ecrase() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx2-arrets");
    let p0 = cx_p(&f, 0);
    let mut laisses: Vec<Vec<u8>> = Vec::new();
    for arret in 0..3 {
        let changees = f.db.lock()
            .execute("UPDATE event SET message = message || ?1 WHERE ts = ?2", params![format!(" (arrêt {arret})"), CX_J * SECS_PER_DAY + 100])
            .unwrap();
        assert_eq!(changees, 1, "contrôle : arrêt {arret} sur un contenu distinct");
        cx2_crochet_de_publication(Some(Box::new(|_p: &Path| panic!("arrêt simulé entre le renommage et la ligne"))));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cx_ecrire(&f)));
        cx2_crochet_de_publication(None);
        assert!(r.is_err(), "contrôle : arrêt {arret} au crochet");
        assert!(cx_seals_valides(&f).is_empty(), "arrêt {arret} : aucune ligne");
        assert!(f.db.lock().is_autocommit(), "arrêt {arret} : autocommit");
        laisses.push(std::fs::read(&p0).unwrap());
    }
    assert_eq!(laisses.iter().collect::<HashSet<_>>().len(), 3, "contrôle : chaque arrêt a laissé un autre fichier chiffré");
    let changees = f.db.lock().execute("UPDATE event SET message = message || ' (reprise)' WHERE ts = ?1", params![CX_J * SECS_PER_DAY + 100]).unwrap();
    assert_eq!(changees, 1, "contrôle : la reprise sur un contenu distinct de chaque arrêt");
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "la reprise vieillit le jour");
    assert_eq!(cx_seals_valides(&f).iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0, 1]);
    for (n, octets) in laisses.iter().enumerate() {
        assert_eq!(&std::fs::read(chemin_mis_de_cote(&p0, n as u32)).unwrap(), octets, "le fichier du {n}e arrêt garde son nom, jamais écrasé");
    }
    assert!(!chemin_mis_de_cote(&p0, 3).exists(), "un fichier mis de côté par arrêt, pas plus");
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!(plan.contenu.mis_de_cote, 3);
    assert_eq!(plan.contenu.aveux(), vec![CX2_AVEU_TROIS_MIS_DE_COTE.to_string()]);
}

/// (2) DEUX RESCELLEMENTS SUCCESSIFS DU MÊME JOUR À L'ESCROW LOCAL : chaque copie d'un autre contenu est mise de côté
/// sous le nom libre suivant ; la première copie mise de côté n'est pas écrasée par la seconde.
#[test]
fn cx2_deux_recopies_de_la_meme_cle_ne_s_ecrasent_pas() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx2-deux-recopies");
    let destination = f.root.join("backups");
    let r1 = cx_escrow(&f, &destination);
    assert_eq!(r1.copies, 2, "{}", r1.phrase());
    let copie0 = destination.join(cx_cle(0));
    let originale = std::fs::read(&copie0).unwrap();
    let p0 = cx_p(&f, 0);
    for (i, contenu) in [b"contenu rescelle un".as_slice(), b"contenu rescelle deux".as_slice()].iter().enumerate() {
        std::fs::write(&p0, contenu).unwrap();
        let c = condense_d_un_fichier(&p0).unwrap();
        f.db.lock()
            .execute("UPDATE cold_seal SET condense=?2, escrow_condense=NULL WHERE env_id='prod' AND day=?1 AND seq=0", params![CX_J, c.as_slice()])
            .unwrap();
        let r = cx_escrow(&f, &destination);
        assert_eq!(r.recopies, 1, "rescellement {i} : {}", r.phrase());
    }
    assert_eq!(std::fs::read(&copie0).unwrap(), b"contenu rescelle deux", "contrôle : dernière recopie");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&copie0, 0)).unwrap(), originale, "la première copie mise de côté reste");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&copie0, 1)).unwrap(), b"contenu rescelle un", "la seconde prend le nom suivant");
}

// ---- (B) LES BRAS DE `defaire_la_publication` -----------------------------------------------------------------------

/// (3) LA LIGNE DÉSIGNE LE NOM FINAL : réécriture du jour sur ses lignes, ligne remplacée refusée (déclencheur). La
/// publication n'est pas défaite : le fichier au nom final, qu'une ligne désigne, n'en est jamais retiré, la ligne
/// d'avant reste, rien n'est laissé au temporaire.
#[test]
fn cx2_ligne_qui_designe_le_nom_final_rien_n_est_defait() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx2-ligne-designe");
    let p0 = cx_p(&f, 0);
    cx_ecrire(&f).expect("contrôle : première publication");
    let avant = cx_seals_valides(&f)[0].condense;
    assert!(avant.is_some());
    f.db.lock()
        .execute_batch("CREATE TEMP TRIGGER cx2_refus BEFORE INSERT ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'ligne refusée'); END;")
        .unwrap();
    let r = cx_ecrire(&f);
    f.db.lock().execute_batch("DROP TRIGGER temp.cx2_refus").unwrap();
    let refus = r.expect_err("ligne remplacée refusée");
    assert!(refus.contains(" — une ligne cold_seal désigne le nom final : rien n'est défait"), "{refus}");
    assert!(p0.exists(), "le fichier qu'une ligne désigne reste au nom final");
    assert!(!p0.with_extension("parquet.tmp").exists(), "rien n'est remis au temporaire");
    assert!(!chemin_mis_de_cote(&p0, 0).exists(), "rien n'est mis de côté");
    assert_eq!(cx_seals_valides(&f)[0].condense, avant, "la ligne d'avant reste");
    assert!(f.db.lock().is_autocommit());
}

/// (4) LA LIGNE N'A PAS PU ÊTRE RELUE : l'autorisateur refuse l'écriture de la ligne puis toute lecture de `cold_seal`.
/// La publication n'est pas défaite (on ne retire pas un fichier sans savoir si une ligne le désigne) : le fichier
/// publié reste au nom final, le temporaire n'est pas recréé, la cause est dite.
#[test]
fn cx2_ligne_non_relue_publication_non_defaite() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx2-ligne-non-relue");
    let p0 = cx_p(&f, 0);
    let ligne_refusee = std::sync::Arc::new(AtomicBool::new(false));
    {
        let ligne_refusee = ligne_refusee.clone();
        f.db.lock().authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Insert { table_name: "cold_seal" } => {
                ligne_refusee.store(true, Ordering::SeqCst);
                Authorization::Deny
            }
            AuthAction::Read { table_name: "cold_seal", .. } if ligne_refusee.load(Ordering::SeqCst) => Authorization::Deny,
            _ => Authorization::Allow,
        }));
    }
    let r = cx_ecrire(&f);
    cx2_sans_autorisateur(&f);
    assert!(ligne_refusee.load(Ordering::SeqCst), "contrôle : l'écriture de la ligne a été tentée et refusée");
    let refus = r.expect_err("ligne refusée");
    assert!(refus.contains(" — ligne cold_seal non relue (code SQLite 23 (") && refus.contains(") : publication non défaite"), "{refus}");
    assert!(p0.exists(), "le fichier publié reste au nom final");
    assert!(!p0.with_extension("parquet.tmp").exists(), "la publication n'est pas remise au temporaire");
    assert!(cx_seals_valides(&f).is_empty(), "aucune ligne");
    assert!(f.db.lock().is_autocommit());
}

/// (5) LE RENOMMAGE DE PUBLICATION ÉCHOUE APRÈS LA MISE DE CÔTÉ (temporaire retiré au crochet de la mise de côté) : la
/// publication est défaite sans toucher au nom final vide, le fichier mis de côté revient au nom final, rien ne reste
/// sous un nom de mise de côté.
#[test]
fn cx2_renommage_refuse_apres_la_mise_de_cote_la_remet() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx2-renommage-refuse");
    let p0 = cx_p(&f, 0);
    std::fs::write(&p0, b"sans ligne").unwrap();
    let tmp = p0.with_extension("parquet.tmp");
    super::super::writer::crochet_de_mise_de_cote::AVANT_LE_RENOMMAGE.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |_c: &Path| std::fs::remove_file(&tmp).unwrap()))
    });
    let r = cx_ecrire(&f);
    super::super::writer::crochet_de_mise_de_cote::AVANT_LE_RENOMMAGE.with(|h| *h.borrow_mut() = None);
    let refus = r.expect_err("renommage de publication refusé");
    assert!(refus.starts_with("rename "), "le refus est celui du renommage : {refus}");
    assert!(refus.ends_with(" — publication défaite sur le disque, le fichier mis de côté revenu au nom final"), "{refus}");
    assert_eq!(std::fs::read(&p0).unwrap(), b"sans ligne", "le fichier sans ligne revient au nom final");
    assert!(!chemin_mis_de_cote(&p0, 0).exists(), "rien sous un nom de mise de côté");
    assert!(cx_seals_valides(&f).is_empty());
    assert!(f.db.lock().is_autocommit());
}

// ---- (C) LES BRAS DE `remettre_la_copie_d_avant` --------------------------------------------------------------------

/// Gestes du disque, sauf : la synchronisation du répertoire qui suit la REMISE d'une copie mise de côté sous sa clé
/// est refusée (`remise_non_synchronisee`), et le premier renommage d'un temporaire de copie dépose un intrus sous la
/// clé puis échoue (`intrus_sous_la_cle`). Chaque geste est relevé.
#[derive(Default)]
struct Cx2Gestes {
    remise_non_synchronisee: bool,
    intrus_sous_la_cle: bool,
    remise_en_cours: bool,
    releve: Vec<String>,
}

impl escrow_local::GestesDeCopie for Cx2Gestes {
    fn synchroniser_le_temporaire(&mut self, tmp: &Path) -> std::io::Result<()> {
        std::fs::OpenOptions::new().write(true).open(tmp)?.sync_all()
    }
    fn renommer(&mut self, de: &Path, vers: &Path) -> std::io::Result<()> {
        let nom_de = de.file_name().unwrap().to_string_lossy().into_owned();
        self.releve.push(format!("renommer {nom_de} -> {}", vers.file_name().unwrap().to_string_lossy()));
        if nom_de.starts_with('.') && std::mem::take(&mut self.intrus_sous_la_cle) {
            std::fs::write(vers, b"intrus sous la cle")?;
            return Err(std::io::Error::other("renommage refusé par le témoin, un intrus occupe la clé"));
        }
        self.remise_en_cours = est_un_nom_mis_de_cote(&nom_de);
        std::fs::rename(de, vers)
    }
    fn synchroniser_le_repertoire(&mut self, dir: &Path) -> std::io::Result<()> {
        self.releve.push(format!("synchroniser {}", dir.display()));
        if std::mem::take(&mut self.remise_en_cours) && self.remise_non_synchronisee {
            return Err(std::io::Error::other("répertoire non synchronisé après la remise"));
        }
        std::fs::File::open(dir)?.sync_all()
    }
}

/// Une copie d'un autre contenu sous la clé de `seq 0` et un fichier local qui n'est plus celui scellé : la recopie
/// ne publie rien, la copie d'avant est remise sous sa clé.
fn cx2_recopie_qui_ne_publie_rien(f: &Cx, destination: &Path) -> PathBuf {
    let copie0 = destination.join(cx_cle(0));
    std::fs::create_dir_all(copie0.parent().unwrap()).unwrap();
    std::fs::write(&copie0, b"autre contenu distant").unwrap();
    std::fs::write(cx_p(f, 0), b"autre contenu local").unwrap();
    copie0
}

/// (6) LA REMISE SOUS SA CLÉ EST SYNCHRONISÉE : la synchronisation du répertoire suit la remise, et son refus est
/// compté en échec, dit avec sa cause (durabilité non établie). La copie d'avant est sous sa clé. Contrôle : la même
/// voie, synchronisation acceptée, sans cet échec.
#[test]
fn cx2_copie_d_avant_remise_puis_repertoire_synchronise_refus_dit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    for refusee in [false, true] {
        let f = cx_froid(if refusee { "cx2-remise-non-synchronisee" } else { "cx2-remise-synchronisee" });
        let destination = f.root.join("backups");
        let copie0 = cx2_recopie_qui_ne_publie_rien(&f, &destination);
        let mut gestes = Cx2Gestes { remise_non_synchronisee: refusee, ..Default::default() };
        let r = {
            let c = f.db.lock();
            escrow_local::mettre_a_l_abri_avec(&c, &f.conf, n_now(), &f.cold, "default", &destination, &mut gestes)
        };
        assert_eq!(std::fs::read(&copie0).unwrap(), b"autre contenu distant", "la copie d'avant est sous sa clé : {}", r.phrase());
        let nom = copie0.file_name().unwrap().to_string_lossy().into_owned();
        let remise = gestes.releve.iter().position(|g| *g == format!("renommer {nom}.mis-de-cote-0 -> {nom}")).expect("contrôle : remise jouée");
        assert_eq!(gestes.releve.get(remise + 1), Some(&format!("synchroniser {}", copie0.parent().unwrap().display())), "{:?}", gestes.releve);
        let dit = format!(
            "{} : copie d'avant remise sous sa clé, synchronisation du répertoire : répertoire non synchronisé après la remise — sa durabilité n'est pas établie",
            cx_cle(0)
        );
        assert_eq!(r.echecs.contains(&dit), refusee, "refus de synchronisation dit seulement s'il a eu lieu : {:?}", r.echecs);
        assert_eq!(r.echecs.len(), 1 + usize::from(refusee), "{:?}", r.echecs);
        assert_eq!(r.contenu.copies_non_confirmees, 1);
    }
}

/// (7) LE NOM DE LA CLÉ EST OCCUPÉ APRÈS UNE RECOPIE REFUSÉE (un intrus y est déposé pendant le renommage qui échoue) :
/// la copie d'avant n'écrase pas l'intrus, elle reste sous son nom de mise de côté, dit dans l'échec.
#[test]
fn cx2_nom_de_cle_occupe_la_copie_d_avant_reste_mise_de_cote() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx2-cle-occupee");
    let destination = f.root.join("backups");
    let copie0 = destination.join(cx_cle(0));
    std::fs::create_dir_all(copie0.parent().unwrap()).unwrap();
    std::fs::write(&copie0, b"autre contenu distant").unwrap();
    let mut gestes = Cx2Gestes { intrus_sous_la_cle: true, ..Default::default() };
    let r = {
        let c = f.db.lock();
        escrow_local::mettre_a_l_abri_avec(&c, &f.conf, n_now(), &f.cold, "default", &destination, &mut gestes)
    };
    let cote = chemin_mis_de_cote(&copie0, 0);
    assert_eq!(std::fs::read(&copie0).unwrap(), b"intrus sous la cle", "le nom occupé n'est pas écrasé : {}", r.phrase());
    assert_eq!(std::fs::read(&cote).unwrap(), b"autre contenu distant", "la copie d'avant reste sous son nom de mise de côté");
    let dit = format!(
        "{} : nom de la clé occupé après une recopie refusée : la copie d'avant reste sous `{}`",
        cx_cle(0),
        cote.file_name().unwrap().to_string_lossy()
    );
    assert!(r.echecs.contains(&dit), "{:?}", r.echecs);
    assert_eq!((r.recopies, r.contenu.copies_non_confirmees), (0, 1), "{}", r.phrase());
}

/// (8) LA COPIE À L'ABRI GARDE LES DROITS DU FICHIER SCELLÉ, à deux valeurs de droits.
#[test]
fn cx2_la_copie_garde_les_droits_du_fichier_scelle() {
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    for mode in [0o600, 0o640] {
        let f = cx_froid(&format!("cx2-droits-{mode:o}"));
        for seq in [0, 1] {
            std::fs::set_permissions(cx_p(&f, seq), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let destination = f.root.join("backups");
        let r = cx_escrow(&f, &destination);
        assert_eq!(r.copies, 2, "{}", r.phrase());
        for seq in [0, 1] {
            let copie = std::fs::metadata(destination.join(cx_cle(seq))).unwrap().permissions().mode() & 0o777;
            assert_eq!(copie, mode, "seq {seq} : droits {mode:o} de la source gardés");
        }
    }
}

// ---- (D) LE NOM MIS DE CÔTÉ, ET LES REPLIS DE L'ÉNONCÉ D'AVANT --------------------------------------------------------

/// (9) SEUL UN NOM DE JOUR-FILE SUIVI DU SUFFIXE EST UN NOM MIS DE CÔTÉ : un autre fichier qui porte le suffixe n'est ni
/// compté mis de côté ni pris pour un jour.
#[test]
fn cx2_seul_un_jour_file_suivi_du_suffixe_est_mis_de_cote() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cx2-nom-mis-de-cote");
    let cold = root.join("cold");
    let p = file_path(&cold, "prod", CX_J, 0);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let vrai = chemin_mis_de_cote(&p, 0);
    let autre = p.with_file_name(format!("notes.txt{SUFFIXE_MIS_DE_COTE}0"));
    std::fs::write(&vrai, b"mis de cote").unwrap();
    std::fs::write(&autre, b"autre fichier").unwrap();
    assert!(est_un_nom_mis_de_cote(&vrai.file_name().unwrap().to_string_lossy()));
    assert!(!est_un_nom_mis_de_cote(&autre.file_name().unwrap().to_string_lossy()));
    let sans_table = Connection::open_in_memory().unwrap();
    let plan = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!((plan.contenu.mis_de_cote, plan.ecarts.fichiers_sans_sceau), (1, 0), "seul le jour-file suffixé est compté");
}

/// (10) LECTURE DES SCEAUX D'UN JOUR, TABLE QUI N'A NI LE CONDENSÉ NI LA COLONNE DU JOUR (index d'une forme inconnue) :
/// l'énoncé avec condensé échoue sur `condense` (la liste des colonnes se résout avant le filtre), l'énoncé d'avant
/// échoue sur `day`. Rendu : une erreur du moteur, jamais « aucun sceau ».
#[test]
fn cx2_seals_du_jour_enonce_d_avant_non_prepare_erreur_du_moteur() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE cold_seal(env_id TEXT, seq INTEGER, expected_rows INTEGER, purged INTEGER, max_id INTEGER, ts_min INTEGER, \
         ts_max INTEGER, lo_ts INTEGER, lo_id INTEGER, hi_id INTEGER, last_file INTEGER, dim_stats BLOB); \
         INSERT INTO cold_seal VALUES('prod', 0, 3, 0, 3, 1, 2, 1, 1, 3, 1, NULL);",
    )
    .unwrap();
    let message = |e: rusqlite::Error| match e {
        rusqlite::Error::SqliteFailure(_, Some(m)) => m,
        rusqlite::Error::SqlInputError { msg, .. } => msg,
        autre => format!("{autre:?}"),
    };
    let premier = c.prepare(SQL_SEALS_DU_JOUR_ET_CONDENSE).err().map(message);
    assert_eq!(premier.as_deref(), Some("no such column: condense"), "contrôle : le repli sur l'énoncé d'avant est pris");
    match super::super::seal::seals_du_jour(&c, "prod", CX_J) {
        Ok(v) => panic!("{} sceau(x) rendu(s) au lieu d'une lecture ratée", v.len()),
        Err(SealsNonLus::Illisibles(n)) => panic!("{n} ligne(s) illisible(s) au lieu d'une erreur du moteur"),
        Err(SealsNonLus::Moteur(e)) => assert_eq!(message(e), "no such column: day"),
    }
}

/// (11) LECTURE DES SCEAUX ET CONDENSÉS POUR LE PLAN, TABLE D'AVANT LE CONDENSÉ, PRÉPARATION DE L'ÉNONCÉ D'AVANT
/// REFUSÉE (l'autorisateur de la connexion admet la première préparation et refuse la suivante) : `Err` avec le code,
/// jamais une liste vide. Contrôle : sans autorisateur, la même table se lit par l'énoncé d'avant.
#[test]
fn cx2_sceaux_et_condenses_enonce_d_avant_refuse_erreur_dite() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(&format!(
        "CREATE TABLE cold_seal(env_id TEXT NOT NULL, day INTEGER NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(env_id, day, seq)); \
         INSERT INTO cold_seal VALUES('prod', {CX_J}, 0);"
    ))
    .unwrap();
    let (lus, illisibles) = super::super::seal::sceaux_et_condenses(&c).expect("contrôle : lue par l'énoncé d'avant");
    assert_eq!((lus.len(), lus[0].condense, illisibles), (1, None, 0));
    let preparations = std::sync::Arc::new(AtomicUsize::new(0));
    {
        let preparations = preparations.clone();
        c.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Select if preparations.fetch_add(1, Ordering::SeqCst) > 0 => Authorization::Deny,
            _ => Authorization::Allow,
        }));
    }
    let r = super::super::seal::sceaux_et_condenses(&c);
    c.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    assert_eq!(preparations.load(Ordering::SeqCst), 2, "contrôle : énoncé avec condensé, puis énoncé d'avant");
    match r {
        Ok((lus, _)) => panic!("{} sceau(x) rendu(s) au lieu d'une lecture ratée", lus.len()),
        Err(nature) => assert_eq!(nature, "code SQLite 23 (AuthorizationForStatementDenied)"),
    }
}

// ---- (E) L'APPELANT DE `cold-backup-plan` QUI NE DONNE QUE DES CLÉS --------------------------------------------------

/// (12) APRÈS LA MONTÉE DE VERSION, UN EXÉCUTANT QUI NE DONNE QUE DES CLÉS (forme d'avant) : au premier passage, les
/// jours scellés avant ont un condensé NULL — rien n'est émis à copier, aucune copie non confirmée, sortie 0, et la
/// seule phrase neuve est le compte des jours sans condensé. Un jour scellé APRÈS la montée, présent sous sa clé :
/// toujours rien à copier, sortie 0, sa copie est dite non confirmée, et le geste qui l'établit est nommé.
#[test]
fn cx2_cles_seules_apres_la_montee_aucune_recopie_sortie_inchangee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cx2-cles-seules");
    let cold = root.join("cold");
    let db = mkdb(&root);
    for day in [100, 101] {
        seal0_k(&db, "prod", day, 3, 1, 3);
        touch_cold_file(&cold, "prod", day, 0);
    }
    let entree: Vec<String> = [100, 101].iter().map(|d| exp_key("prod", *d, 0)).collect();
    let lu = super::super::backup::lire_les_cles_distantes(entree);
    assert_eq!((lu.cles.len(), lu.condenses.len(), lu.condenses_illisibles), (2, 0, 0));
    let plan_de = |db: &Arc<Mutex<Connection>>| {
        let mut plan = cold_backup_plan(&db.lock(), &cbp_conf(), CBP_N, &cold, "default", &lu.cles);
        assert_eq!(plan.confirmer_par_les_condenses_distants(&lu.condenses), 0);
        plan
    };
    let plan = plan_de(&db);
    assert!(plan.items.is_empty(), "premier passage : aucune recopie");
    assert_eq!((plan.code_de_sortie(), plan.contenu.copies_non_confirmees), (0, 0));
    assert_eq!(
        plan.contenu.aveux(),
        vec!["2 jour-file(s) scellé(s) sans condensé : lu(s) comme avant, lié(s) au sceau par l'identité seule (scellé(s) avant le condensé du contenu)".to_string()]
    );
    db.lock().execute("UPDATE cold_seal SET condense=?1 WHERE env_id='prod' AND day=101 AND seq=0", params![[3u8; 32].as_slice()]).unwrap();
    let plan = plan_de(&db);
    assert!(plan.items.is_empty(), "un jour scellé après la montée, présent sous sa clé : pas de recopie");
    assert_eq!((plan.code_de_sortie(), plan.contenu.copies_non_confirmees), (0, 1));
    assert_eq!(
        plan.contenu.aveux(),
        vec![
            "1 jour-file(s) scellé(s) sans condensé : lu(s) comme avant, lié(s) au sceau par l'identité seule (scellé(s) avant le condensé du contenu)".to_string(),
            CX_AVEU_UNE_NON_CONFIRMEE.to_string(),
        ]
    );
    assert_eq!(
        MOYEN_D_ETABLIR_UNE_COPIE,
        "une copie présente s'établit en donnant sur l'entrée, après sa clé et une tabulation, le SHA-256 hexadécimal de l'objet : égal au condensé du sceau, elle compte à l'abri"
    );
}

// ---- (F) LE PREMIER NOM LIBRE, TROUS COMPRIS, ET LE NOM MIS DE CÔTÉ DANS LES DEUX SENS ------------------------------

/// (13) ÉCRIVAIN, UN TROU DANS LA SUITE DES NOMS MIS DE CÔTÉ (le rang 0 retiré par l'exploitant, le rang 1 présent) :
/// le fichier sans ligne au nom final prend le PREMIER rang libre, le rang 0 ; le rang 1 garde ses octets d'avant,
/// aucun rang au-delà n'est pris, et la publication remplit le nom final.
#[test]
fn cx3_ecrivain_prend_le_premier_rang_libre_trou_compris_le_rang_occupe_reste() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx3-trou-ecrivain");
    let p0 = cx_p(&f, 0);
    std::fs::create_dir_all(p0.parent().unwrap()).unwrap();
    std::fs::write(&p0, b"sans ligne").unwrap();
    std::fs::write(chemin_mis_de_cote(&p0, 1), b"ancien rang un").unwrap();
    cx_ecrire(&f).expect("publication");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&p0, 1)).unwrap(), b"ancien rang un", "le rang 1 occupé garde ses octets d'avant");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&p0, 0)).unwrap(), b"sans ligne", "le fichier sans ligne prend le rang 0 libre");
    assert!(!chemin_mis_de_cote(&p0, 2).exists(), "aucun rang au-delà du premier libre");
    assert_ne!(std::fs::read(&p0).unwrap(), b"sans ligne", "la publication remplit le nom final");
}

/// (14) ESCROW, LE MÊME TROU À LA DESTINATION : une copie d'un autre contenu sous la clé de `seq 0`, le rang 1 occupé,
/// le rang 0 libre. La copie d'avant prend le rang 0, le rang 1 reste intact, une seule recopie est comptée et la clé
/// porte le fichier scellé.
#[test]
fn cx3_escrow_prend_le_premier_rang_libre_trou_compris_le_rang_occupe_reste() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx3-trou-escrow");
    let destination = f.root.join("backups");
    let copie0 = destination.join(cx_cle(0));
    std::fs::create_dir_all(copie0.parent().unwrap()).unwrap();
    std::fs::write(&copie0, b"autre contenu distant").unwrap();
    std::fs::write(chemin_mis_de_cote(&copie0, 1), b"ancien rang un").unwrap();
    let r = cx_escrow(&f, &destination);
    assert_eq!(r.recopies, 1, "{}", r.phrase());
    assert_eq!(std::fs::read(chemin_mis_de_cote(&copie0, 1)).unwrap(), b"ancien rang un", "le rang 1 occupé reste intact");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&copie0, 0)).unwrap(), b"autre contenu distant", "la copie d'avant prend le rang 0 libre");
    assert!(!chemin_mis_de_cote(&copie0, 2).exists(), "aucun rang au-delà du premier libre");
    assert_eq!(std::fs::read(&copie0).unwrap(), std::fs::read(cx_p(&f, 0)).unwrap(), "la clé porte le fichier scellé");
}

/// (15) LE NOM MIS DE CÔTÉ, DANS LES DEUX SENS : un jour-file de `seq 1` mis de côté est compté par le plan ; un
/// temporaire d'écriture mis de côté (`….parquet.tmp.mis-de-cote-<n>` : il contient `.parquet` sans le porter juste
/// avant le suffixe) ne l'est pas, ni pris pour un jour.
#[test]
fn cx3_jour_file_de_seq_un_mis_de_cote_compte_temporaire_mis_de_cote_non() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cx3-nom-mis-de-cote");
    let cold = root.join("cold");
    let p1 = file_path(&cold, "prod", CX_J, 1);
    std::fs::create_dir_all(p1.parent().unwrap()).unwrap();
    let sans_table = Connection::open_in_memory().unwrap();
    let compte = || {
        let plan = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
        (plan.contenu.mis_de_cote, plan.ecarts.fichiers_sans_sceau)
    };
    let seq_un = chemin_mis_de_cote(&p1, 0);
    std::fs::write(&seq_un, b"mis de cote").unwrap();
    assert_eq!(compte(), (1, 0), "le jour-file de seq 1 mis de côté est compté");
    assert!(est_un_nom_mis_de_cote(&seq_un.file_name().unwrap().to_string_lossy()));
    let temporaire = chemin_mis_de_cote(&file_path(&cold, "prod", CX_J, 0).with_extension("parquet.tmp"), 0);
    let nom_du_temporaire = temporaire.file_name().unwrap().to_string_lossy().into_owned();
    assert!(nom_du_temporaire.contains(".parquet") && nom_du_temporaire.contains(SUFFIXE_MIS_DE_COTE), "contrôle : {nom_du_temporaire}");
    std::fs::write(&temporaire, b"temporaire").unwrap();
    assert_eq!(compte(), (1, 0), "un nom qui ne finit pas par .parquet avant le suffixe n'est pas compté");
    assert!(!est_un_nom_mis_de_cote(&nom_du_temporaire));
}
