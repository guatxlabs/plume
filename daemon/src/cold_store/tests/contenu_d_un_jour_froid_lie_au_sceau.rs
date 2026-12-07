// `P10.34-t` — LE CONTENU D'UN JOUR FROID LIÉ À SA LIGNE `cold_seal`.
//
// La ligne qui scelle un jour-file porte le condensé SHA-256 du fichier tel que publié (chiffré), écrit dans la même
// transaction que la ligne. Chaque lecture froide le compare, après la liaison d'identité, avant de servir une ligne,
// et le vieillissement le compare avant de retirer quoi que ce soit du chaud. Une ligne scellée avant le condensé est
// lue comme avant (identité seule), comptée et dite par le plan d'escrow.
//
// LA PUBLICATION ne remplace jamais un fichier qu'aucune ligne ne désigne : elle le met de côté sous un nom à suffixe,
// le dit et le compte ; si elle ne peut pas, elle est refusée sans rien renommer. L'ESCROW LOCAL juge une copie
// présente sur son contenu : établie, elle est notée dans l'index ; d'un autre contenu, elle est mise de côté et le
// fichier scellé est recopié (une recopie qui ne publie rien remet la copie d'avant sous sa clé) ; la sous-commande du
// plan, qui ne voit que des clés, la dit non confirmée, sauf si l'exécutant donne le SHA-256 de l'objet. LA FIN DE LA
// PHASE D'ÉCRITURE s'ouvre par la forme commune : un `BEGIN` refusé n'annule rien et est compté, un échec après
// l'ouverture n'annule qu'elle, un `ROLLBACK` refusé est dit, une panique ne laisse pas la transaction ouverte.

use super::*;
use std::collections::HashSet;

pub(super) const CX_J: i64 = M - 10;
const CX_NATURE_LECTURE_FROIDE: &str =
    "lecture du tier froid non faite (ouverture, horizon de lecture, hydratation ou décodage d'un fichier), hors du cœur d'exécution";
pub(super) const CX_AVEU_UN_SANS_CONDENSE: &str =
    "1 jour-file(s) scellé(s) sans condensé : lu(s) comme avant, lié(s) au sceau par l'identité seule (scellé(s) avant le condensé du contenu)";
pub(super) const CX_AVEU_UNE_NON_CONFIRMEE: &str = "1 copie(s) à l'abri non confirmée(s) pour ce contenu : la destination porte la clé, rien n'établit qu'elle porte le contenu scellé — non comptée(s) à l'abri";
pub(super) const CX_AVEU_UN_MIS_DE_COTE: &str = "1 fichier(s) froid(s) mis de côté (nom en `.mis-de-cote-<n>`) : un fichier sans ligne cold_seal occupait le nom d'une publication — jamais servi(s) par une lecture ni mis à l'abri ; le démon n'en retire que les doublons de contenu, le reste est à examiner puis retirer par l'exploitant";
const CX_FIN_DE_PHASE: &str = "fin de la phase d'écriture d'un jour froid";

pub(super) struct Cx {
    pub(super) root: crate::tmp_possede::TmpPossede,
    pub(super) db: Arc<Mutex<Connection>>,
    pub(super) dbp: String,
    pub(super) conf: HashMap<String, String>,
    pub(super) cold: PathBuf,
    pub(super) pass: String,
    pub(super) max_id: i64,
}

/// Six lignes chaudes à `prod`/`CX_J` (plafond de fichier 3 : deux fichiers), la ligne récente chaude, la table
/// `cold_seal` et le répertoire posés : l'écrivain se joue directement (`cx_ecrire`) ou par le vieillissement.
pub(super) fn cx_jour(tag: &str) -> Cx {
    cx_jour_avec(tag, false)
}

/// La table `cold_seal` telle qu'un binaire d'avant le condensé la créait (avec `dim_stats`, sans les condensés).
const CX_TABLE_D_AVANT: &str = super::super::acces_du_temoin_de_reprise::TABLE_D_AVANT_LE_CONDENSE;

/// `cx_jour`, la table `cold_seal` créée neuve, ou telle qu'un binaire d'avant le condensé la laissait.
fn cx_jour_avec(tag: &str, table_d_avant: bool) -> Cx {
    let root = tmp_root(tag);
    let db = mkdb(&root);
    let dbp = dbp(&root);
    let mut conf = conf_union(HOT_WIN);
    conf.insert("PLUME_COLD_FILE_MAX_ROWS".to_string(), "3".to_string());
    for i in 0..6 {
        insert_event(&db, &rich_row(CX_J * SECS_PER_DAY + 100 + i, i));
    }
    insert_recent_tail_holder(&db);
    if table_d_avant {
        db.lock().execute_batch(CX_TABLE_D_AVANT).unwrap();
    } else {
        ensure_cold_seal_table(&db.lock());
    }
    let cold = cold_root(&conf, &dbp);
    std::fs::create_dir_all(day_dir(&cold, "prod")).unwrap();
    let pass = cold_aead_passphrase(&conf, &dbp).expect("contrôle : clé froide");
    let (_n, max_id) = count_and_max_id(&db.lock(), "prod", CX_J).unwrap();
    Cx { root, db, dbp, conf, cold, pass, max_id }
}

/// Le même jour, vieilli par la voie réelle : deux fichiers scellés, chacun avec son condensé, le chaud retiré.
pub(super) fn cx_froid(tag: &str) -> Cx {
    let f = cx_jour(tag);
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "contrôle : jour vieilli");
    let seals = file_seals(&f.db.lock(), "prod", CX_J);
    assert_eq!(seals.iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0, 1], "contrôle : deux fichiers scellés");
    for s in &seals {
        assert_eq!(s.condense, Some(condense_d_un_fichier(&cx_p(&f, s.seq)).unwrap()), "seq {} : le sceau porte le condensé du fichier publié", s.seq);
    }
    f
}

pub(super) fn cx_p(f: &Cx, seq: i64) -> PathBuf {
    file_path(&f.cold, "prod", CX_J, seq)
}

fn cx_ecrire_depuis(f: &Cx, lo_ts: i64, lo_id: i64, compte: &mut crate::vieillissement_serie::Compte) -> Result<(), String> {
    super::super::writer::write_day_files(&f.db, &f.dbp, &f.cold, "prod", CX_J, f.max_id, 0, lo_ts, lo_id, 3, 3, &f.pass, compte)
}

/// L'écrivain du jour, depuis le premier fichier.
pub(super) fn cx_ecrire(f: &Cx) -> Result<(), String> {
    cx_ecrire_depuis(f, i64::MIN, i64::MIN, &mut crate::vieillissement_serie::Compte::default())
}

/// L'écrivain appelé avec un curseur au-delà de toute ligne : aucun fichier, seule la fin de la phase d'écriture.
fn cx_fin_de_phase_seule(f: &Cx) -> Result<(), String> {
    cx_ecrire_depuis(f, i64::MAX, i64::MAX, &mut crate::vieillissement_serie::Compte::default())
}

pub(super) fn cx_seals_valides(f: &Cx) -> Vec<FileSeal> {
    file_seals(&Connection::open(&f.dbp).unwrap(), "prod", CX_J)
}

fn cx_froides(v: &Value) -> i64 {
    count_by_source(v).iter().filter(|(s, _)| s != "recent-tail").map(|(_, n)| n).sum()
}

/// Les quatre voies froides sur `[M-20, M]` : le nombre de lignes froides servies, ou le refus.
fn cx_voies(f: &Cx) -> [(&'static str, Result<i64, String>); 4] {
    let from = (M - 20) * SECS_PER_DAY;
    let to = M * SECS_PER_DAY;
    let b = union_boundary(&f.db, &f.conf);
    let sql = compile_ev("search | stats count by source", from, to, FieldMaskSet::new());
    let pipeline = "search | stats count by source";
    [
        ("union", union_query_oracle(&f.dbp, &f.conf, Some("prod"), from, to, b, &sql, None, 60_000, None, &[]).map(|(v, _, _)| cx_froides(&v))),
        (
            "vectorisée",
            cold_vectorized_try(&f.dbp, &f.conf, Some("prod"), from, b - 1, b, pipeline, true, 60_000, &[])
                .map(|v| cx_froides(&v.expect("contrôle : vectorisée routée"))),
        ),
        (
            "keyset",
            cold_keyset_page(&f.dbp, &f.conf, Some("prod"), from, b - 1, b, "search", true, None, 100, &[])
                .map(|p| p.expect("contrôle : keyset routée").1.len() as i64),
        ),
        (
            "fusion",
            cold_vectorized_merge_try(&f.dbp, &f.conf, Some("prod"), from, to, b, pipeline, true, 60_000, None, &[])
                .map(|v| cx_froides(&v.expect("contrôle : fusion routée"))),
        ),
    ]
}

fn cx_toutes_servies(f: &Cx, quand: &str) {
    for (voie, r) in cx_voies(f) {
        assert_eq!(r, Ok(6), "{quand} : {voie} sert les six lignes froides");
    }
}

fn cx_toutes_refusent(f: &Cx, cas: &str, cause: Option<&str>) {
    for (voie, r) in cx_voies(f) {
        let e = match r {
            Ok(n) => panic!("{cas} : {voie} a servi {n} ligne(s) froide(s) au lieu de refuser"),
            Err(e) => e,
        };
        if let Some(c) = cause {
            assert!(e.contains(c), "{cas} : {voie} refuse pour la cause attendue « {c} » : {e}");
        }
        assert_eq!(
            crate::query_exec::en_classant_la_voie_froide(|| Err::<(), String>(e.clone())),
            Err(crate::query_exec::EchecDeRequete::Support { nature: CX_NATURE_LECTURE_FROIDE.to_string(), texte: e }),
            "{cas} : {voie} rangée au support (lecture du tier froid non faite)"
        );
    }
}

/// Remplace le fichier `seq 0` par `source`, joue `juger`, remet l'original et vérifie qu'il est relu.
fn cx_remplacer_puis_remettre(f: &Cx, source: &Path, juger: impl FnOnce(&Cx)) {
    let p = cx_p(f, 0);
    let sauve = f.root.join("original-garde-par-le-temoin");
    std::fs::copy(&p, &sauve).unwrap();
    std::fs::copy(source, &p).unwrap();
    juger(f);
    std::fs::copy(&sauve, &p).unwrap();
    cx_toutes_servies(f, "l'original remis en place");
}

/// UNE VERSION ANTÉRIEURE DU FICHIER `seq 0` : mêmes `ts`, même compte, même identité liée, sous la clé du tenant,
/// avec un autre contenu (le message de chaque ligne). Tout ce qui précède le condensé l'accepte.
fn cx_version_anterieure(f: &Cx) -> PathBuf {
    let rows: Vec<ColdRow> = (0..3)
        .map(|i| {
            let mut r = rich_row(CX_J * SECS_PER_DAY + 100 + i, i);
            r.row.message = format!("version antérieure {i}");
            r
        })
        .collect();
    let p = f.root.join("version-anterieure.parquet");
    write_day_parquet(&p, &rows, &f.pass).unwrap();
    let s0 = &cx_seals_valides(f)[0];
    let ident = FileIdent { env_id: "prod", day: CX_J, seq: 0, ts_min: s0.ts_min, ts_max: s0.ts_max };
    verify_parquet_rows(&p, 3, Some(ident), &f.pass).expect("contrôle : la version antérieure passe identité, compte, fenêtre et décodage");
    p
}

pub(super) fn cx_cle(seq: i64) -> String {
    format!("cold/default/prod/{}-{seq:04}.parquet", ymd_from_day(CX_J))
}

pub(super) fn cx_escrow(f: &Cx, destination: &Path) -> escrow_local::EscrowFroidRendu {
    let c = f.db.lock();
    escrow_local::mettre_a_l_abri_les_jours_froids(&c, &f.conf, n_now(), &f.cold, "default", destination)
}

pub(super) fn cx_escrow_condense(f: &Cx, seq: i64) -> Option<Vec<u8>> {
    Connection::open(&f.dbp)
        .unwrap()
        .query_row("SELECT escrow_condense FROM cold_seal WHERE env_id='prod' AND day=?1 AND seq=?2", params![CX_J, seq], |r| r.get(0))
        .unwrap()
}

// ---- (A) LES LECTURES COMPARENT LE CONDENSÉ ----------------------------------------------------------------------

/// (1) UNE VERSION ANTÉRIEURE DU MÊME FICHIER (même identité liée, même compte, même fenêtre, sous la clé du tenant,
/// autre contenu) remise à la place de `seq 0` : chaque voie refuse, pour la cause du condensé, rangée au support.
/// Contrôle positif : l'original remis en place est servi.
#[test]
fn cx_version_anterieure_du_meme_fichier_refusee_sur_les_quatre_voies() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-version-anterieure");
    cx_toutes_servies(&f, "contrôle");
    let ant = cx_version_anterieure(&f);
    cx_remplacer_puis_remettre(&f, &ant, |f| cx_toutes_refusent(f, "version antérieure du même fichier", Some(CONTENU_DIFFERENT_DU_SCEAU)));
}

/// (1b) UN OCTET CHANGÉ, UN FICHIER TRONQUÉ : chaque voie refuse, rangée au support. Non-régression : l'AEAD du
/// fichier refuse ces deux cas avant toute comparaison du condensé (vrai sans lui) ; le refus PAR le condensé est
/// témoigné par (1), seule falsification qui passe l'AEAD.
#[test]
fn cx_octet_change_et_fichier_tronque_refuses() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-octet-tronque");
    let octets = std::fs::read(cx_p(&f, 0)).unwrap();
    let mut change = octets.clone();
    let milieu = change.len() / 2;
    change[milieu] ^= 0x01;
    let p_change = f.root.join("un-octet-change");
    std::fs::write(&p_change, &change).unwrap();
    let p_tronque = f.root.join("tronque");
    std::fs::write(&p_tronque, &octets[..octets.len() - 7]).unwrap();
    cx_remplacer_puis_remettre(&f, &p_change, |f| cx_toutes_refusent(f, "un octet changé", None));
    cx_remplacer_puis_remettre(&f, &p_tronque, |f| cx_toutes_refusent(f, "fichier tronqué", None));
}

/// (1c) UNE LIGNE SCELLÉE SANS CONDENSÉ (scellée avant lui) : lue comme avant par les quatre voies, liée au sceau par
/// l'identité seule (la version antérieure y est servie), comptée et dite par le plan, l'escrow et la sous-commande.
#[test]
fn cx_sceau_sans_condense_lu_comme_avant_compte_et_dit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-sans-condense");
    f.db.lock().execute("UPDATE cold_seal SET condense=NULL WHERE env_id='prod' AND day=?1 AND seq=0", params![CX_J]).unwrap();
    cx_toutes_servies(&f, "ligne sans condensé");
    let ant = cx_version_anterieure(&f);
    cx_remplacer_puis_remettre(&f, &ant, |f| cx_toutes_servies(f, "ligne sans condensé : l'identité seule lie le fichier"));
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!(plan.contenu.sceaux_sans_condense, 1, "la ligne sans condensé est comptée");
    assert_eq!(plan.contenu.aveux(), vec![CX_AVEU_UN_SANS_CONDENSE.to_string()]);
    assert_eq!(plan.items.len(), 2, "et son fichier reste planifié");
    let destination = f.root.join("backups");
    let r = cx_escrow(&f, &destination);
    assert_eq!(r.phrase(), format!("0 jour(s) froid(s) déjà à l'abri, 2 à copier, 2 copié(s) ({} octets), {CX_AVEU_UN_SANS_CONDENSE}", r.octets_copies));
    assert_eq!(cx_escrow_condense(&f, 0), None, "une ligne sans condensé n'est jamais notée établie");
    let r2 = cx_escrow(&f, &destination);
    assert_eq!(r2.phrase(), format!("2 jour(s) froid(s) déjà à l'abri, 0 à copier, 0 copié(s) (0 octets), {CX_AVEU_UN_SANS_CONDENSE}"));
    assert!(r2.a_quelque_chose_a_dire(), "le compte des lignes sans condensé fait parler le journal");
}

/// (1d) LA SOUS-COMMANDE `cold-backup-plan` dit ce que le plan sait du contenu, après les écarts. Témoin de texte
/// (`main.rs` inclus), comme `cw3_sous_commande_dit_les_ecarts`.
#[test]
fn cx_sous_commande_dit_le_contenu() {
    const ECARTS: &str = "        for aveu in plan.ecarts.aveux() {\n            eprintln!(\"[cold-backup-plan] {aveu}\");\n        }";
    const CONTENU: &str = "        for aveu in plan.contenu.aveux() {\n            eprintln!(\"[cold-backup-plan] {aveu}\");\n        }";
    let main = include_str!("../../main.rs");
    let e = main.find(ECARTS).expect("boucle des écarts présente");
    let c = main.find(CONTENU).expect("boucle du contenu présente");
    assert!(e < c, "le contenu est dit après les écarts");
    assert_eq!(main.matches(CONTENU).count(), 1, "une seule boucle du contenu");
}

/// (1e) TABLE `cold_seal` D'AVANT LE CONDENSÉ (colonnes absentes, l'écrivain ne l'a pas encore étendue) : le plan la
/// lit, compte ses lignes sans condensé, et n'annonce pas d'index non lu ; les quatre voies la lisent comme avant.
#[test]
fn cx_table_d_avant_le_condense_lue_et_comptee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cx-table-d-avant");
    let cold = root.join("cold");
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(&format!(
        "CREATE TABLE cold_seal(env_id TEXT NOT NULL, day INTEGER NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(env_id, day, seq)); \
         INSERT INTO cold_seal VALUES('prod', {CX_J}, 0);"
    ))
    .unwrap();
    let plan = cold_backup_plan(&c, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!(plan.etat.index_non_lu, None, "une table d'avant le condensé n'est pas un index non lu");
    assert_eq!(plan.contenu.sceaux_sans_condense, 1);
    // Les quatre voies sur un jour vieilli dont la table a perdu les colonnes (binaire d'avant) : lu comme avant.
    let f = cx_froid("cx-table-d-avant-voies");
    f.db.lock().execute_batch("ALTER TABLE cold_seal DROP COLUMN condense; ALTER TABLE cold_seal DROP COLUMN escrow_condense;").unwrap();
    cx_toutes_servies(&f, "table d'avant le condensé");
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!((plan.contenu.sceaux_sans_condense, plan.items.len()), (2, 2));
}

/// (1f) UN CONDENSÉ QUI N'A PAS 32 OCTETS rend la ligne illisible, jamais « sans condensé » : chaque voie refuse, le
/// plan compte une ligne illisible et ne la planifie pas.
#[test]
fn cx_condense_de_mauvaise_taille_ligne_illisible() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-condense-mauvaise-taille");
    f.db.lock().execute("UPDATE cold_seal SET condense=x'00' WHERE env_id='prod' AND day=?1 AND seq=0", params![CX_J]).unwrap();
    cx_toutes_refusent(&f, "condensé d'un octet", None);
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!(plan.etat.lignes_illisibles, 1);
    assert_eq!(plan.contenu.sceaux_sans_condense, 0, "jamais comptée sans condensé");
    assert_eq!(plan.items.iter().map(|i| i.key.clone()).collect::<Vec<_>>(), vec![cx_cle(1)]);
}

// ---- (A) L'ÉCRIVAIN ET LE VIEILLISSEMENT -------------------------------------------------------------------------

/// (2) LE CONDENSÉ EST ÉCRIT PAR L'INSERTION DE LA LIGNE, dans sa transaction : un déclencheur refuse toute mise à
/// jour de la colonne et la publication aboutit, chaque ligne validée (relue sur une connexion neuve) portant le
/// condensé de son fichier. Une ligne refusée : (2b).
#[test]
fn cx_condense_ecrit_avec_la_ligne_dans_sa_transaction() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-condense-avec-la-ligne");
    f.db.lock()
        .execute_batch("CREATE TEMP TRIGGER cx_condense_a_part BEFORE UPDATE OF condense ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'condensé écrit à part'); END;")
        .unwrap();
    cx_ecrire(&f).expect("le condensé part avec la ligne : aucune mise à jour à part");
    let seals = cx_seals_valides(&f);
    assert_eq!(seals.len(), 2);
    for s in &seals {
        assert_eq!(s.condense, Some(condense_d_un_fichier(&cx_p(&f, s.seq)).unwrap()), "seq {} : condensé du fichier publié", s.seq);
    }
}

/// (3) LE VIEILLISSEMENT NE RETIRE RIEN DU CHAUD sur un fichier dont le condensé n'est pas celui du sceau (version
/// antérieure remise entre la phase d'écriture et le retrait). Contrôle : l'original remis, le chaud est retiré.
#[test]
fn cx_vieillissement_condense_different_ne_retire_rien() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-vieillissement");
    cx_ecrire(&f).expect("contrôle : phase d'écriture");
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 6, "contrôle : la phase d'écriture ne retire rien");
    let ant = cx_version_anterieure(&f);
    let sauve = f.root.join("original");
    std::fs::copy(cx_p(&f, 0), &sauve).unwrap();
    std::fs::copy(&ant, cx_p(&f, 0)).unwrap();
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 6, "condensé différent : rien n'est retiré du chaud");
    assert!(cx_seals_valides(&f).iter().all(|s| !s.purged), "aucun fichier marqué purgé");
    std::fs::copy(&sauve, cx_p(&f, 0)).unwrap();
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "contrôle : l'original remis, le chaud est retiré");
}

// ---- (B) LA PUBLICATION NE REMPLACE JAMAIS UN FICHIER SANS LIGNE ------------------------------------------------

/// (4) UN FICHIER SANS LIGNE AU NOM FINAL est mis de côté avant le renommage de publication (vu présent au crochet,
/// qui suit la synchronisation du répertoire : la mise de côté est durable), dit, et compté par le plan ; jamais
/// servi par une lecture (seule la passe de dédoublonnage le déchiffre, une fois par passe, pour le comparer au
/// jour-file scellé), jamais pris pour un jour, jamais mis à l'abri. Une ligne qui désigne le fichier (réécriture
/// directe) : remplacé comme avant, rien de mis de côté, le condensé suit le fichier neuf.
#[test]
fn cx_fichier_sans_ligne_au_nom_final_mis_de_cote_dit_compte_jamais_lu() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-mis-de-cote");
    let p0 = cx_p(&f, 0);
    std::fs::write(&p0, b"fichier sans ligne au nom final").unwrap();
    let cote = chemin_mis_de_cote(&p0, 0);
    let nom = cote.file_name().unwrap().to_string_lossy().into_owned();
    let dit = format!("mis de côté cold {nom}");
    let dits_avant = crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), &dit);
    let vu: std::rc::Rc<std::cell::Cell<Option<bool>>> = Default::default();
    {
        let (vu, cote) = (vu.clone(), cote.clone());
        super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |_p: &Path| {
                if vu.get().is_none() {
                    vu.set(Some(cote.exists()));
                }
            }))
        });
    }
    let r = cx_ecrire(&f);
    super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| *h.borrow_mut() = None);
    r.expect("la publication aboutit");
    assert_eq!(vu.get(), Some(true), "mis de côté avant la synchronisation du répertoire de publication");
    assert_eq!(std::fs::read(&cote).unwrap(), b"fichier sans ligne au nom final", "le fichier sans ligne est gardé, octet pour octet");
    assert_eq!(crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), &dit) - dits_avant, 1, "la mise de côté est dite");
    assert_eq!(cx_seals_valides(&f)[0].condense, Some(condense_d_un_fichier(&p0).unwrap()), "le nom final porte le fichier publié");
    // Une ligne désigne le fichier : réécriture, rien de mis de côté.
    let avant = cx_seals_valides(&f)[0].condense;
    cx_ecrire(&f).expect("réécriture sur des lignes existantes");
    assert!(!chemin_mis_de_cote(&p0, 1).exists(), "un fichier qu'une ligne désigne n'est pas mis de côté");
    let apres = cx_seals_valides(&f)[0].condense;
    assert_eq!(apres, Some(condense_d_un_fichier(&p0).unwrap()), "le condensé suit le fichier réécrit");
    assert_ne!(apres, avant, "contrôle : la réécriture a produit un autre fichier chiffré");
    // Compté, jamais servi par une lecture, jamais pris pour un jour, jamais mis à l'abri. Les deux passes de
    // l'écrivain ci-dessus l'ont comparé au jour-file scellé, une fois chacune ; aucune lecture ne le déchiffre.
    let par_les_passes = dechiffrements_sous(&cote);
    assert_eq!(par_les_passes, 2, "comparé une fois par passe de l'écrivain");
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    cx_toutes_servies(&f, "fichier mis de côté présent");
    assert_eq!(dechiffrements_sous(&cote), par_les_passes, "le fichier mis de côté n'est déchiffré par aucune lecture");
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!(plan.contenu.mis_de_cote, 1);
    assert_eq!(plan.contenu.aveux(), vec![CX_AVEU_UN_MIS_DE_COTE.to_string()]);
    assert_eq!(plan.ecarts, super::super::backup::EcartsIndexDisque::default(), "pas un fichier de jour sans ligne");
    assert_eq!(plan.items.iter().map(|i| i.key.clone()).collect::<Vec<_>>(), vec![cx_cle(0), cx_cle(1)], "jamais planifié");
    let destination = f.root.join("backups");
    let r = cx_escrow(&f, &destination);
    assert_eq!(r.phrase(), format!("0 jour(s) froid(s) déjà à l'abri, 2 à copier, 2 copié(s) ({} octets), {CX_AVEU_UN_MIS_DE_COTE}", r.octets_copies));
    let copies: Vec<String> = std::fs::read_dir(destination.join("cold/default/prod")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(!copies.iter().any(|n| n.contains(SUFFIXE_MIS_DE_COTE)), "jamais mis à l'abri : {copies:?}");
    assert!(est_un_nom_mis_de_cote(&nom) && !est_un_nom_mis_de_cote(&format!("{nom}x")) && !est_un_nom_mis_de_cote("2024-01-01-0000.parquet"));
}

/// (5) MISE DE CÔTÉ IMPOSSIBLE (un répertoire non vide occupe le nom choisi) : la publication est refusée, rien n'est
/// renommé (le fichier sans ligne reste au nom final, le temporaire vérifié reste), aucune ligne, autocommit. Ligne non
/// lue (autorisateur qui refuse la lecture de `cold_seal`) : même refus. Contrôle : le nom libéré, la publication
/// aboutit et met de côté.
#[test]
fn cx_mise_de_cote_impossible_publication_refusee_rien_renomme() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-mise-de-cote-impossible");
    let p0 = cx_p(&f, 0);
    std::fs::write(&p0, b"sans ligne").unwrap();
    let verifier_rien_renomme = |cas: &str, refus: &str, attendu: &str| {
        assert!(refus.contains(attendu) && refus.contains("rien renommé"), "{cas} : {refus}");
        assert_eq!(std::fs::read(&p0).unwrap(), b"sans ligne", "{cas} : le fichier sans ligne reste au nom final");
        assert!(p0.with_extension("parquet.tmp").exists(), "{cas} : le temporaire vérifié reste");
        assert!(cx_seals_valides(&f).is_empty(), "{cas} : aucune ligne");
        assert!(f.db.lock().is_autocommit(), "{cas} : autocommit");
    };
    super::super::writer::crochet_de_mise_de_cote::AVANT_LE_RENOMMAGE.with(|h| {
        *h.borrow_mut() = Some(Box::new(|cote: &Path| std::fs::create_dir_all(cote.join("occupe")).unwrap()))
    });
    let r = cx_ecrire(&f);
    super::super::writer::crochet_de_mise_de_cote::AVANT_LE_RENOMMAGE.with(|h| *h.borrow_mut() = None);
    verifier_rien_renomme("mise de côté refusée", &r.expect_err("mise de côté refusée : publication refusée"), "mise de côté refusée");
    std::fs::remove_dir_all(chemin_mis_de_cote(&p0, 0)).unwrap();
    f.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Read { table_name: "cold_seal", .. } => Authorization::Deny,
        _ => Authorization::Allow,
    }));
    let r = cx_ecrire(&f);
    f.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    verifier_rien_renomme("ligne non lue", &r.expect_err("ligne non lue : publication refusée"), "ligne cold_seal non lue");
    cx_ecrire(&f).expect("contrôle : la publication aboutit");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&p0, 0)).unwrap(), b"sans ligne", "contrôle : mis de côté");
}

// ---- (C) L'ESCROW JUGE LE CONTENU -------------------------------------------------------------------------------

/// (6) UN JOUR RESCELLÉ AVEC UN AUTRE CONTENU : la sous-commande du plan (clés seules) le dit non confirmé et ne
/// l'émet pas ; l'escrow local met de côté la copie d'avant (jamais supprimée), recopie le fichier scellé, le note, et
/// le cycle suivant n'a rien à dire. Contrôle d'abord : copie notée établie, second cycle muet.
#[test]
fn cx_jour_rescelle_recopie_ou_dit_non_confirme() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-rescelle");
    let destination = f.root.join("backups");
    let r1 = cx_escrow(&f, &destination);
    assert_eq!((r1.deja_a_l_abri, r1.a_copier, r1.copies), (0, 2, 2), "{}", r1.phrase());
    for s in cx_seals_valides(&f) {
        assert_eq!(cx_escrow_condense(&f, s.seq), s.condense.map(|c| c.to_vec()), "seq {} : copie notée établie", s.seq);
    }
    let r2 = cx_escrow(&f, &destination);
    assert_eq!((r2.deja_a_l_abri, r2.a_copier), (2, 0));
    assert!(!r2.a_quelque_chose_a_dire(), "contrôle : rien à dire : {}", r2.phrase());
    let copie0 = destination.join(cx_cle(0));
    let ancienne = std::fs::read(&copie0).unwrap();
    let ant = cx_version_anterieure(&f);
    std::fs::copy(&ant, cx_p(&f, 0)).unwrap();
    let neuf = condense_d_un_fichier(&ant).unwrap();
    f.db.lock()
        .execute("UPDATE cold_seal SET condense=?2, escrow_condense=NULL WHERE env_id='prod' AND day=?1 AND seq=0", params![CX_J, neuf.as_slice()])
        .unwrap();
    let cles = escrow_local::cles_deja_a_l_abri(&destination).0;
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &cles);
    assert!(plan.items.is_empty(), "le plan à clés seules n'émet pas la copie non confirmée");
    assert_eq!(plan.contenu.copies_non_confirmees, 1);
    assert_eq!(plan.contenu.aveux(), vec![CX_AVEU_UNE_NON_CONFIRMEE.to_string()]);
    let r3 = cx_escrow(&f, &destination);
    assert_eq!((r3.deja_a_l_abri, r3.a_copier, r3.copies, r3.recopies), (1, 1, 1, 1), "{}", r3.phrase());
    assert!(r3.phrase().contains("dont 1 recopie(s)"), "{}", r3.phrase());
    assert_eq!(std::fs::read(&copie0).unwrap(), std::fs::read(&ant).unwrap(), "la copie porte le contenu scellé");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&copie0, 0)).unwrap(), ancienne, "la copie d'avant est mise de côté, jamais supprimée");
    assert_eq!(cx_escrow_condense(&f, 0), Some(neuf.to_vec()), "la recopie est notée établie");
    let r4 = cx_escrow(&f, &destination);
    assert_eq!((r4.deja_a_l_abri, r4.a_copier), (2, 0), "la copie mise de côté n'est pas une clé : {}", r4.phrase());
    assert!(!r4.a_quelque_chose_a_dire(), "{}", r4.phrase());
}

/// (6b) UNE COPIE PRÉSENTE DU CONTENU SCELLÉ, jamais notée (faite ailleurs) : confirmée sur son condensé, notée, sans
/// recopie ni mise de côté.
#[test]
fn cx_copie_presente_du_contenu_scelle_confirmee_sans_recopie() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-confirmee");
    let destination = f.root.join("backups");
    for seq in [0, 1] {
        let cible = destination.join(cx_cle(seq));
        std::fs::create_dir_all(cible.parent().unwrap()).unwrap();
        std::fs::copy(cx_p(&f, seq), &cible).unwrap();
    }
    let r = cx_escrow(&f, &destination);
    assert_eq!((r.deja_a_l_abri, r.a_copier, r.copies, r.recopies), (2, 0, 0, 0), "{}", r.phrase());
    assert!(!r.a_quelque_chose_a_dire(), "{}", r.phrase());
    for s in cx_seals_valides(&f) {
        assert_eq!(cx_escrow_condense(&f, s.seq), s.condense.map(|c| c.to_vec()), "seq {} : notée établie", s.seq);
    }
    assert!(!chemin_mis_de_cote(&destination.join(cx_cle(0)), 0).exists(), "rien de mis de côté");
}

struct CxGestesQuiRefusentLaMiseDeCote;

impl escrow_local::GestesDeCopie for CxGestesQuiRefusentLaMiseDeCote {
    fn synchroniser_le_temporaire(&mut self, tmp: &Path) -> std::io::Result<()> {
        std::fs::OpenOptions::new().write(true).open(tmp)?.sync_all()
    }
    fn renommer(&mut self, de: &Path, vers: &Path) -> std::io::Result<()> {
        if vers.to_string_lossy().contains(SUFFIXE_MIS_DE_COTE) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "mise de côté refusée par le témoin"));
        }
        std::fs::rename(de, vers)
    }
    fn synchroniser_le_repertoire(&mut self, dir: &Path) -> std::io::Result<()> {
        std::fs::File::open(dir)?.sync_all()
    }
}

/// (6c) LA COPIE D'UN AUTRE CONTENU NE PEUT PAS ÊTRE MISE DE CÔTÉ : rien n'est recopié, la copie d'avant reste, elle
/// est dite non confirmée et comptée en échec (sortie 1), jamais notée. L'autre fichier est copié normalement.
#[test]
fn cx_mise_de_cote_de_la_copie_refusee_dite_non_confirmee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-copie-non-mise-de-cote");
    let destination = f.root.join("backups");
    let copie0 = destination.join(cx_cle(0));
    std::fs::create_dir_all(copie0.parent().unwrap()).unwrap();
    std::fs::write(&copie0, b"autre contenu").unwrap();
    let r = {
        let c = f.db.lock();
        escrow_local::mettre_a_l_abri_avec(&c, &f.conf, n_now(), &f.cold, "default", &destination, &mut CxGestesQuiRefusentLaMiseDeCote)
    };
    assert_eq!(r.echecs.len(), 1, "{}", r.phrase());
    assert!(r.echecs[0].contains("non mise de côté"), "{:?}", r.echecs);
    assert_eq!(r.contenu.copies_non_confirmees, 1);
    assert!(r.phrase().contains(CX_AVEU_UNE_NON_CONFIRMEE), "{}", r.phrase());
    assert_eq!((r.copies, r.recopies), (1, 0), "{}", r.phrase());
    assert_eq!(std::fs::read(&copie0).unwrap(), b"autre contenu", "la copie d'avant reste en place");
    assert_eq!(cx_escrow_condense(&f, 0), None, "jamais notée établie");
    assert_eq!(r.code_de_sortie(), 1);
}

/// (6d) UN FICHIER LOCAL QUI N'EST PAS CELUI SCELLÉ n'est jamais copié : refus nommé, rien publié, aucun temporaire.
#[test]
fn cx_fichier_local_different_du_sceau_jamais_copie() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-local-different");
    let ant = cx_version_anterieure(&f);
    std::fs::copy(&ant, cx_p(&f, 0)).unwrap();
    let destination = f.root.join("backups");
    let r = cx_escrow(&f, &destination);
    assert_eq!(r.echecs.len(), 1, "{}", r.phrase());
    assert!(r.echecs[0].contains(escrow_local::CONTENU_LOCAL_DIFFERENT_DU_SCEAU), "{:?}", r.echecs);
    assert!(!destination.join(cx_cle(0)).exists(), "rien publié");
    let restes: Vec<String> = std::fs::read_dir(destination.join("cold/default/prod")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(restes, vec![format!("{}-0001.parquet", ymd_from_day(CX_J))], "aucun temporaire laissé");
    assert_eq!(cx_escrow_condense(&f, 0), None);
}

/// (6e) LA PREMIÈRE PASSE APRÈS LE CONDENSÉ, SUR DES JOURS ANCIENS (lignes sans condensé, copies présentes, même d'un
/// autre contenu) : rien n'est recopié ni rejugé, le compte des lignes sans condensé est dit.
#[test]
fn cx_premiere_passe_sur_jours_anciens_ne_recopie_rien() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cx-jours-anciens");
    let cold = root.join("cold");
    let destination = root.join("backups");
    let db = mkdb(&root);
    for day in [100, 101] {
        seal0_k(&db, "prod", day, 3, 1, 3);
        touch_cold_file(&cold, "prod", day, 0);
        let cible = destination.join(exp_key("prod", day, 0));
        std::fs::create_dir_all(cible.parent().unwrap()).unwrap();
        std::fs::write(&cible, b"copie ancienne, autre contenu").unwrap();
    }
    let r = { let c = db.lock(); escrow_local::mettre_a_l_abri_les_jours_froids(&c, &cbp_conf(), CBP_N, &cold, "default", &destination) };
    assert_eq!((r.deja_a_l_abri, r.a_copier, r.copies, r.recopies), (2, 0, 0, 0), "{}", r.phrase());
    assert_eq!(
        r.phrase(),
        "2 jour(s) froid(s) déjà à l'abri, 0 à copier, 0 copié(s) (0 octets), 2 jour-file(s) scellé(s) sans condensé : lu(s) comme avant, \
         lié(s) au sceau par l'identité seule (scellé(s) avant le condensé du contenu)"
    );
    for day in [100, 101] {
        assert_eq!(std::fs::read(destination.join(exp_key("prod", day, 0))).unwrap(), b"copie ancienne, autre contenu", "jamais recopiée");
    }
}

/// (6f) LA CONFIRMATION NON ÉCRITE (un déclencheur refuse la mise à jour de `escrow_condense`) : les copies vérifiées
/// sont faites, la confirmation non écrite est comptée et dite, jamais tenue pour établie ; au cycle suivant les
/// copies sont rejugées sur leur condensé, sans recopie. Contrôle : le déclencheur retiré, elles sont notées et le
/// cycle d'après n'a rien à dire.
#[test]
fn cx_confirmation_non_ecrite_dite_et_rejugee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-confirmation-non-ecrite");
    f.db.lock()
        .execute_batch("CREATE TEMP TRIGGER cx_pas_de_note BEFORE UPDATE OF escrow_condense ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'note refusée'); END;")
        .unwrap();
    let destination = f.root.join("backups");
    let r = cx_escrow(&f, &destination);
    assert_eq!((r.copies, r.confirmations_non_ecrites), (2, 2), "{}", r.phrase());
    assert!(
        r.phrase().contains("2 copie(s) vérifiée(s) dont la confirmation n'a pas pu être écrite dans l'index cold_seal — rejugée(s) au cycle suivant"),
        "{}",
        r.phrase()
    );
    assert_eq!(cx_escrow_condense(&f, 0), None, "jamais tenue pour établie");
    let r2 = cx_escrow(&f, &destination);
    assert_eq!((r2.deja_a_l_abri, r2.a_copier, r2.copies, r2.confirmations_non_ecrites), (2, 0, 0, 2), "{}", r2.phrase());
    assert!(r2.a_quelque_chose_a_dire());
    f.db.lock().execute_batch("DROP TRIGGER temp.cx_pas_de_note").unwrap();
    let r3 = cx_escrow(&f, &destination);
    assert_eq!((r3.deja_a_l_abri, r3.a_copier, r3.copies), (2, 0, 0), "{}", r3.phrase());
    assert!(!r3.a_quelque_chose_a_dire(), "{}", r3.phrase());
    assert!(cx_escrow_condense(&f, 0).is_some(), "contrôle : notée une fois le déclencheur retiré");
    let r4 = cx_escrow(&f, &destination);
    assert!(!r4.a_quelque_chose_a_dire(), "{}", r4.phrase());
}

// ---- (D) LA FIN DE LA PHASE D'ÉCRITURE ---------------------------------------------------------------------------

/// (7) TRANSACTION ÉTRANGÈRE PENDANTE SUR L'ÉCRIVAIN PARTAGÉ : la fin de phase ne s'ouvre pas, rend `Err` avec sa
/// cause, n'annule rien (l'écriture étrangère se valide ensuite), et le refus est compté sous le journal `cold`.
#[test]
fn cx_fin_de_phase_transaction_etrangere_rien_annule_compte() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-fin-etrangere");
    const REFUS: &str = "begin refusé cold transaction_etrangere";
    f.db.lock().execute_batch("CREATE TABLE cx_marque(x INTEGER); BEGIN IMMEDIATE; INSERT INTO cx_marque VALUES(1);").unwrap();
    let avant = crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), REFUS);
    let refus = cx_fin_de_phase_seule(&f).expect_err("fin de phase non ouverte");
    assert!(refus.contains("fin de Phase 1 non ouverte") && refus.contains("rien n'est écrit ni annulé"), "{refus}");
    assert_eq!(crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), REFUS) - avant, 1, "le refus est compté");
    assert!(!f.db.lock().is_autocommit(), "la transaction étrangère est toujours pendante");
    f.db.lock().execute_batch("COMMIT").unwrap();
    let marque: i64 = Connection::open(&f.dbp).unwrap().query_row("SELECT COUNT(*) FROM cx_marque", [], |r| r.get(0)).unwrap();
    assert_eq!(marque, 1, "l'écriture étrangère n'a pas été annulée");
}

/// (7b) VERROU D'ÉCRITURE TENU AILLEURS, sans attente : la fin de phase ne s'ouvre pas, rend `Err`, l'écrivain reste en
/// autocommit, le refus est compté. Contrôle : verrou rendu, elle aboutit.
#[test]
fn cx_fin_de_phase_verrou_tenu_ailleurs_compte() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-fin-verrou");
    const REFUS: &str = "begin refusé cold verrou";
    let autre = Connection::open(&f.dbp).unwrap();
    autre.execute_batch("BEGIN IMMEDIATE").unwrap();
    f.db.lock().busy_handler(None).unwrap();
    let avant = crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), REFUS);
    let refus = cx_fin_de_phase_seule(&f).expect_err("verrou tenu ailleurs");
    assert!(refus.contains("fin de Phase 1 non ouverte"), "{refus}");
    assert_eq!(crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), REFUS) - avant, 1, "le refus est compté");
    assert!(f.db.lock().is_autocommit());
    autre.execute_batch("ROLLBACK").unwrap();
    cx_fin_de_phase_seule(&f).expect("contrôle : verrou rendu");
}

/// (8) ÉCHEC APRÈS L'OUVERTURE (le marqueur de fin refusé par un déclencheur) : `Err` avec la cause, retour à
/// l'autocommit, aucun marqueur posé ; les lignes des fichiers publiés, validées avant, restent.
#[test]
fn cx_fin_de_phase_echec_apres_ouverture_rend_l_autocommit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-fin-echec");
    f.db.lock()
        .execute_batch("CREATE TEMP TRIGGER cx_fin BEFORE UPDATE OF last_file ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'marqueur de fin refusé'); END;")
        .unwrap();
    let refus = cx_ecrire(&f).expect_err("fin de phase refusée");
    assert!(refus.contains("marqueur de fin refusé"), "{refus}");
    assert!(f.db.lock().is_autocommit(), "retour à l'autocommit");
    let seals = cx_seals_valides(&f);
    assert_eq!(seals.len(), 2, "les publications validées restent");
    assert!(seals.iter().all(|s| !s.last_file), "aucun marqueur de fin");
}

/// (8b) LE `ROLLBACK` REFUSÉ (autorisateur) après un échec dans la fin de phase : dit, et la transaction est bien
/// restée ouverte (contrôle).
#[test]
fn cx_rollback_refuse_dit() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-rollback-refuse");
    let dit = format!("rollback refusé cold {CX_FIN_DE_PHASE}");
    f.db.lock()
        .execute_batch("CREATE TEMP TRIGGER cx_fin BEFORE UPDATE OF last_file ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'marqueur de fin refusé'); END;")
        .unwrap();
    let avant = crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), &dit);
    f.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Transaction { operation: TransactionOperation::Rollback } => Authorization::Deny,
        _ => Authorization::Allow,
    }));
    let r = cx_ecrire(&f);
    let ouverte = !f.db.lock().is_autocommit();
    f.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    f.db.lock().execute_batch("ROLLBACK").unwrap();
    assert!(r.is_err());
    assert!(ouverte, "contrôle : le ROLLBACK a bien été refusé");
    assert_eq!(crate::comptes_de_transaction::compte_des_temoins(&f.db.lock(), &dit) - avant, 1, "le ROLLBACK refusé est dit");
}

/// (9) UNE PANIQUE DANS LA PUBLICATION (crochet entre le renommage et la ligne) : la transaction de la publication
/// est annulée pendant le déroulement, l'écrivain partagé revient en autocommit, aucune ligne. La reprise met de côté
/// le fichier renommé sans ligne (vu au crochet de la mise de côté) et publie ; ce fichier porte le clair du jour-file
/// qu'elle scelle, et la passe de dédoublonnage le retire ensuite, compté.
#[test]
fn cx_panique_dans_la_publication_rend_l_autocommit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-panique");
    super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU
        .with(|h| *h.borrow_mut() = Some(Box::new(|_p: &Path| panic!("panique du témoin dans la publication"))));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cx_ecrire(&f)));
    super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| *h.borrow_mut() = None);
    assert!(r.is_err(), "contrôle : la publication a paniqué");
    assert!(f.db.lock().is_autocommit(), "la transaction de la publication est annulée par la panique");
    assert!(cx_seals_valides(&f).is_empty(), "aucune ligne");
    let mis_de_cote: std::rc::Rc<std::cell::RefCell<Vec<PathBuf>>> = Default::default();
    {
        let mis_de_cote = mis_de_cote.clone();
        super::super::writer::crochet_de_mise_de_cote::AVANT_LE_RENOMMAGE
            .with(|h| *h.borrow_mut() = Some(Box::new(move |cote: &Path| mis_de_cote.borrow_mut().push(cote.to_path_buf()))));
    }
    let r = cx_ecrire(&f);
    super::super::writer::crochet_de_mise_de_cote::AVANT_LE_RENOMMAGE.with(|h| *h.borrow_mut() = None);
    r.expect("reprise");
    assert_eq!(cx_seals_valides(&f).iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0, 1]);
    assert_eq!(*mis_de_cote.borrow(), vec![chemin_mis_de_cote(&cx_p(&f, 0), 0)], "le fichier renommé sans ligne est mis de côté à la reprise");
    assert!(!chemin_mis_de_cote(&cx_p(&f, 0), 0).exists(), "même clair que le jour-file scellé : retiré par la passe");
    let plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!((plan.contenu.mis_de_cote, plan.contenu.doublons_retires), (0, 1));
}

// ---- (E) MONTÉE DE VERSION, REPRISE, CONCURRENCE, DURABILITÉ, EXÉCUTANT EXTERNE -----------------------------------

/// Les octets d'un condensé en hexadécimal, comme un exécutant externe les donne.
fn cx_hex(c: &[u8]) -> String {
    c.iter().map(|b| format!("{b:02x}")).collect()
}

/// (8) MONTÉE DE VERSION : une table `cold_seal` créée par un binaire d'avant (avec `dim_stats`, sans les condensés),
/// puis le vieillissement de ce binaire : la table est étendue des deux colonnes, le jour vieillit, chaque ligne porte
/// le condensé de son fichier, et l'escrow note ses copies établies.
#[test]
fn cx_montee_de_version_la_table_d_avant_est_etendue_et_le_jour_vieillit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour_avec("cx-montee", true);
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "le jour vieillit sur une table d'avant le condensé");
    let seals = cx_seals_valides(&f);
    assert_eq!(seals.len(), 2);
    for s in &seals {
        assert_eq!(s.condense, Some(condense_d_un_fichier(&cx_p(&f, s.seq)).unwrap()), "seq {} : condensé du fichier publié", s.seq);
    }
    let destination = f.root.join("backups");
    let r = cx_escrow(&f, &destination);
    assert_eq!((r.copies, r.confirmations_non_ecrites), (2, 0), "{}", r.phrase());
    for s in &seals {
        assert_eq!(cx_escrow_condense(&f, s.seq), s.condense.map(|c| c.to_vec()), "seq {} : copie notée établie sur une table montée de version", s.seq);
    }
}

/// Des gestes de copie qui, au premier temporaire synchronisé, font rescellér `seq 0` par une autre connexion
/// (condensé changé) : entre le plan et la note.
struct CxRescelleEnCours {
    dbp: String,
    fait: bool,
}

impl escrow_local::GestesDeCopie for CxRescelleEnCours {
    fn synchroniser_le_temporaire(&mut self, tmp: &Path) -> std::io::Result<()> {
        if !self.fait {
            self.fait = true;
            Connection::open(&self.dbp)
                .unwrap()
                .execute("UPDATE cold_seal SET condense=?2, escrow_condense=NULL WHERE env_id='prod' AND day=?1 AND seq=0", params![CX_J, [5u8; 32].as_slice()])
                .unwrap();
        }
        std::fs::OpenOptions::new().write(true).open(tmp)?.sync_all()
    }
    fn renommer(&mut self, de: &Path, vers: &Path) -> std::io::Result<()> {
        std::fs::rename(de, vers)
    }
    fn synchroniser_le_repertoire(&mut self, dir: &Path) -> std::io::Result<()> {
        std::fs::File::open(dir)?.sync_all()
    }
}

/// (10) RESCELLEMENT CONCURRENT ENTRE LE PLAN ET LA NOTE : la copie (du contenu planifié) est faite, la ligne neuve
/// n'est pas notée établie, et la note qui ne touche aucune ligne est comptée et dite. L'autre fichier est noté.
#[test]
fn cx_rescellement_concurrent_la_ligne_neuve_n_est_pas_notee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-rescelle-concurrent");
    let destination = f.root.join("backups");
    let mut gestes = CxRescelleEnCours { dbp: f.dbp.clone(), fait: false };
    let r = {
        let c = f.db.lock();
        escrow_local::mettre_a_l_abri_avec(&c, &f.conf, n_now(), &f.cold, "default", &destination, &mut gestes)
    };
    assert!(gestes.fait, "contrôle : rescellé pendant la copie");
    assert_eq!((r.copies, r.confirmations_non_ecrites), (2, 1), "{}", r.phrase());
    assert_eq!(cx_escrow_condense(&f, 0), None, "la ligne rescellée n'est pas notée établie");
    assert!(cx_escrow_condense(&f, 1).is_some(), "contrôle : l'autre copie est notée");
    assert!(r.phrase().contains("1 copie(s) vérifiée(s) dont la confirmation n'a pas pu être écrite"), "{}", r.phrase());
}

struct CxRepertoireNonSynchronise;

impl escrow_local::GestesDeCopie for CxRepertoireNonSynchronise {
    fn synchroniser_le_temporaire(&mut self, tmp: &Path) -> std::io::Result<()> {
        std::fs::OpenOptions::new().write(true).open(tmp)?.sync_all()
    }
    fn renommer(&mut self, de: &Path, vers: &Path) -> std::io::Result<()> {
        std::fs::rename(de, vers)
    }
    fn synchroniser_le_repertoire(&mut self, _dir: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other("répertoire non synchronisé par le témoin"))
    }
}

/// (11) DURABILITÉ NON ÉTABLIE : les copies sont publiées, comptées en échec, jamais notées établies ; le cycle suivant
/// les rejuge sur leur condensé et les note, sans recopie.
#[test]
fn cx_copie_sans_durabilite_jamais_notee_puis_rejugee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-durabilite");
    let destination = f.root.join("backups");
    let r = {
        let c = f.db.lock();
        escrow_local::mettre_a_l_abri_avec(&c, &f.conf, n_now(), &f.cold, "default", &destination, &mut CxRepertoireNonSynchronise)
    };
    assert_eq!((r.copies, r.echecs.len(), r.confirmations_non_ecrites), (2, 2, 0), "{}", r.phrase());
    assert_eq!((cx_escrow_condense(&f, 0), cx_escrow_condense(&f, 1)), (None, None), "durabilité non établie : jamais notée");
    let r2 = cx_escrow(&f, &destination);
    assert_eq!((r2.deja_a_l_abri, r2.a_copier, r2.copies), (2, 0, 0), "{}", r2.phrase());
    assert!(cx_escrow_condense(&f, 0).is_some() && cx_escrow_condense(&f, 1).is_some(), "rejugées au cycle suivant, notées");
}

/// (12) TABLE `cold_seal` ABSENTE : un fichier mis de côté sous la racine froide est compté et dit, à côté du fichier de
/// jour sans ligne.
#[test]
fn cx_table_absente_les_fichiers_mis_de_cote_sont_comptes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cx-table-absente-mis-de-cote");
    let cold = root.join("cold");
    let sans_table = Connection::open_in_memory().unwrap();
    let p = file_path(&cold, "prod", CX_J, 0);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, b"x").unwrap();
    std::fs::write(chemin_mis_de_cote(&p, 0), b"y").unwrap();
    let plan = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!((plan.contenu.mis_de_cote, plan.ecarts.fichiers_sans_sceau), (1, 1));
    assert_eq!(plan.contenu.aveux(), vec![CX_AVEU_UN_MIS_DE_COTE.to_string()]);
    assert_eq!(plan.code_de_sortie(), 0);
}

/// (13) LA RECOPIE NE PUBLIE RIEN (le fichier local n'est pas non plus celui scellé) : la copie d'avant, mise de côté
/// pour la recopie, revient sous sa clé ; elle est comptée non confirmée et dite ; rien n'est laissé sous un nom de
/// mise de côté. L'autre fichier est copié.
#[test]
fn cx_recopie_refusee_la_copie_d_avant_revient_sous_sa_cle() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-recopie-refusee");
    let destination = f.root.join("backups");
    let copie0 = destination.join(cx_cle(0));
    std::fs::create_dir_all(copie0.parent().unwrap()).unwrap();
    std::fs::write(&copie0, b"autre contenu distant").unwrap();
    std::fs::write(cx_p(&f, 0), b"autre contenu local").unwrap();
    let r = cx_escrow(&f, &destination);
    assert_eq!(std::fs::read(&copie0).unwrap(), b"autre contenu distant", "la copie d'avant est sous sa clé : {}", r.phrase());
    assert!(!chemin_mis_de_cote(&copie0, 0).exists(), "rien laissé sous un nom de mise de côté");
    assert_eq!((r.contenu.copies_non_confirmees, r.recopies, r.copies), (1, 0, 1), "{}", r.phrase());
    assert_eq!(r.echecs.len(), 1, "{}", r.phrase());
    assert!(r.echecs[0].contains(escrow_local::CONTENU_LOCAL_DIFFERENT_DU_SCEAU), "{:?}", r.echecs);
    assert!(r.phrase().contains(CX_AVEU_UNE_NON_CONFIRMEE), "{}", r.phrase());
    assert_eq!(cx_escrow_condense(&f, 0), None);
}

/// (2b) UNE LIGNE REFUSÉE DE FAÇON PERSISTANTE après le renommage de publication : chaque passage défait la publication
/// sur le disque — rien ne s'accumule sous un nom de mise de côté, le fichier sans ligne revient au nom final, aucune
/// ligne, autocommit. Contrôle : le refus levé, la publication aboutit et met de côté ce fichier une fois.
#[test]
fn cx_ligne_refusee_la_publication_est_defaite_rien_ne_s_accumule() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cx-ligne-refusee");
    let p0 = cx_p(&f, 0);
    std::fs::write(&p0, b"fichier sans ligne au nom final").unwrap();
    f.db.lock()
        .execute_batch("CREATE TEMP TRIGGER cx_refus BEFORE INSERT ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'ligne refusée'); END;")
        .unwrap();
    let mis_de_cote = |f: &Cx| {
        std::fs::read_dir(day_dir(&f.cold, "prod")).unwrap().filter(|e| est_un_nom_mis_de_cote(&e.as_ref().unwrap().file_name().to_string_lossy())).count()
    };
    for passage in 0..4 {
        let refus = cx_ecrire(&f).expect_err("ligne refusée");
        assert!(refus.contains("publication défaite sur le disque, le fichier mis de côté revenu au nom final"), "passage {passage} : {refus}");
        assert_eq!(mis_de_cote(&f), 0, "passage {passage} : rien ne s'accumule");
        assert_eq!(std::fs::read(&p0).unwrap(), b"fichier sans ligne au nom final", "passage {passage} : le fichier sans ligne revient au nom final");
        assert!(cx_seals_valides(&f).is_empty(), "passage {passage} : aucune ligne");
        assert!(f.db.lock().is_autocommit(), "passage {passage} : autocommit");
    }
    f.db.lock().execute_batch("DROP TRIGGER temp.cx_refus").unwrap();
    cx_ecrire(&f).expect("contrôle : la publication aboutit");
    assert_eq!(mis_de_cote(&f), 1, "contrôle : mis de côté une fois");
    assert_eq!(std::fs::read(chemin_mis_de_cote(&p0, 0)).unwrap(), b"fichier sans ligne au nom final");
    assert_eq!(cx_seals_valides(&f).len(), 2);
}

/// (14) L'EXÉCUTANT EXTERNE ÉTABLIT UNE COPIE PAR LE CONDENSÉ DE L'OBJET. Lecture de l'entrée : clé seule (forme
/// d'avant), clé + SHA-256 (casse indifférente), second champ illisible (clé présente, compté), lignes vides ignorées.
/// Plan : la copie dont le condensé donné égale celui du sceau n'est plus non confirmée ; un autre condensé, ou aucun,
/// la laisse non confirmée. La sous-commande lit l'entrée par cette fonction, établit avant de dire le contenu, et
/// nomme le geste quand il reste des copies non confirmées (témoin de texte, `main.rs` inclus).
#[test]
fn cx_executant_externe_etablit_une_copie_par_le_condense_de_l_objet() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cx-executant-externe");
    let s = cx_seals_valides(&f);
    let lu = super::super::backup::lire_les_cles_distantes(vec![
        format!("{}\t{}", cx_cle(0), cx_hex(&s[0].condense.unwrap()).to_uppercase()),
        format!(" {} \t{}", cx_cle(1), cx_hex(&[0u8; 32])),
        "   ".to_string(),
        format!("{}\tpas-un-condense", exp_key("prod", CX_J - 1, 0)),
        exp_key("prod", CX_J - 2, 0),
    ]);
    assert_eq!(lu.cles, [cx_cle(0), cx_cle(1), exp_key("prod", CX_J - 1, 0), exp_key("prod", CX_J - 2, 0)].into_iter().collect::<HashSet<_>>());
    assert_eq!((lu.condenses.len(), lu.condenses_illisibles), (2, 1));
    assert_eq!(lu.condenses.get(&cx_cle(0)), s[0].condense.as_ref());
    let mut plan = cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &lu.cles);
    assert_eq!((plan.items.len(), plan.contenu.copies_non_confirmees), (0, 2), "contrôle : clés seules, deux non confirmées");
    assert_eq!(plan.confirmer_par_les_condenses_distants(&lu.condenses), 1);
    assert_eq!(plan.contenu.copies_non_confirmees, 1, "l'autre condensé reste non confirmé");
    assert_eq!(plan.a_confirmer.iter().map(|i| i.key.clone()).collect::<Vec<_>>(), vec![cx_cle(1)]);
    assert_eq!(plan.contenu.aveux(), vec![CX_AVEU_UNE_NON_CONFIRMEE.to_string()]);
    let main = include_str!("../../main.rs");
    let lit = main.find("let distantes = cold_store::lire_les_cles_distantes(").expect("l'entrée est lue par lire_les_cles_distantes");
    let etablit = main.find("let etablies = plan.confirmer_par_les_condenses_distants(&distantes.condenses);").expect("la sous-commande établit");
    let dit = main.find("        for aveu in plan.contenu.aveux() {\n            eprintln!(\"[cold-backup-plan] {aveu}\");\n        }\n        if plan.contenu.copies_non_confirmees > 0 {\n            eprintln!(\"[cold-backup-plan] {}\", cold_store::MOYEN_D_ETABLIR_UNE_COPIE);\n        }").expect("le geste est nommé après le contenu");
    assert!(lit < etablit && etablit < dit, "lire, établir, puis dire");
}
