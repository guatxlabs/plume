// `P10.34-t` — CE QUI ÉTABLIT QU'UN JOUR FROID REMIS EN PLACE EST CELUI QUE CE DÉMON A SCELLÉ.
//
// Les jours froids ne passent pas par l'archive signée de la base chaude : ils sont copiés tels quels vers la
// destination de sauvegarde. Ce qui les authentifie à la lecture, c'est (a) le déchiffrement sous la clé dérivée de
// celle du tenant (un fichier fabriqué sans elle, ou celui d'un autre tenant, ne se déchiffre pas), (b) la liaison
// d'identité (environnement, jour, séquence) stampée dans le pied du fichier, À L'INTÉRIEUR du flux chiffré, que
// chaque lecture compare à la ligne `cold_seal` qui la désigne, et (c) cette ligne elle-même : un fichier n'est lu
// que sous une ligne, jamais parce qu'il est présent sur le disque.
//
// LES TÉMOINS passent par la voie de requête réelle, les quatre voies froides (`cold_union_query`,
// `cold_vectorized_try`, `cold_keyset_page`, `cold_vectorized_merge_try`), sur un jour dont un fichier a été
// remplacé APRÈS le scellement. Chaque voie refuse, la route range le refus au support (503 de la base illisible),
// et le fichier intact remis en place est relu (contrôle positif) : un refus n'est jamais une réponse servie sans le
// fichier. Puis le plan d'escrow, qui juxtapose l'index et le disque à chaque cycle de sauvegarde, compte et dit ce
// que le disque oppose à l'index (fichier présent sans ligne, ligne dont le fichier manque, relevé non fait).
//
// MUTANTS JOUÉS (sous une variable de mutation, retirés du source), chacun vu ROUGE seul :
//  CW3_K (la clé froide ne dérive plus de la clé du tenant) -> (1) et (3) ; CW3_E / CW3_D / CW3_S (la comparaison de
//  l'environnement / du jour / de la séquence liés retirée) -> (3b), (2), (2b) ; CW3_R1 / CW3_R2 (un fichier scellé
//  absent sauté par la sélection de l'oracle / du planificateur) -> (5) ; CW3_O (la sélection prend un fichier présent
//  sans ligne) -> (5b) ; sur le plan : relevé retiré de chaque branche (CW3_PA table absente, CW3_PB index lu), filtre
//  de répertoire, d'environnement, de fichier régulier, d'extension, de désignation retirés, relevé non fait non dit,
//  racine absente non tenue pour zéro, ligne sans fichier non comptée, comptée après le test « déjà à l'abri », phrase
//  et « quelque chose à dire » sans les écarts, boucle d'aveux de la sous-commande retirée ; CW3_B5 (relevé lancé
//  sur un index présent mais non lu) -> (6e) ; CW3_RN (la route du pré-agrégé froid déclinée) -> (5c) ; une ligne
//  expirée sans fichier comptée parmi les lignes à remettre -> (6f) ; le refus de lister un sous-répertoire avalé ->
//  (6g) ; renommage hors de la transaction du sceau, relecture sans verrou d'écriture, verrou pris sans relecture ->
//  (6h) ; verrou refusé tenu pour un compte -> (6i) ; transaction de publication non annulée après une écriture
//  refusée -> (6j) ; `COMMIT` de publication refusé tenu pour acquis -> (6k) ; plan qui prend le verrou d'écriture
//  sans fichier à confirmer -> (6l) ; annulation jouée aussi après un `BEGIN` refusé -> (6m).

use super::*;
use std::collections::HashSet;

const CW3_J: i64 = M - 10;
const CW3_J_AUTRE: i64 = M - 12;
const CW3_J_SANS_LIGNE: i64 = M - 11;
const CW3_NATURE_LECTURE_FROIDE: &str =
    "lecture du tier froid non faite (ouverture, horizon de lecture, hydratation ou décodage d'un fichier), hors du cœur d'exécution";
const CW3_CAUSE_IDENTITE: &str = "identité liée";
const CW3_AVEU_UN_SCEAU_SANS_FICHIER: &str = "1 jour-file(s) scellé(s) dans la rétention absent(s) du disque : une lecture froide qui le(s) couvre est refusée — à remettre depuis la destination de sauvegarde";
const CW3_AVEU_UN_FICHIER_SANS_SCEAU: &str = "1 fichier(s) froid(s) présent(s) sans ligne cold_seal lue : jamais lu(s) ni mis à l'abri — sans ligne, rien ne lie un fichier à ce que ce démon a scellé";
const CW3_AVEU_RELEVE: &str = "relevé de la racine froide NON fait : les fichiers froids sans ligne cold_seal ne sont pas comptés";

struct Cw3 {
    root: crate::tmp_possede::TmpPossede,
    db: Arc<Mutex<Connection>>,
    dbp: String,
    conf: HashMap<String, String>,
    b: i64,
    cold: PathBuf,
}

fn cw3_six(db: &Arc<Mutex<Connection>>, env: &str, day: i64) {
    for i in 0..6 {
        let mut r = rich_row(day * SECS_PER_DAY + 100 + i, i);
        r.row.env_id = Some(env.to_string());
        insert_event(db, &r);
    }
}

/// Trois jours vieillis chacun en DEUX fichiers de trois lignes (plafond 3) : `prod` aux jours `CW3_J` et
/// `CW3_J_AUTRE`, `prodb` au jour `CW3_J` (mêmes `ts`). La ligne récente reste chaude.
fn cw3_froid(tag: &str) -> Cw3 {
    let root = tmp_root(tag);
    let db = mkdb(&root);
    let dbp = dbp(&root);
    let mut conf = conf_union(HOT_WIN);
    conf.insert("PLUME_COLD_FILE_MAX_ROWS".to_string(), "3".to_string());
    cw3_six(&db, "prod", CW3_J);
    cw3_six(&db, "prod", CW3_J_AUTRE);
    cw3_six(&db, "prodb", CW3_J);
    insert_recent_tail_holder(&db);
    cold_age_run(&db, &dbp, &conf, n_now(), RET_DAYS);
    for (env, day) in [("prod", CW3_J), ("prod", CW3_J_AUTRE), ("prodb", CW3_J)] {
        assert_eq!(count_hot_day(&db, env, day), 0, "contrôle : {env}/{day} vieilli");
        let seqs: Vec<i64> = file_seals(&db.lock(), env, day).iter().map(|s| s.seq).collect();
        assert_eq!(seqs, vec![0, 1], "contrôle : {env}/{day} en deux fichiers scellés");
    }
    let b = union_boundary(&db, &conf);
    let cold = cold_root(&conf, &dbp);
    Cw3 { root, db, dbp, conf, b, cold }
}

fn cw3_froides(v: &Value) -> i64 {
    count_by_source(v).iter().filter(|(s, _)| s != "recent-tail").map(|(_, n)| n).sum()
}

/// Les quatre voies froides sur la fenêtre `[M-20, M]` : le nombre de lignes froides servies, ou le refus.
fn cw3_voies(f: &Cw3) -> [(&'static str, Result<i64, String>); 4] {
    let from = (M - 20) * SECS_PER_DAY;
    let to = M * SECS_PER_DAY;
    let sql = compile_ev("search | stats count by source", from, to, FieldMaskSet::new());
    let pipeline = "search | stats count by source";
    [
        ("union", union_query_oracle(&f.dbp, &f.conf, Some("prod"), from, to, f.b, &sql, None, 60_000, None, &[]).map(|(v, _, _)| cw3_froides(&v))),
        (
            "vectorisée",
            cold_vectorized_try(&f.dbp, &f.conf, Some("prod"), from, f.b - 1, f.b, pipeline, true, 60_000, &[])
                .map(|v| cw3_froides(&v.expect("contrôle : vectorisée routée"))),
        ),
        (
            "keyset",
            cold_keyset_page(&f.dbp, &f.conf, Some("prod"), from, f.b - 1, f.b, "search", true, None, 100, &[])
                .map(|p| p.expect("contrôle : keyset routée").1.len() as i64),
        ),
        (
            "fusion",
            cold_vectorized_merge_try(&f.dbp, &f.conf, Some("prod"), from, to, f.b, pipeline, true, 60_000, None, &[])
                .map(|v| cw3_froides(&v.expect("contrôle : fusion routée"))),
        ),
    ]
}

/// Chaque voie sert les douze lignes froides de `prod`.
fn cw3_toutes_servies(f: &Cw3, quand: &str) {
    for (voie, r) in cw3_voies(f) {
        assert_eq!(r, Ok(12), "{quand} : {voie} sert les douze lignes froides de `prod`");
    }
}

/// Chaque voie REFUSE (jamais une réponse servie sans le fichier), la route range le refus au support, et le texte
/// porte `cause` quand elle est donnée. Rend les textes.
fn cw3_toutes_refusent(f: &Cw3, cas: &str, cause: Option<&str>) {
    for (voie, r) in cw3_voies(f) {
        let e = match r {
            Ok(n) => panic!("{cas} : {voie} a servi {n} ligne(s) froide(s) au lieu de refuser"),
            Err(e) => e,
        };
        if let Some(c) = cause {
            assert!(e.contains(c), "{cas} : {voie} refuse pour la cause attendue « {c} » : {e}");
        }
        assert_eq!(
            crate::query_exec::en_classant_la_voie_froide(|| Err::<(), String>(e.clone())),
            Err(crate::query_exec::EchecDeRequete::Support { nature: CW3_NATURE_LECTURE_FROIDE.to_string(), texte: e }),
            "{cas} : {voie} rangée au support (503 de la base illisible)"
        );
    }
}

/// Remplace le fichier `(env, day, seq)` par `source`, joue `juger`, remet l'original et vérifie qu'il est relu.
fn cw3_remplacer_puis_remettre(f: &Cw3, cible: (&str, i64, i64), source: &Path, juger: impl FnOnce(&Cw3)) {
    let p = file_path(&f.cold, cible.0, cible.1, cible.2);
    let sauve = f.root.join("original-mis-de-cote.parquet");
    std::fs::copy(&p, &sauve).unwrap();
    std::fs::copy(source, &p).unwrap();
    juger(f);
    std::fs::copy(&sauve, &p).unwrap();
    cw3_toutes_servies(f, "l'original remis en place");
}

/// Les trois lignes du fichier `seq 0` du jour `CW3_J` de `prod` (mêmes `ts`, même contenu).
fn cw3_lignes_seq0() -> Vec<ColdRow> {
    (0..3).map(|i| rich_row(CW3_J * SECS_PER_DAY + 100 + i, i)).collect()
}

/// (1) UN FICHIER FABRIQUÉ SANS LA CLÉ DU TENANT — même identité liée, mêmes lignes, même compte, même fenêtre, sous
/// la clé dérivée d'un autre secret : chaque voie refuse. Contrôle : le fichier intact est lu, avant et après.
#[test]
fn cw3_fichier_fabrique_sans_la_cle_du_tenant_refuse() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-sans-cle");
    cw3_toutes_servies(&f, "contrôle");
    let autre = f.root.join("autre-secret.db").to_string_lossy().into_owned();
    register_db_key(&autre, Some("un-autre-secret-que-celui-du-tenant-0000".to_string()));
    let pass_autre = cold_aead_passphrase(&f.conf, &autre).expect("passphrase d'un autre secret");
    unregister_db_key(&autre);
    let fabrique = f.root.join("fabrique.parquet");
    write_day_parquet(&fabrique, &cw3_lignes_seq0(), &pass_autre).unwrap();
    cw3_remplacer_puis_remettre(&f, ("prod", CW3_J, 0), &fabrique, |f| cw3_toutes_refusent(f, "fichier fabriqué sans la clé", None));
}

/// (2) LE FICHIER SCELLÉ D'UN AUTRE JOUR du même tenant (même compte) à la place de `seq 0` : refus, et c'est la
/// liaison d'identité qui le prononce.
#[test]
fn cw3_fichier_d_un_autre_jour_refuse_par_l_identite() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-autre-jour");
    cw3_toutes_servies(&f, "contrôle");
    let source = f.root.join("autre-jour.parquet");
    std::fs::copy(file_path(&f.cold, "prod", CW3_J_AUTRE, 0), &source).unwrap();
    cw3_remplacer_puis_remettre(&f, ("prod", CW3_J, 0), &source, |f| cw3_toutes_refusent(f, "fichier d'un autre jour", Some(CW3_CAUSE_IDENTITE)));
}

/// (2b) LE FICHIER D'UNE AUTRE SÉQUENCE du même jour (`seq 1`, même compte) à la place de `seq 0` : refus par la
/// liaison d'identité.
#[test]
fn cw3_fichier_d_une_autre_sequence_refuse_par_l_identite() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-autre-seq");
    cw3_toutes_servies(&f, "contrôle");
    let source = f.root.join("autre-seq.parquet");
    std::fs::copy(file_path(&f.cold, "prod", CW3_J, 1), &source).unwrap();
    cw3_remplacer_puis_remettre(&f, ("prod", CW3_J, 0), &source, |f| cw3_toutes_refusent(f, "fichier d'une autre séquence", Some(CW3_CAUSE_IDENTITE)));
}

/// (3) LE FICHIER DU MÊME JOUR D'UN AUTRE TENANT (sa propre clé, mêmes lignes, même identité liée, même fenêtre) :
/// chaque voie refuse.
#[test]
fn cw3_fichier_du_meme_jour_d_un_autre_tenant_refuse() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-autre-tenant");
    cw3_toutes_servies(&f, "contrôle");
    let racine_b = f.root.join("tenant-b");
    std::fs::create_dir_all(&racine_b).unwrap();
    let db_b = mkdb(&racine_b);
    let dbp_b = dbp(&racine_b);
    register_db_key(&dbp_b, Some("cle-du-tenant-b-distincte-bbbbbbbbbbbbbb".to_string()));
    cw3_six(&db_b, "prod", CW3_J);
    insert_recent_tail_holder(&db_b);
    cold_age_run(&db_b, &dbp_b, &f.conf, n_now(), RET_DAYS);
    let fichier_b = file_path(&cold_root(&f.conf, &dbp_b), "prod", CW3_J, 0);
    let pass_b = cold_aead_passphrase(&f.conf, &dbp_b).expect("passphrase du tenant B");
    unregister_db_key(&dbp_b);
    let fid = FileIdent { env_id: "prod", day: CW3_J, seq: 0, ts_min: CW3_J * SECS_PER_DAY + 100, ts_max: CW3_J * SECS_PER_DAY + 102 };
    assert!(verify_parquet_rows(&fichier_b, 3, Some(fid), &pass_b).is_ok(), "contrôle : le fichier de B se lit sous la clé de B");
    cw3_remplacer_puis_remettre(&f, ("prod", CW3_J, 0), &fichier_b, |f| cw3_toutes_refusent(f, "fichier d'un autre tenant", None));
}

/// (3b) LE FICHIER DU MÊME JOUR D'UN AUTRE ENVIRONNEMENT du même tenant (même clé, mêmes `ts`, même compte) : refus
/// par la liaison d'identité.
#[test]
fn cw3_fichier_d_un_autre_environnement_refuse_par_l_identite() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-autre-env");
    cw3_toutes_servies(&f, "contrôle");
    let source = f.root.join("autre-env.parquet");
    std::fs::copy(file_path(&f.cold, "prodb", CW3_J, 0), &source).unwrap();
    cw3_remplacer_puis_remettre(&f, ("prod", CW3_J, 0), &source, |f| cw3_toutes_refusent(f, "fichier d'un autre environnement", Some(CW3_CAUSE_IDENTITE)));
}

/// (5) UNE LIGNE `cold_seal` DONT LE FICHIER MANQUE (base chaude restaurée, arbre froid incomplet) : chaque voie
/// refuse, jamais les neuf lignes restantes servies comme la réponse.
#[test]
fn cw3_ligne_sans_fichier_refusee_jamais_servie_partielle() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-ligne-sans-fichier");
    cw3_toutes_servies(&f, "contrôle");
    let p = file_path(&f.cold, "prod", CW3_J, 0);
    let sauve = f.root.join("mis-de-cote.parquet");
    std::fs::rename(&p, &sauve).unwrap();
    cw3_toutes_refusent(&f, "ligne sans fichier", None);
    std::fs::rename(&sauve, &p).unwrap();
    cw3_toutes_servies(&f, "le fichier remis en place");
}

/// (5b) UN FICHIER PRÉSENT SANS LIGNE `cold_seal` (un jour de la fenêtre sans ligne, une séquence de plus d'un jour
/// scellé) n'est jamais déchiffré par aucune voie ; les fichiers désignés, eux, le sont.
#[test]
fn cw3_fichier_sans_ligne_jamais_dechiffre() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-fichier-sans-ligne");
    let original = file_path(&f.cold, "prod", CW3_J, 0);
    let sans_ligne = [file_path(&f.cold, "prod", CW3_J_SANS_LIGNE, 0), file_path(&f.cold, "prod", CW3_J, 2)];
    for p in &sans_ligne {
        std::fs::copy(&original, p).unwrap();
    }
    cw3_toutes_servies(&f, "fichiers sans ligne présents");
    for p in &sans_ligne {
        assert_eq!(dechiffrements_sous(p), 0, "{} : jamais déchiffré", p.display());
    }
    assert!(dechiffrements_sous(&original) > 0, "contrôle : le fichier désigné a été déchiffré");
}

/// (5c) UN AGRÉGAT SERVI PAR LE PRÉ-AGRÉGÉ FROID n'ouvre aucun fichier : tous les fichiers du jour `CW3_J` retirés,
/// la lecture des événements refuse (contrôle), mais la route du pré-agrégé (`cold_rollup`, tenu dans la base
/// chaude), celle que la route de requête essaie d'abord, rend les douze lignes froides de `prod`. C'est ce que dit
/// la reprise après sinistre : seule la lecture des événements du jour échoue.
#[test]
fn cw3_agregat_du_pre_agrege_repond_sans_le_fichier() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-pre-agrege");
    ensure_hot_rollups(&f.db);
    for seq in [0, 1] {
        std::fs::remove_file(file_path(&f.cold, "prod", CW3_J, seq)).unwrap();
    }
    let from = (M - 20) * SECS_PER_DAY;
    let to = M * SECS_PER_DAY;
    let sql = compile_ev("search | stats count by source", from, to, FieldMaskSet::new());
    assert!(
        union_query_oracle(&f.dbp, &f.conf, Some("prod"), from, to, f.b, &sql, None, 60_000, None, &[]).is_err(),
        "contrôle : la lecture des événements du jour sans fichier refuse"
    );
    let (cov, dim_cov) = {
        let c = f.db.lock();
        (RollupCoverage::of(&c), DimRollupCoverage::of(&c))
    };
    let rr = crate::try_cold_rollup_route("search | stats count by source", from, to, Some("prod"), f.b, cov, dim_cov)
        .expect("la route du pré-agrégé froid sert `stats count by source`");
    let v = crate::query_exec::run_query_ex(&f.dbp, &rr.sql, 60_000, None).expect("le pré-agrégé répond sans ouvrir de fichier");
    assert_eq!(cw3_froides(&v), 12, "les douze lignes froides de `prod`, comptées depuis le pré-agrégé");
}

fn cw3_cle(env: &str, day: i64, seq: i64) -> String {
    format!("cold/default/{env}/{}-{seq:04}.parquet", ymd_from_day(day))
}

fn cw3_plan(f: &Cw3, remote: &HashSet<String>) -> super::super::backup::PlanFroid {
    cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", remote)
}

/// (6) LE PLAN D'ESCROW DIT CE QUE LE DISQUE OPPOSE À L'INDEX. Contrôle : aucun écart. Une ligne dont le fichier
/// manque est comptée MÊME quand sa clé est déjà à l'abri ; un fichier de jour sans ligne est compté ; un temporaire
/// d'écriture, un répertoire au nom de fichier de jour, un fichier sous un répertoire au nom non conforme, une entrée
/// régulière à la racine ne le sont pas. Phrases entières ; le rendu de l'escrow les porte et a quelque chose à dire ;
/// la sortie reste 0.
#[test]
fn cw3_plan_compte_les_ecarts_entre_l_index_et_le_disque() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-plan");
    let aucun = cw3_plan(&f, &HashSet::new());
    assert_eq!(aucun.ecarts, super::super::backup::EcartsIndexDisque::default(), "contrôle : aucun écart");
    assert_eq!(aucun.items.len(), 6, "contrôle : six fichiers à copier");
    // Ce qui n'est pas un fichier de jour sans ligne.
    let p0 = file_path(&f.cold, "prod", CW3_J, 0);
    std::fs::write(p0.with_extension("parquet.tmp"), b"temporaire").unwrap();
    std::fs::create_dir_all(file_path(&f.cold, "prod", CW3_J_SANS_LIGNE, 5)).unwrap();
    std::fs::create_dir_all(f.cold.join("pas conforme")).unwrap();
    std::fs::write(f.cold.join("pas conforme").join("2024-01-01-0000.parquet"), b"x").unwrap();
    std::fs::write(f.cold.join("entree-reguliere"), b"x").unwrap();
    let neutre = cw3_plan(&f, &HashSet::new());
    assert_eq!(neutre.ecarts, super::super::backup::EcartsIndexDisque::default(), "ni temporaire, ni répertoire, ni nom non conforme, ni entrée de la racine");
    // Une ligne sans fichier, sa clé déjà à l'abri ; un fichier sans ligne.
    std::fs::rename(&p0, f.root.join("mis-de-cote.parquet")).unwrap();
    std::fs::write(file_path(&f.cold, "prod", CW3_J_SANS_LIGNE, 0), b"sans ligne").unwrap();
    let remote: HashSet<String> = [cw3_cle("prod", CW3_J, 0)].into_iter().collect();
    let plan = cw3_plan(&f, &remote);
    assert_eq!(
        plan.ecarts,
        super::super::backup::EcartsIndexDisque { fichiers_sans_sceau: 1, sceaux_sans_fichier: 1, releve_non_fait: None }
    );
    assert_eq!(plan.ecarts.aveux(), vec![CW3_AVEU_UN_SCEAU_SANS_FICHIER.to_string(), CW3_AVEU_UN_FICHIER_SANS_SCEAU.to_string()]);
    assert_eq!(plan.items.len(), 5, "le fichier sans ligne n'est jamais planifié, la ligne sans fichier non plus");
    assert!(!plan.items.iter().any(|i| i.key == cw3_cle("prod", CW3_J_SANS_LIGNE, 0)));
    assert_eq!(plan.code_de_sortie(), 0, "un écart n'est pas un index non lu");
    // L'escrow recopie les écarts dans son rendu et sa phrase.
    let destination = f.root.join("backups");
    let r = { let c = f.db.lock(); escrow_local::mettre_a_l_abri_les_jours_froids(&c, &f.conf, n_now(), &f.cold, "default", &destination) };
    assert_eq!(r.ecarts, plan.ecarts, "{}", r.phrase());
    assert_eq!(
        r.phrase(),
        format!("0 jour(s) froid(s) déjà à l'abri, 5 à copier, 5 copié(s) ({} octets), {CW3_AVEU_UN_SCEAU_SANS_FICHIER}, {CW3_AVEU_UN_FICHIER_SANS_SCEAU}", r.octets_copies)
    );
    assert_eq!(r.code_de_sortie(), 0);
    // « Quelque chose à dire » pour un écart seul.
    let seul = escrow_local::EscrowFroidRendu { ecarts: plan.ecarts.clone(), ..Default::default() };
    assert!(seul.a_quelque_chose_a_dire(), "un écart seul fait parler le journal");
    assert!(!escrow_local::EscrowFroidRendu::default().a_quelque_chose_a_dire(), "contrôle : rien à dire");
}

/// (6b) TABLE `cold_seal` ABSENTE (base restaurée d'avant le tier froid, arbre froid remis en place) : chaque fichier
/// de jour présent est un fichier sans ligne. Racine absente : zéro, sans aveu.
#[test]
fn cw3_plan_table_absente_fichiers_comptes_racine_absente_zero() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-table-absente");
    let cold = root.join("cold");
    let sans_table = Connection::open_in_memory().unwrap();
    let vide = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!(vide.ecarts, super::super::backup::EcartsIndexDisque::default(), "racine absente : rien à relever, rien à avouer");
    let p = file_path(&cold, "prod", CW3_J, 0);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, b"x").unwrap();
    let plan = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert!(plan.items.is_empty());
    assert_eq!(plan.ecarts.fichiers_sans_sceau, 1, "table absente : le fichier présent est compté");
    assert_eq!(plan.ecarts.aveux(), vec![CW3_AVEU_UN_FICHIER_SANS_SCEAU.to_string()]);
    assert_eq!(plan.code_de_sortie(), 0);
}

/// (6c) LA RACINE FROIDE N'EST PAS UN RÉPERTOIRE : le relevé n'est pas fait, c'est dit (nature d'E/S, jamais le
/// chemin), et la ligne dont le fichier ne peut exister est comptée.
#[test]
fn cw3_plan_releve_non_fait_dit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-releve");
    let cold = root.join("cold");
    std::fs::write(&cold, b"pas un repertoire").unwrap();
    let db = mkdb(&root);
    let ts = CW3_J * SECS_PER_DAY;
    seal_row(&db, "prod", CW3_J, 0, 1, 1, 1, ts, ts, i64::MIN, i64::MIN, 1, 1);
    let plan = cold_backup_plan(&db.lock(), &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    let nature = plan.ecarts.releve_non_fait.clone().expect("relevé non fait, dit");
    assert!(!nature.is_empty() && !nature.contains('/'), "la nature d'E/S, jamais un chemin : {nature}");
    assert_eq!(plan.ecarts.fichiers_sans_sceau, 0, "relevé non fait : rien de compté");
    assert_eq!(plan.ecarts.sceaux_sans_fichier, 1);
    assert_eq!(
        plan.ecarts.aveux(),
        vec![CW3_AVEU_UN_SCEAU_SANS_FICHIER.to_string(), format!("{CW3_AVEU_RELEVE} ({nature})")]
    );
}

/// (6e) INDEX PRÉSENT MAIS NON LU (table `cold_seal` d'un schéma inattendu) : le plan est vide, l'index non lu est
/// dit, et AUCUN fichier n'est annoncé « sans ligne » — rien n'a été lu, donc rien ne permet de dire qu'un fichier
/// n'est désigné par aucune ligne. Contrôle : le même fichier, sous une base sans table `cold_seal`, est compté.
#[test]
fn cw3_plan_index_non_lu_n_annonce_aucun_fichier_sans_ligne() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-index-non-lu");
    let cold = root.join("cold");
    let p = file_path(&cold, "prod", CW3_J, 0);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, b"x").unwrap();
    let sans_table = Connection::open_in_memory().unwrap();
    let controle = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!(controle.ecarts.fichiers_sans_sceau, 1, "contrôle : le fichier est relevable");
    let non_lu = Connection::open_in_memory().unwrap();
    non_lu
        .execute_batch("CREATE TABLE cold_seal(env_id TEXT NOT NULL, day INTEGER NOT NULL); INSERT INTO cold_seal VALUES('prod', 19000)")
        .unwrap();
    let plan = cold_backup_plan(&non_lu, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert!(plan.etat.index_non_lu.is_some(), "contrôle : l'index est non lu, et c'est dit");
    assert!(plan.items.is_empty());
    assert_eq!(plan.ecarts, super::super::backup::EcartsIndexDisque::default(), "index non lu : aucun fichier annoncé sans ligne");
    assert!(plan.ecarts.aveux().is_empty());
    assert_eq!(plan.code_de_sortie(), 1, "un index non lu fait sortir non nul");
    let destination = root.join("backups");
    let r = escrow_local::mettre_a_l_abri_les_jours_froids(&non_lu, &HashMap::new(), n_now(), &cold, "default", &destination);
    assert_eq!(r.ecarts, super::super::backup::EcartsIndexDisque::default(), "le rendu de l'escrow non plus : {}", r.phrase());
}

/// (6d) LA SOUS-COMMANDE `cold-backup-plan` dit les écarts sur sa sortie d'erreur, une ligne par fait, après les
/// aveux du plan. Témoin de TEXTE, comme `at2_cablage_des_appelants` : `main.rs` est inclus à la compilation (il ne
/// joue pas le binaire, un test d'intégration changerait les comptes de la CI). Épreuves : boucle retirée, placée
/// avant les aveux, doublée, chacune vue par le juge.
const CW3_BOUCLE_AVEUX: &str = "        for aveu in plan.etat.aveux() {\n            eprintln!(\"[cold-backup-plan] {aveu}\");\n        }";
const CW3_BOUCLE_ECARTS: &str = "        for aveu in plan.ecarts.aveux() {\n            eprintln!(\"[cold-backup-plan] {aveu}\");\n        }";

fn cw3_juger_la_sous_commande(main: &str) -> Vec<String> {
    let mut fautes = Vec::new();
    match (main.find(CW3_BOUCLE_AVEUX), main.find(CW3_BOUCLE_ECARTS)) {
        (None, _) => fautes.push("boucle des aveux du plan absente".to_string()),
        (_, None) => fautes.push("boucle des écarts absente".to_string()),
        (Some(a), Some(e)) if e < a => fautes.push("écarts dits avant les aveux du plan".to_string()),
        _ => {}
    }
    if main.matches(CW3_BOUCLE_ECARTS).count() > 1 {
        fautes.push("boucle des écarts doublée".to_string());
    }
    fautes
}

#[test]
fn cw3_sous_commande_dit_les_ecarts() {
    let main = include_str!("../../main.rs");
    assert_eq!(cw3_juger_la_sous_commande(main), Vec::<String>::new());
    let echange = main.replacen(CW3_BOUCLE_AVEUX, "\u{0}", 1).replacen(CW3_BOUCLE_ECARTS, CW3_BOUCLE_AVEUX, 1).replacen('\u{0}', CW3_BOUCLE_ECARTS, 1);
    let doublee = main.replacen(CW3_BOUCLE_ECARTS, &format!("{CW3_BOUCLE_ECARTS}\n{CW3_BOUCLE_ECARTS}"), 1);
    for (epreuve, texte) in [("retirée", main.replacen(CW3_BOUCLE_ECARTS, "", 1)), ("avant les aveux", echange), ("doublée", doublee)] {
        assert!(!cw3_juger_la_sous_commande(&texte).is_empty(), "épreuve non vue : boucle des écarts {epreuve}");
    }
}

const CW3_J_EXPIRE: i64 = M - 400;

/// (6f) UNE LIGNE `cold_seal` AU-DELÀ DE LA RÉTENTION, DONT LE FICHIER MANQUE, n'est pas un jour à remettre : le plan
/// l'écarte parmi les jours expirés, jamais parmi les lignes sans fichier. Contrôle : une ligne dans la rétention,
/// sans fichier, est comptée.
#[test]
fn cw3_plan_ligne_expiree_sans_fichier_jamais_comptee_a_remettre() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-expiree-sans-fichier");
    let cold = root.join("cold");
    let db = mkdb(&root);
    for day in [CW3_J_EXPIRE, CW3_J] {
        let ts = day * SECS_PER_DAY;
        seal_row(&db, "prod", day, 0, 1, 1, 1, ts, ts, i64::MIN, i64::MIN, 1, 1);
    }
    let plan = cold_backup_plan(&db.lock(), &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!(plan.etat.expires_ecartes, 1, "contrôle : la ligne du jour {CW3_J_EXPIRE} est au-delà de la rétention");
    assert!(plan.items.is_empty(), "aucun des deux fichiers n'existe : rien à copier");
    assert_eq!(
        plan.ecarts,
        super::super::backup::EcartsIndexDisque { fichiers_sans_sceau: 0, sceaux_sans_fichier: 1, releve_non_fait: None },
        "seule la ligne dans la rétention est un jour à remettre"
    );
    assert_eq!(plan.ecarts.aveux(), vec![CW3_AVEU_UN_SCEAU_SANS_FICHIER.to_string()]);
}

/// Un répertoire dont le chemin fait exactement `longueur` octets, sous `base`, bâti sans jamais passer au noyau un
/// chemin trop long : une chaîne de noms courts est créée (avec `sous/fichier` au fond), puis chaque maillon est
/// renommé, du plus profond au moins profond, vers un nom long. Rend le chemin long et les tailles des noms longs.
fn cw3_repertoire_de_longueur(base: &Path, longueur: usize, sous: &str, fichier: &str) -> (PathBuf, Vec<usize>) {
    let reste = longueur - base.as_os_str().len();
    let k = (reste - 2) / 201;
    let mut tailles = vec![200usize; k];
    tailles.push(reste - 201 * k - 1);
    let courts: Vec<String> = (0..tailles.len()).map(|i| i.to_string()).collect();
    let fond: PathBuf = courts.iter().fold(base.to_path_buf(), |p, c| p.join(c));
    std::fs::create_dir_all(fond.join(sous)).unwrap();
    std::fs::write(fond.join(sous).join(fichier), b"x").unwrap();
    for i in (0..tailles.len()).rev() {
        let parent: PathBuf = courts[..i].iter().fold(base.to_path_buf(), |p, c| p.join(c));
        std::fs::rename(parent.join(&courts[i]), parent.join("r".repeat(tailles[i]))).unwrap();
    }
    let long: PathBuf = tailles.iter().fold(base.to_path_buf(), |p, t| p.join("r".repeat(*t)));
    assert_eq!(long.as_os_str().len(), longueur, "contrôle : longueur du chemin bâti");
    (long, tailles)
}

/// Rend aux maillons leurs noms courts, du moins profond au plus profond (chaque renommage reste court).
fn cw3_defaire_la_longueur(base: &Path, tailles: &[usize]) {
    let mut parent = base.to_path_buf();
    for (i, t) in tailles.iter().enumerate() {
        std::fs::rename(parent.join("r".repeat(*t)), parent.join(i.to_string())).unwrap();
        parent.push(i.to_string());
    }
}

/// (6g) UN SOUS-RÉPERTOIRE D'ENVIRONNEMENT EXISTANT QU'ON NE PEUT PAS LISTER : le relevé est dit non fait, jamais un
/// compte partiel servi comme entier. Le sous-répertoire est rendu illisible par la longueur de son chemin, qui
/// dépasse d'un octet ce que le noyau accepte (`PATH_MAX`, octet nul compris) alors que la racine froide se liste :
/// le refus ne dépend ni des droits du fichier ni de l'identité qui joue. Contrôle : le même arbre, à une longueur
/// ordinaire, compte son fichier.
#[test]
fn cw3_plan_sous_repertoire_illisible_releve_non_fait() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-sous-repertoire");
    let env = "e".repeat(64);
    assert!(crate::processors::env_id_ok(&env), "contrôle : nom d'environnement conforme");
    let fichier = "2024-01-01-0000.parquet";
    let sans_table = Connection::open_in_memory().unwrap();
    let court = root.join("court");
    std::fs::create_dir_all(court.join(&env)).unwrap();
    std::fs::write(court.join(&env).join(fichier), b"x").unwrap();
    let controle = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &court, "default", &HashSet::new());
    assert_eq!(controle.ecarts.fichiers_sans_sceau, 1, "contrôle : à une longueur ordinaire, le fichier est compté");
    let base = root.join("long");
    let (cold, tailles) = cw3_repertoire_de_longueur(&base, libc::PATH_MAX as usize - 1 - env.len(), &env, fichier);
    assert!(std::fs::read_dir(&cold).is_ok(), "contrôle : la racine froide se liste");
    let entree = std::fs::read_dir(&cold).unwrap().next().expect("contrôle : la racine a une entrée").unwrap();
    assert!(entree.file_type().unwrap().is_dir(), "contrôle : l'entrée se dit répertoire sans être ouverte");
    assert!(std::fs::read_dir(entree.path()).is_err(), "contrôle : le sous-répertoire ne se liste pas");
    let plan = cold_backup_plan(&sans_table, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    let nature = plan.ecarts.releve_non_fait.clone().expect("sous-répertoire illisible : relevé non fait, dit");
    assert!(!nature.is_empty() && !nature.contains('/'), "la nature d'E/S, jamais un chemin : {nature}");
    assert_eq!(plan.ecarts.fichiers_sans_sceau, 0, "relevé non fait : rien de compté");
    assert_eq!(plan.ecarts.aveux(), vec![format!("{CW3_AVEU_RELEVE} ({nature})")]);
    cw3_defaire_la_longueur(&base, &tailles);
}

#[derive(Debug, PartialEq)]
enum Cw3Etape {
    AuSeuil,
    Fini,
}

static CW3_SEUIL: std::sync::Mutex<Option<std::sync::mpsc::Sender<Cw3Etape>>> = std::sync::Mutex::new(None);

/// Gestionnaire d'attente du plan : au premier refus du verrou d'écriture, dit « au seuil », puis réessaie sans
/// attendre (aucune horloge) jusqu'à ce que l'écrivain rende le verrou.
fn cw3_signale_le_seuil(essais: i32) -> bool {
    if essais == 0 {
        if let Some(tx) = CW3_SEUIL.lock().unwrap().as_ref() {
            let _ = tx.send(Cw3Etape::AuSeuil);
        }
    }
    true
}

fn cw3_reessayer(_essais: i32) -> bool {
    true
}

type Cw3Observe = (bool, usize, Cw3Etape, std::thread::JoinHandle<super::super::backup::EcartsIndexDisque>);

/// (6h) UN FICHIER EN COURS DE PUBLICATION n'est jamais annoncé « présent sans ligne ». Le plan est joué par la voie
/// réelle du vieillissement, à l'instant exact où le premier fichier est renommé et sa ligne `cold_seal` pas encore
/// écrite (crochet de l'écrivain), sur une connexion à part comme celle du planificateur de sauvegarde. Entrelacement
/// déterministe : le crochet attend que le plan ait FINI ou soit AU SEUIL du verrou d'écriture, puis rend la main à
/// l'écrivain. Attendu : le plan attend la fin de la publication, puis ne compte rien.
#[test]
fn cw3_fichier_en_cours_de_publication_jamais_annonce_sans_ligne() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-publication");
    let db = mkdb(&root);
    let dbp = dbp(&root);
    {
        let c = db.lock();
        let mode: String = c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal", "contrôle : journal WAL, comme en production");
        c.busy_handler(Some(cw3_reessayer)).unwrap();
    }
    let mut conf = conf_union(HOT_WIN);
    conf.insert("PLUME_COLD_FILE_MAX_ROWS".to_string(), "3".to_string());
    cw3_six(&db, "prod", CW3_J);
    insert_recent_tail_holder(&db);
    let cold = cold_root(&conf, &dbp);
    let (tx, rx) = std::sync::mpsc::channel::<Cw3Etape>();
    *CW3_SEUIL.lock().unwrap() = Some(tx.clone());
    let observe: std::rc::Rc<std::cell::RefCell<Option<Cw3Observe>>> = std::rc::Rc::new(std::cell::RefCell::new(None));
    {
        let observe = observe.clone();
        let (dbp, conf, cold) = (dbp.clone(), conf.clone(), cold.clone());
        let crochet = move |publie: &Path| {
            if observe.borrow().is_some() {
                return;
            }
            let present = publie.exists();
            let lignes = file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).len();
            let plan_c = Connection::open(&dbp).unwrap();
            plan_c.busy_handler(Some(cw3_signale_le_seuil)).unwrap();
            let (conf, cold, fini) = (conf.clone(), cold.clone(), tx.clone());
            let plan = std::thread::spawn(move || {
                let ecarts = cold_backup_plan(&plan_c, &conf, n_now(), &cold, "default", &HashSet::new()).ecarts;
                let _ = fini.send(Cw3Etape::Fini);
                ecarts
            });
            let premiere = rx.recv().unwrap();
            *observe.borrow_mut() = Some((present, lignes, premiere, plan));
        };
        super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| *h.borrow_mut() = Some(Box::new(crochet)));
    }
    cold_age_run(&db, &dbp, &conf, n_now(), RET_DAYS);
    super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| *h.borrow_mut() = None);
    *CW3_SEUIL.lock().unwrap() = None;
    let (present, lignes, premiere, plan) = observe.borrow_mut().take().expect("contrôle : le crochet de publication a été appelé");
    let ecarts = plan.join().unwrap();
    assert!(present, "contrôle : le fichier est publié sur le disque");
    assert_eq!(lignes, 0, "contrôle : sa ligne cold_seal n'est pas encore écrite");
    assert_eq!(ecarts, super::super::backup::EcartsIndexDisque::default(), "un fichier en cours de publication n'est jamais annoncé sans ligne");
    assert_eq!(premiere, Cw3Etape::AuSeuil, "le plan attend la fin de la publication avant de conclure");
    let seqs: Vec<i64> = file_seals(&db.lock(), "prod", CW3_J).iter().map(|s| s.seq).collect();
    assert_eq!(seqs, vec![0, 1], "contrôle : la publication est allée au bout");
    let apres = cold_backup_plan(&db.lock(), &conf, n_now(), &cold, "default", &HashSet::new());
    assert_eq!(apres.ecarts, super::super::backup::EcartsIndexDisque::default(), "contrôle : aucun écart une fois publié");
}

/// (6i) LE PLAN NE PEUT PAS ATTENDRE LA FIN D'UNE PUBLICATION (verrou d'écriture tenu par une autre connexion, aucune
/// attente permise) : un fichier sans ligne lue n'est pas compté, le relevé est dit non fait. Contrôle : le verrou
/// rendu, le même fichier est compté.
#[test]
fn cw3_plan_qui_ne_peut_attendre_la_publication_dit_le_releve_non_fait() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let root = tmp_root("cw3-barriere");
    let db = mkdb(&root);
    let dbp = dbp(&root);
    ensure_cold_seal_table(&db.lock());
    let cold = root.join("cold");
    let p = file_path(&cold, "prod", CW3_J_SANS_LIGNE, 0);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, b"sans ligne").unwrap();
    let ecrivain = Connection::open(&dbp).unwrap();
    ecrivain.execute_batch("BEGIN IMMEDIATE").unwrap();
    let plan_c = Connection::open(&dbp).unwrap();
    plan_c.busy_handler(None).unwrap();
    let plan = cold_backup_plan(&plan_c, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    let nature = plan.ecarts.releve_non_fait.clone().expect("verrou d'écriture non pris : relevé non fait, dit");
    assert!(nature.contains("DatabaseBusy"), "la nature est le code SQLite : {nature}");
    assert_eq!(plan.ecarts.fichiers_sans_sceau, 0, "relevé non fait : rien de compté");
    assert_eq!(plan.ecarts.aveux(), vec![format!("{CW3_AVEU_RELEVE} ({nature})")]);
    ecrivain.execute_batch("ROLLBACK").unwrap();
    let rendu = cold_backup_plan(&plan_c, &HashMap::new(), n_now(), &cold, "default", &HashSet::new());
    assert_eq!(
        rendu.ecarts,
        super::super::backup::EcartsIndexDisque { fichiers_sans_sceau: 1, sceaux_sans_fichier: 0, releve_non_fait: None },
        "contrôle : verrou rendu, le fichier sans ligne est compté"
    );
}

/// Un jour de six lignes chaudes à `prod`/`CW3_J` (plafond de fichier 3, donc deux fichiers), la ligne récente
/// chaude, la table `cold_seal` et le répertoire de l'environnement posés : de quoi jouer l'écrivain directement.
/// Rend (racine, base, chemin, réglages, racine froide, phrase de la clé froide, `max_id` du jour).
fn cw3_jour_a_ecrire(tag: &str) -> (crate::tmp_possede::TmpPossede, Arc<Mutex<Connection>>, String, HashMap<String, String>, PathBuf, String, i64) {
    let root = tmp_root(tag);
    let db = mkdb(&root);
    let dbp = dbp(&root);
    let mut conf = conf_union(HOT_WIN);
    conf.insert("PLUME_COLD_FILE_MAX_ROWS".to_string(), "3".to_string());
    cw3_six(&db, "prod", CW3_J);
    insert_recent_tail_holder(&db);
    ensure_cold_seal_table(&db.lock());
    let cold = cold_root(&conf, &dbp);
    std::fs::create_dir_all(day_dir(&cold, "prod")).unwrap();
    let pass = cold_aead_passphrase(&conf, &dbp).expect("contrôle : clé froide");
    let (_n, max_id) = count_and_max_id(&db.lock(), "prod", CW3_J).unwrap();
    (root, db, dbp, conf, cold, pass, max_id)
}

/// L'écrivain d'un jour, depuis le premier fichier, plafond 3, rangée de 3.
fn cw3_ecrire_le_jour(
    db: &Arc<Mutex<Connection>>,
    dbp: &str,
    cold: &Path,
    pass: &str,
    max_id: i64,
    compte: &mut crate::vieillissement_serie::Compte,
) -> Result<(), String> {
    super::super::writer::write_day_files(db, dbp, cold, "prod", CW3_J, max_id, 0, i64::MIN, i64::MIN, 3, 3, pass, compte)
}

fn cw3_acquis(compte: &crate::vieillissement_serie::Compte) -> (i64, i64, i64) {
    (compte.fichiers_ecrits, compte.lignes_ecrites, compte.octets_froid)
}

/// (6j) LA LIGNE `cold_seal` REFUSÉE APRÈS LE RENOMMAGE, dans la transaction de publication (un déclencheur temporaire
/// refuse l'insertion) : l'écrivain rend `Err` avec la cause du moteur, l'écrivain partagé revient en autocommit, rien
/// n'est compté acquis, le chaud reste entier, le fichier suivant n'est pas tenté ; la publication est défaite sur le
/// disque (`P10.34-t` : le fichier publié retourne au temporaire), et le plan n'a aucun fichier sans ligne à dire. Le passage suivant du vieillissement scelle les deux fichiers, chacun relu et vérifié sous la
/// clé froide (identité, compte, fenêtre), et le plan n'a plus rien à dire.
#[test]
fn cw3_ligne_refusee_apres_le_renommage_rien_d_acquis_puis_reprise() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let (_root, db, dbp, conf, cold, pass, max_id) = cw3_jour_a_ecrire("cw3-ligne-refusee");
    db.lock()
        .execute_batch("CREATE TEMP TRIGGER cw3_refus BEFORE INSERT ON main.cold_seal BEGIN SELECT RAISE(ABORT, 'ligne cold_seal refusée'); END;")
        .unwrap();
    let mut compte = crate::vieillissement_serie::Compte::default();
    let refus = cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut compte).expect_err("ligne refusée : la publication rend Err");
    assert!(refus.contains("ligne cold_seal refusée"), "la cause du moteur est rendue : {refus}");
    assert!(db.lock().is_autocommit(), "l'écrivain partagé revient en autocommit");
    assert_eq!(cw3_acquis(&compte), (0, 0, 0), "rien n'est compté acquis");
    let p0 = file_path(&cold, "prod", CW3_J, 0);
    assert!(refus.contains("publication défaite sur le disque"), "contrôle : le refus vient après le renommage du fichier seq 0 : {refus}");
    assert!(!p0.exists() && p0.with_extension("parquet.tmp").exists(), "le fichier publié retourne au temporaire");
    assert!(!file_path(&cold, "prod", CW3_J, 1).exists(), "le fichier suivant n'est pas tenté");
    assert!(file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).is_empty(), "aucune ligne cold_seal validée");
    assert_eq!(count_hot_day(&db, "prod", CW3_J), 6, "le chaud reste entier");
    let plan = cold_backup_plan(&Connection::open(&dbp).unwrap(), &conf, n_now(), &cold, "default", &HashSet::new());
    assert_eq!(
        plan.ecarts,
        super::super::backup::EcartsIndexDisque::default(),
        "publication défaite : aucun fichier sans ligne"
    );
    db.lock().execute_batch("DROP TRIGGER temp.cw3_refus").unwrap();
    cold_age_run(&db, &dbp, &conf, n_now(), RET_DAYS);
    let seals = file_seals(&db.lock(), "prod", CW3_J);
    assert_eq!(seals.iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0, 1], "reprise : deux fichiers scellés");
    assert_eq!(seals.iter().map(|s| s.expected).sum::<i64>(), 6, "six lignes, ni perte ni doublon");
    assert_eq!(count_hot_day(&db, "prod", CW3_J), 0, "le chaud est retiré une fois scellé");
    for s in &seals {
        let ident = FileIdent { env_id: "prod", day: CW3_J, seq: s.seq, ts_min: s.ts_min, ts_max: s.ts_max };
        verify_parquet_rows(&file_path(&cold, "prod", CW3_J, s.seq), s.expected as usize, Some(ident), &pass)
            .unwrap_or_else(|e| panic!("le fichier seq {} se vérifie sous la clé froide : {e}", s.seq));
    }
    assert!(!p0.with_extension("parquet.tmp").exists(), "aucun temporaire laissé");
    let apres = cold_backup_plan(&Connection::open(&dbp).unwrap(), &conf, n_now(), &cold, "default", &HashSet::new());
    assert_eq!(apres.ecarts, super::super::backup::EcartsIndexDisque::default(), "aucun écart après la reprise");
}

/// (6k) LE `COMMIT` DE LA PUBLICATION REFUSÉ (autorisateur SQLite) : l'écrivain rend `Err`, rien n'est compté acquis,
/// aucune ligne `cold_seal` n'est validée (relue sur une connexion neuve), l'écrivain partagé revient en autocommit.
/// Contrôle : l'autorisateur retiré, la même écriture aboutit et compte ses deux fichiers.
#[test]
fn cw3_commit_de_publication_refuse_rien_d_acquis() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let (_root, db, dbp, _conf, cold, pass, max_id) = cw3_jour_a_ecrire("cw3-commit-refuse");
    // `COMMIT` : rusqlite 0.31 ne nomme que BEGIN, RELEASE et ROLLBACK, le reste lui est `Unknown`.
    db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Transaction { operation: TransactionOperation::Unknown } => Authorization::Deny,
        _ => Authorization::Allow,
    }));
    let mut compte = crate::vieillissement_serie::Compte::default();
    let r = cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut compte);
    let autocommit = db.lock().is_autocommit();
    db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    assert!(r.is_err(), "COMMIT refusé : la publication rend Err ({r:?})");
    assert_eq!(cw3_acquis(&compte), (0, 0, 0), "COMMIT refusé : rien n'est compté acquis");
    assert!(autocommit, "l'écrivain partagé revient en autocommit");
    assert!(file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).is_empty(), "aucune ligne cold_seal validée");
    let mut rendu = crate::vieillissement_serie::Compte::default();
    cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut rendu).expect("contrôle : sans autorisateur, la publication aboutit");
    assert_eq!((rendu.fichiers_ecrits, rendu.lignes_ecrites), (2, 6), "contrôle : deux fichiers, six lignes acquis");
    let seqs: Vec<i64> = file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).iter().map(|s| s.seq).collect();
    assert_eq!(seqs, vec![0, 1], "contrôle : deux lignes validées");
}

/// (6l) AUCUN FICHIER SANS LIGNE : le plan ne prend pas le verrou d'écriture, il n'a rien à confirmer. Le verrou est
/// tenu par une autre connexion et le plan n'a le droit d'attendre rien : aucun écart, et surtout aucun « relevé non
/// fait ». Contrôle : un fichier sans ligne posé, le même plan sous le même verrou dit le relevé non fait (le verrou
/// était bien tenu) ; verrou rendu, le fichier est compté.
#[test]
fn cw3_plan_sans_fichier_sans_ligne_ne_prend_pas_le_verrou() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cw3_froid("cw3-sans-candidat");
    let ecrivain = Connection::open(&f.dbp).unwrap();
    ecrivain.execute_batch("BEGIN IMMEDIATE").unwrap();
    let plan_c = Connection::open(&f.dbp).unwrap();
    plan_c.busy_handler(None).unwrap();
    let plan = cold_backup_plan(&plan_c, &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!(plan.ecarts, super::super::backup::EcartsIndexDisque::default(), "aucun fichier sans ligne : aucun écart, aucun relevé non fait");
    assert_eq!(plan.items.len(), 6, "contrôle : les six fichiers scellés sont planifiés");
    std::fs::write(file_path(&f.cold, "prod", CW3_J_SANS_LIGNE, 0), b"sans ligne").unwrap();
    let bloque = cold_backup_plan(&plan_c, &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    let nature = bloque.ecarts.releve_non_fait.clone().unwrap_or_default();
    assert!(nature.contains("DatabaseBusy"), "contrôle : le verrou d'écriture est bien tenu ailleurs ({:?})", bloque.ecarts);
    ecrivain.execute_batch("ROLLBACK").unwrap();
    let rendu = cold_backup_plan(&plan_c, &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert_eq!(
        rendu.ecarts,
        super::super::backup::EcartsIndexDisque { fichiers_sans_sceau: 1, sceaux_sans_fichier: 0, releve_non_fait: None },
        "contrôle : verrou rendu, le fichier sans ligne est compté"
    );
}

/// (6m) UNE TRANSACTION ÉTRANGÈRE PENDANTE SUR L'ÉCRIVAIN PARTAGÉ : la publication ne s'ouvre pas, rend `Err`, ne
/// renomme rien (le temporaire vérifié reste), ne compte rien ; le refus est dit et compté par la forme commune sous
/// sa cause (transaction étrangère, journal `cold`) ; l'écriture étrangère n'est PAS annulée : elle reste pendante et
/// se valide ensuite par son propre `COMMIT`, relue sur une connexion neuve. Contrôle : l'écrivain libre, la même
/// écriture aboutit et reprend le temporaire.
#[test]
fn cw3_transaction_etrangere_pendante_ni_renommee_ni_annulee() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let (_root, db, dbp, _conf, cold, pass, max_id) = cw3_jour_a_ecrire("cw3-etrangere");
    const REFUS_DIT: &str = "begin refusé cold transaction_etrangere";
    db.lock().execute_batch("CREATE TABLE cw3_marque(x INTEGER); BEGIN IMMEDIATE; INSERT INTO cw3_marque VALUES(1);").unwrap();
    let dits_avant = crate::comptes_de_transaction::compte_des_temoins(&db.lock(), REFUS_DIT);
    let mut compte = crate::vieillissement_serie::Compte::default();
    let refus = cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut compte).expect_err("transaction étrangère : la publication rend Err");
    assert!(refus.contains("non ouverte"), "la publication est dite non ouverte : {refus}");
    let p0 = file_path(&cold, "prod", CW3_J, 0);
    assert!(!p0.exists(), "rien n'est renommé");
    assert!(p0.with_extension("parquet.tmp").exists(), "le temporaire vérifié reste en place");
    assert_eq!(cw3_acquis(&compte), (0, 0, 0), "rien n'est compté acquis");
    assert_eq!(
        crate::comptes_de_transaction::compte_des_temoins(&db.lock(), REFUS_DIT) - dits_avant,
        1,
        "le refus est dit et compté par la forme commune, cause : transaction étrangère"
    );
    assert!(!db.lock().is_autocommit(), "la transaction étrangère est toujours pendante");
    db.lock().execute_batch("COMMIT").expect("l'écriture étrangère se valide par son propre COMMIT");
    let marque: i64 = Connection::open(&dbp).unwrap().query_row("SELECT COUNT(*) FROM cw3_marque", [], |r| r.get(0)).unwrap();
    assert_eq!(marque, 1, "l'écriture étrangère n'a pas été annulée");
    assert!(file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).is_empty(), "aucune ligne cold_seal");
    let mut rendu = crate::vieillissement_serie::Compte::default();
    cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut rendu).expect("contrôle : écrivain libre, la publication aboutit");
    assert_eq!((rendu.fichiers_ecrits, rendu.lignes_ecrites), (2, 6), "contrôle : deux fichiers, six lignes acquis");
    assert!(p0.exists() && !p0.with_extension("parquet.tmp").exists(), "contrôle : le temporaire est repris et publié");
}

/// (6n) LE VERROU D'ÉCRITURE TENU PAR UNE AUTRE CONNEXION (celle d'un plan qui relit l'index, par exemple),
/// l'écrivain sans attente : la publication ne s'ouvre pas, rend `Err` AVANT le renommage (le nom final n'existe
/// pas, le temporaire vérifié reste), ne compte rien ; le refus est dit et compté par la forme commune sous sa
/// cause (verrou, journal `cold`) et l'écrivain partagé reste en autocommit. Contrôle : le verrou rendu, la même
/// écriture aboutit.
#[test]
fn cw3_verrou_tenu_ailleurs_rien_renomme() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let (_root, db, dbp, _conf, cold, pass, max_id) = cw3_jour_a_ecrire("cw3-verrou-ailleurs");
    const REFUS_DIT: &str = "begin refusé cold verrou";
    let autre = Connection::open(&dbp).unwrap();
    autre.execute_batch("BEGIN IMMEDIATE").unwrap();
    db.lock().busy_handler(None).unwrap();
    let dits_avant = crate::comptes_de_transaction::compte_des_temoins(&db.lock(), REFUS_DIT);
    let mut compte = crate::vieillissement_serie::Compte::default();
    let refus = cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut compte).expect_err("verrou tenu ailleurs : la publication rend Err");
    assert!(refus.contains("non ouverte"), "la publication est dite non ouverte : {refus}");
    let p0 = file_path(&cold, "prod", CW3_J, 0);
    assert!(!p0.exists(), "rien n'est renommé quand le verrou est tenu ailleurs");
    assert!(p0.with_extension("parquet.tmp").exists(), "le temporaire vérifié reste en place");
    assert_eq!(cw3_acquis(&compte), (0, 0, 0), "rien n'est compté acquis");
    assert!(db.lock().is_autocommit(), "l'écrivain partagé reste en autocommit");
    assert_eq!(
        crate::comptes_de_transaction::compte_des_temoins(&db.lock(), REFUS_DIT) - dits_avant,
        1,
        "le refus est dit et compté par la forme commune, cause : verrou"
    );
    autre.execute_batch("ROLLBACK").unwrap();
    assert!(file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).is_empty(), "aucune ligne cold_seal");
    let mut rendu = crate::vieillissement_serie::Compte::default();
    cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut rendu).expect("contrôle : verrou rendu, la publication aboutit");
    assert_eq!((rendu.fichiers_ecrits, rendu.lignes_ecrites), (2, 6), "contrôle : deux fichiers, six lignes acquis");
}

/// (6o) LE RENOMMAGE REFUSÉ APRÈS L'OUVERTURE de la transaction de publication (un répertoire non vide occupe le
/// nom final) : l'écrivain rend `Err` avec la cause du renommage, l'écrivain partagé revient en autocommit (la
/// transaction ouverte est annulée, elle ne reste pas pendante), rien n'est compté acquis, le temporaire vérifié
/// reste et aucune ligne `cold_seal` n'est écrite. Contrôle : le nom libéré, la même écriture aboutit.
#[test]
fn cw3_renommage_refuse_apres_l_ouverture_rend_l_autocommit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let (_root, db, dbp, _conf, cold, pass, max_id) = cw3_jour_a_ecrire("cw3-renommage-refuse");
    let p0 = file_path(&cold, "prod", CW3_J, 0);
    std::fs::create_dir_all(p0.join("occupe")).unwrap();
    let mut compte = crate::vieillissement_serie::Compte::default();
    let refus = cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut compte).expect_err("nom final occupé : la publication rend Err");
    assert!(refus.contains("rename"), "la cause est celle du renommage : {refus}");
    assert!(db.lock().is_autocommit(), "l'écrivain partagé revient en autocommit après un renommage refusé");
    assert_eq!(cw3_acquis(&compte), (0, 0, 0), "rien n'est compté acquis");
    assert!(p0.with_extension("parquet.tmp").exists(), "le temporaire vérifié reste en place");
    assert!(file_seals(&Connection::open(&dbp).unwrap(), "prod", CW3_J).is_empty(), "aucune ligne cold_seal");
    std::fs::remove_dir_all(&p0).unwrap();
    let mut rendu = crate::vieillissement_serie::Compte::default();
    cw3_ecrire_le_jour(&db, &dbp, &cold, &pass, max_id, &mut rendu).expect("contrôle : nom libéré, la publication aboutit");
    assert_eq!((rendu.fichiers_ecrits, rendu.lignes_ecrites), (2, 6), "contrôle : deux fichiers, six lignes acquis");
}
