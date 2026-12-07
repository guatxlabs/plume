// `P10.34-t` — LE NOMBRE DE FICHIERS MIS DE CÔTÉ EST BORNÉ PAR LEUR CONTENU, SANS JAMAIS PERDRE UN OCTET DISTINCT.
//
// La publication met de côté un fichier sans ligne trouvé au nom final, comme avant, sans rien comparer. Après la
// dernière publication du jour, hors du verrou de l'écrivain et hors de toute transaction, la passe de dédoublonnage
// (`dedoublonnage`) compare les fichiers mis de côté de chaque jour-file : un fichier égal, déchiffré, à un fichier mis
// de côté de plus petit rang est retiré ; un fichier égal au jour-file scellé (ligne présente, condensé concordant) est
// retiré. Seul le clair se compare, en flux, jusqu'à la fin des deux. Le retrait n'a lieu qu'après la synchronisation
// du fichier gardé et la relecture des deux identités (périphérique, inœud, taille, ctime) ; tout doute garde. Après
// la passe : aucun fichier mis de côté quand tous ont le clair du jour scellé, un par contenu distinct sinon. À la
// destination de l'escrow local, une copie d'un autre contenu n'est mise de côté qu'une fois par changement du sceau :
// rien n'y change.
//
// MUTANTS JOUÉS (variable VERIF_MUT sous `cfg!(test)`, retirés du source avant l'indexation), chacun vu ROUGE seul :
// RANG0, MAUVAIS, PREMIER_SEUL, EGAL_SUR_ERR, EGAL_SUR_ERR2, SANS_ETAPE2, SCELLE_SANS_LIEN, SCELLE_SANS_CONDENSE,
// SCELLE_JAMAIS, SCELLE_RETIRE, RETRAIT_AVANT_RELECTURE, SYNC_IGNORE, IDENT_JAMAIS, IDENT_TOUJOURS, IDENT_RETIRE_SEUL,
// IDENT_GARDE_SEUL, IDENT_SANS_CTIME, RETRAIT_IGNORE, COMPTE_ABSENT, COMPTE_APRES_SYNC_REP, JOURNAL_SYNC_REP_MUET,
// RELEVE_MUET, ORDRE_NOMS, NOM_NON_STRICT, NOM_JAMAIS, COMP_ERR_EGAL, COMP_LONGUEUR, COMP_PREMIER_TAMPON, COMP_JAMAIS,
// HORS_TX, SEQ0 (l'étape 2 lit la ligne de `seq 0` pour tout jour-file : rouge en (33)), HORS_RESTENT (un doublon dont
// le retrait n'est pas établi à l'étape 1 écarté de l'étape 2 : rouge en (34)), D_RPOSITION (à l'étape 1, l'égal de
// PLUS GRAND rang qui reste est nommé gardé : rouge en (35)), B_INDEX_NON_LU_JETTE (un plan à l'index non lu relève
// puis perd le compte des doublons retirés : rouge en (36)), D_SYNC_GARDE_ABSENTE (la synchronisation réelle du
// fichier gardé remplacée par un succès : rouge en (37), où le noyau refuse le `fsync` réel). Restés VERTS,
// équivalents : IDENT_SANS_INOEUD (sous Linux, tout renommage déplace le ctime : l'inœud seul ne se montre pas), OUVRIR_SANS_TYPE et TYPE_NON_FILTRE (défense en profondeur : un non-régulier échoue à l'en-tête
// age ou à l'ouverture O_NONBLOCK, il n'est jamais retiré).

use super::contenu_d_un_jour_froid_lie_au_sceau::{cx_cle, cx_ecrire, cx_escrow, cx_froid, cx_jour, cx_p, cx_seals_valides, Cx, CX_J};
use super::super::dedoublonnage::Geste;
use super::*;
use std::collections::HashSet;

const CY_TAILLE: usize = 200_000;

/// Un clair pseudo-aléatoire, déterministe pour une graine, de `n` octets (plus de trois tampons de comparaison).
fn cy_clair_de(n: usize, graine: u32) -> Vec<u8> {
    let mut x: u32 = graine;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 7) as u8
        })
        .collect()
}

fn cy_clair(n: usize) -> Vec<u8> {
    cy_clair_de(n, 0x9E37_79B9)
}

/// `clair` chiffré par l'écrivain froid sous la passphrase `pass` (sel et nonce neufs à chaque appel).
fn cy_chiffre(clair: &[u8], pass: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = cold_encryptor(pass).unwrap().wrap_output(&mut out).unwrap();
    std::io::Write::write_all(&mut w, clair).unwrap();
    w.finish().unwrap();
    out
}

/// Les octets d'un fichier attendu, ou un échec qui nomme le fichier qui manque.
fn cy_lire(p: impl AsRef<Path>) -> Vec<u8> {
    let p = p.as_ref();
    std::fs::read(p).unwrap_or_else(|e| panic!("fichier attendu {} illisible ({:?})", p.display(), e.kind()))
}

fn cy_cote(f: &Cx, rang: u32) -> PathBuf {
    chemin_mis_de_cote(&cx_p(f, 0), rang)
}

/// Le nom du jour-file `seq 0`, écrit ici en dur.
fn cy_nom_final() -> String {
    format!("{}-0000.parquet", ymd_from_day(CX_J))
}

/// Le nom du fichier mis de côté de rang `rang` du jour-file `seq 0`, écrit ici en dur.
fn cy_nom_cote(rang: u32) -> String {
    format!("{}-0000.parquet.mis-de-cote-{rang}", ymd_from_day(CX_J))
}

/// La ligne du journal d'un doublon retiré, écrite ici en dur.
fn cy_ligne_retire(retire: &str, garde: &str) -> String {
    format!(
        "[cold] prod/{} seq 0 : `{retire}`, mis de côté, a, déchiffré, le contenu octet pour octet de `{garde}` — DOUBLON RETIRÉ, `{garde}` reste",
        ymd_from_day(CX_J)
    )
}

/// La ligne du journal d'un retrait non établi, écrite ici en dur.
fn cy_ligne_non_etabli(retire: &str, garde: &str, cause: &str) -> String {
    format!(
        "[cold] prod/{} seq 0 : `{retire}` a, déchiffré, le contenu de `{garde}`, mais le retrait n'est pas établi ({cause}) — les deux restent",
        ymd_from_day(CX_J)
    )
}

/// Les lignes du journal de la passe écrites sous la racine froide du témoin.
fn cy_journal(f: &Cx) -> Vec<String> {
    super::super::dedoublonnage::journal_des_temoins::sous(&f.cold)
}

fn cy_plan(f: &Cx) -> super::super::backup::ContenuDuPlan {
    cold_backup_plan(&f.db.lock(), &f.conf, n_now(), &f.cold, "default", &HashSet::new()).contenu
}

fn cy_crochet_de_publication(crochet: Option<Box<dyn FnMut(&Path)>>) {
    super::super::writer::crochet_de_publication::ENTRE_LE_RENOMMAGE_ET_LE_SCEAU.with(|h| *h.borrow_mut() = crochet);
}

fn cy_crochet_de_la_passe(crochet: Option<super::super::dedoublonnage::crochet_de_la_passe::Crochet>) {
    super::super::dedoublonnage::crochet_de_la_passe::AVANT_CHAQUE_GESTE.with(|h| *h.borrow_mut() = crochet);
}

fn cy_crochet_de_comparaison(crochet: Option<Box<dyn FnMut()>>) {
    super::super::crypto::crochet_de_comparaison::PENDANT_LA_COMPARAISON.with(|h| *h.borrow_mut() = crochet);
}

/// Un arrêt simulé entre le renommage de publication et la ligne : panique au crochet, ni la ligne ni la défaite ne
/// s'exécutent, et la passe n'est pas atteinte.
fn cy_arreter_la_publication(f: &Cx) {
    cy_crochet_de_publication(Some(Box::new(|_p: &Path| panic!("arrêt simulé entre le renommage et la ligne"))));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cx_ecrire(f)));
    cy_crochet_de_publication(None);
    assert!(r.is_err(), "contrôle : arrêt au crochet de publication");
}

/// Pose `garde` au rang 0 et `sans_ligne` au nom final de `seq 0`, puis joue l'écrivain du jour : la publication met
/// `sans_ligne` de côté au rang 1, la passe compare.
fn cy_poser_puis_ecrire(f: &Cx, garde: &[u8], sans_ligne: &[u8]) -> Result<(), String> {
    std::fs::write(cy_cote(f, 0), garde).unwrap();
    std::fs::write(cx_p(f, 0), sans_ligne).unwrap();
    cx_ecrire(f)
}

/// Les deux fichiers sont gardés : le rang 0 avec ses octets d'avant, le fichier sans ligne au rang 1, aucun au-delà ;
/// la publication a rempli le nom final ; le plan compte deux fichiers mis de côté et aucun doublon.
fn cy_les_deux_gardes(f: &Cx, garde: &[u8], sans_ligne: &[u8], cas: &str) {
    assert_eq!(cy_lire(cy_cote(f, 0)), garde, "{cas} : le fichier déjà mis de côté garde ses octets d'avant");
    assert_eq!(cy_lire(cy_cote(f, 1)), sans_ligne, "{cas} : le fichier sans ligne est mis de côté, jamais retiré");
    assert!(!cy_cote(f, 2).exists(), "{cas} : aucun rang au-delà");
    assert_eq!(cx_seals_valides(f)[0].condense, Some(condense_d_un_fichier(&cx_p(f, 0)).unwrap()), "{cas} : le nom final porte le fichier publié");
    let c = cy_plan(f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (2, 0), "{cas} : {:?}", c.aveux());
}

/// Le doublon `garde`/`sans_ligne` (même clair) posé et l'écrivain joué sous `crochet` : les deux restent, rien n'est
/// compté, et le journal dit le retrait non établi avec `cause`.
fn cy_doute_au_geste(tag: &str, crochet: super::super::dedoublonnage::crochet_de_la_passe::Crochet, cause: &str) {
    let f = cx_jour(tag);
    let clair = cy_clair(CY_TAILLE);
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    cy_crochet_de_la_passe(Some(crochet));
    let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
    cy_crochet_de_la_passe(None);
    r.expect("la publication aboutit");
    assert_eq!(cy_journal(&f), vec![cy_ligne_non_etabli(&cy_nom_cote(1), &cy_nom_cote(0), cause)], "{tag}");
    cy_les_deux_gardes(&f, &garde, &sans_ligne, tag);
}

// ---- (A) LA BORNE ---------------------------------------------------------------------------------------------------

/// (1) QUATRE ARRÊTS SUCCESSIFS ENTRE LE RENOMMAGE DE PUBLICATION ET LA LIGNE, SUR LE MÊME CLAIR, puis la reprise par le
/// vieillissement réel. Les arrêts n'atteignent pas la passe : les fichiers s'accumulent (trois mis de côté), chacun un
/// autre chiffrement du même clair. La reprise met de côté le quatrième, publie, puis la passe retire les rangs 1 à 3
/// (doublons du rang 0) et le rang 0 (doublon du jour-file scellé) : AUCUN fichier mis de côté ne reste, le jour-file
/// scellé intact. Le journal dit chaque retrait avec le nom gardé ; l'escrow dit les quatre doublons, le plan suivant
/// n'en dit plus.
#[test]
fn cy_arrets_successifs_sur_le_meme_clair_aucun_fichier_mis_de_cote_apres_la_passe() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-arrets");
    let p0 = cx_p(&f, 0);
    let mut laisses: Vec<Vec<u8>> = Vec::new();
    for _ in 0..4 {
        cy_arreter_la_publication(&f);
        assert!(cx_seals_valides(&f).is_empty(), "aucune ligne");
        laisses.push(cy_lire(&p0));
    }
    assert_eq!(laisses.iter().collect::<HashSet<_>>().len(), 4, "contrôle : chaque arrêt a laissé un autre fichier chiffré");
    assert!(cy_cote(&f, 2).exists() && !cy_cote(&f, 3).exists(), "contrôle : sans passe, trois fichiers mis de côté");
    assert!(cy_journal(&f).is_empty(), "contrôle : aucun arrêt n'a atteint la passe");
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "la reprise vieillit le jour");
    assert_eq!(cx_seals_valides(&f).iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0, 1]);
    for rang in 0..5 {
        assert!(!cy_cote(&f, rang).exists(), "rang {rang} : aucun fichier mis de côté ne reste");
    }
    assert_eq!(cx_seals_valides(&f)[0].condense, Some(condense_d_un_fichier(&p0).unwrap()), "le jour-file scellé intact");
    assert_eq!(
        cy_journal(&f),
        vec![
            cy_ligne_retire(&cy_nom_cote(1), &cy_nom_cote(0)),
            cy_ligne_retire(&cy_nom_cote(2), &cy_nom_cote(0)),
            cy_ligne_retire(&cy_nom_cote(3), &cy_nom_cote(0)),
            cy_ligne_retire(&cy_nom_cote(0), &cy_nom_final()),
        ]
    );
    let r = cx_escrow(&f, &f.root.join("backups"));
    assert_eq!((r.contenu.mis_de_cote, r.contenu.doublons_retires), (0, 4), "{}", r.phrase());
    assert!(
        r.phrase().ends_with(", 4 doublon(s) retiré(s) depuis le plan précédent : un fichier mis de côté avait, déchiffré, le contenu octet pour octet d'un fichier mis de côté de plus petit rang ou du jour-file scellé — retiré, l'autre fichier reste"),
        "{}",
        r.phrase()
    );
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (0, 0), "relevés par le plan précédent, remis à zéro : {:?}", c.aveux());
}

/// (1 bis) TROIS ARRÊTS SUR LE MÊME CLAIR, PUIS LA REPRISE SUR UN AUTRE CONTENU (une ligne chaude changée) : les trois
/// fichiers mis de côté ont le même clair, distinct de celui du jour-file scellé. Un seul reste, celui du premier
/// arrêt (le plus petit rang), à l'octet ; deux doublons retirés.
#[test]
fn cy_arrets_sur_le_meme_clair_puis_reprise_sur_un_autre_contenu_un_seul_mis_de_cote() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-arrets-autre-reprise");
    let mut laisses: Vec<Vec<u8>> = Vec::new();
    for _ in 0..3 {
        cy_arreter_la_publication(&f);
        laisses.push(cy_lire(cx_p(&f, 0)));
    }
    let changees = f.db.lock().execute("UPDATE event SET message = message || ' (reprise)' WHERE ts = ?1", params![CX_J * SECS_PER_DAY + 100]).unwrap();
    assert_eq!(changees, 1, "contrôle : la reprise porte un autre contenu");
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(cy_lire(cy_cote(&f, 0)), laisses[0], "le fichier du premier arrêt reste, à l'octet");
    assert!(!cy_cote(&f, 1).exists() && !cy_cote(&f, 2).exists(), "ses doublons sont retirés");
    assert_ne!(
        cold_decrypt_to_bytes(&cy_cote(&f, 0), &f.pass).unwrap(),
        cold_decrypt_to_bytes(&cx_p(&f, 0), &f.pass).unwrap(),
        "contrôle : son clair n'est pas celui du jour-file scellé"
    );
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (1, 2), "{:?}", c.aveux());
}

/// (2) LE MÊME CLAIR CHIFFRÉ DEUX FOIS (octets chiffrés différents) : doublon reconnu, le rang 1 retiré, le rang 0 gardé
/// intact. Le plan le dit une fois, par une phrase fixe. Le rang 0 est déchiffré deux fois, ce qui est inscrit au
/// grand-livre : comparé au rang 1 (étape 1), puis au jour-file scellé (étape 2).
#[test]
fn cy_meme_clair_chiffre_deux_fois_doublon_reconnu() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-meme-clair");
    let clair = cy_clair(CY_TAILLE);
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    assert_ne!(garde, sans_ligne, "contrôle : deux chiffrements du même clair diffèrent");
    assert_eq!(super::super::crypto::dechiffrements_sous(&cy_cote(&f, 0)), 0, "contrôle : le fichier gardé jamais déchiffré avant");
    cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
    assert_eq!(super::super::crypto::dechiffrements_sous(&cy_cote(&f, 0)), 2, "les deux comparaisons sont inscrites au grand-livre");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(1), &cy_nom_cote(0))]);
    assert_eq!(
        cy_plan(&f).aveux(),
        vec![
            "1 fichier(s) froid(s) mis de côté (nom en `.mis-de-cote-<n>`) : un fichier sans ligne cold_seal occupait le nom d'une publication — jamais servi(s) par une lecture ni mis à l'abri ; le démon n'en retire que les doublons de contenu, le reste est à examiner puis retirer par l'exploitant".to_string(),
            "1 doublon(s) retiré(s) depuis le plan précédent : un fichier mis de côté avait, déchiffré, le contenu octet pour octet d'un fichier mis de côté de plus petit rang ou du jour-file scellé — retiré, l'autre fichier reste".to_string(),
        ]
    );
    assert_eq!(cy_lire(cy_cote(&f, 0)), garde, "le fichier gardé porte ses octets d'avant, à l'octet");
    assert!(!cy_cote(&f, 1).exists(), "le doublon n'est pas gardé une seconde fois");
    assert_eq!(cx_seals_valides(&f)[0].condense, Some(condense_d_un_fichier(&cx_p(&f, 0)).unwrap()), "le nom final porte le fichier publié");
    assert_eq!(cy_plan(&f).doublons_retires, 0, "relevé une fois, remis à zéro");
}

// ---- (B) DEUX CONTENUS DISTINCTS SONT TOUS DEUX GARDÉS ---------------------------------------------------------------

/// (3) UN SEUL OCTET DE CLAIR DIFFÉRENT, AU MILIEU (même longueur) : deux fichiers gardés.
#[test]
fn cy_un_octet_de_clair_different_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-un-octet");
    let clair = cy_clair(CY_TAILLE);
    let mut autre = clair.clone();
    autre[100_000] ^= 0x01;
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&autre, &f.pass));
    cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
    cy_les_deux_gardes(&f, &garde, &sans_ligne, "un octet au milieu");
    assert!(cy_journal(&f).is_empty(), "un contenu distinct n'écrit rien au journal de la passe");
}

/// (4) MÊME LONGUEUR, DERNIER OCTET DIFFÉRENT, au-delà de deux tampons de comparaison : deux fichiers gardés (le
/// retrait n'a lieu qu'après la comparaison entière).
#[test]
fn cy_meme_longueur_dernier_octet_different_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    assert!(CY_TAILLE > 2 * super::super::crypto::TAMPON_DE_COMPARAISON, "contrôle : le dernier octet est au-delà du premier tampon");
    let f = cx_jour("cy-dernier-octet");
    let clair = cy_clair(CY_TAILLE);
    let mut autre = clair.clone();
    *autre.last_mut().unwrap() ^= 0x80;
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&autre, &f.pass));
    cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
    cy_les_deux_gardes(&f, &garde, &sans_ligne, "dernier octet");
}

/// (5) LONGUEUR DIFFÉRENTE, UN CLAIR PRÉFIXE DE L'AUTRE, dans les deux sens : deux fichiers gardés.
#[test]
fn cy_un_clair_prefixe_de_l_autre_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    for (sens, court_garde) in [("garde plus court", true), ("garde plus long", false)] {
        let f = cx_jour(&format!("cy-prefixe-{court_garde}"));
        let (court, long) = (cy_chiffre(&clair[..CY_TAILLE - 1], &f.pass), cy_chiffre(&clair, &f.pass));
        let (garde, sans_ligne) = if court_garde { (court, long) } else { (long, court) };
        cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
        cy_les_deux_gardes(&f, &garde, &sans_ligne, sens);
    }
}

// ---- (C) LE DOUTE GARDE ---------------------------------------------------------------------------------------------

/// (6) DÉCHIFFREMENT REFUSÉ (même clair chiffré sous une autre clé), de chaque côté : deux fichiers gardés.
#[test]
fn cy_autre_cle_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    for (cas, cote_garde) in [("fichier gardé d'une autre clé", true), ("fichier sans ligne d'une autre clé", false)] {
        let f = cx_jour(&format!("cy-autre-cle-{cote_garde}"));
        let (bonne, autre) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, "une autre passphrase"));
        let (garde, sans_ligne) = if cote_garde { (autre, bonne) } else { (bonne, autre) };
        cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
        cy_les_deux_gardes(&f, &garde, &sans_ligne, cas);
    }
}

/// (7) FICHIER ILLISIBLE (le clair posé tel quel, sans en-tête age), de chaque côté, face au même clair chiffré : deux
/// fichiers gardés.
#[test]
fn cy_fichier_sans_en_tete_age_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    for (cas, cote_garde) in [("fichier gardé illisible", true), ("fichier sans ligne illisible", false)] {
        let f = cx_jour(&format!("cy-illisible-{cote_garde}"));
        let chiffre = cy_chiffre(&clair, &f.pass);
        let (garde, sans_ligne) = if cote_garde { (clair.clone(), chiffre) } else { (chiffre, clair.clone()) };
        cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
        cy_les_deux_gardes(&f, &garde, &sans_ligne, cas);
    }
}

/// (8) LECTURE COUPÉE, de chaque côté : (a) la fin du dernier bloc retirée ; (b) le fichier coupé juste après ses deux
/// premiers blocs, face au chiffrement de ces deux blocs seuls (tout ce qui se lit du fichier coupé est égal à l'autre
/// clair, entier). Deux fichiers gardés dans chaque cas.
#[test]
fn cy_lecture_coupee_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    for (coupe, cote_garde) in [("fin", true), ("fin", false), ("deux-blocs", true), ("deux-blocs", false)] {
        let f = cx_jour(&format!("cy-coupe-{coupe}-{cote_garde}"));
        let entier = cy_chiffre(&clair, &f.pass);
        let (coupe_octets, autre) = if coupe == "fin" {
            (entier[..entier.len() - 17].to_vec(), cy_chiffre(&clair, &f.pass))
        } else {
            // En-tête et nonce = taille totale - clair - un tag de 16 octets par bloc de 64 Kio (4 blocs ici).
            let entete = entier.len() - CY_TAILLE - 4 * 16;
            (entier[..entete + 2 * (65_536 + 16)].to_vec(), cy_chiffre(&clair[..2 * 65_536], &f.pass))
        };
        let (garde, sans_ligne) = if cote_garde { (coupe_octets, autre) } else { (autre, coupe_octets) };
        cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
        cy_les_deux_gardes(&f, &garde, &sans_ligne, &format!("coupé ({coupe}), côté gardé {cote_garde}"));
    }
}

/// (9) FICHIER NON OUVERT (droits retirés), de chaque côté, même clair : deux fichiers gardés. Sous un compte
/// privilégié la privation ne mord pas : le scénario n'est pas joué, et c'est dit.
#[test]
fn cy_fichier_non_ouvert_les_deux_gardes() {
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    for (cas, cote_garde) in [("fichier gardé non ouvert", true), ("fichier sans ligne non ouvert", false)] {
        let f = cx_jour(&format!("cy-non-ouvert-{cote_garde}"));
        let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
        std::fs::write(cy_cote(&f, 0), &garde).unwrap();
        std::fs::write(cx_p(&f, 0), &sans_ligne).unwrap();
        let prive = if cote_garde { cy_cote(&f, 0) } else { cx_p(&f, 0) };
        std::fs::set_permissions(&prive, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&prive).is_ok() {
            std::fs::set_permissions(&prive, std::fs::Permissions::from_mode(0o600)).unwrap();
            crate::tests::canal_de_refus::refuser_de_conclure(module_path!(), "cy_fichier_non_ouvert_les_deux_gardes", "compte privilégié : la privation de lecture ne mord pas, scénario NON joué");
            return;
        }
        let r = cx_ecrire(&f);
        for rang in [0, 1] {
            if cy_cote(&f, rang).exists() {
                std::fs::set_permissions(cy_cote(&f, rang), std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        r.expect("la publication aboutit");
        cy_les_deux_gardes(&f, &garde, &sans_ligne, cas);
    }
}

/// (10) SYNCHRONISATION DU FICHIER GARDÉ REFUSÉE (le crochet rend une erreur à sa place) : pas de retrait.
#[test]
fn cy_synchronisation_du_fichier_garde_refusee_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    cy_doute_au_geste(
        "cy-sync-garde",
        Box::new(|geste: Geste, _r: &Path, _g: &Path| {
            if geste == Geste::SynchronisationDuGarde {
                Err(std::io::Error::other("synchronisation refusée par le témoin"))
            } else {
                Ok(())
            }
        }),
        "synchronisation refusée par le témoin",
    );
}

/// (11) RETRAIT REFUSÉ (le crochet rend une erreur à la place du retrait) : les deux restent, rien n'est compté.
#[test]
fn cy_retrait_refuse_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    cy_doute_au_geste(
        "cy-retrait-refuse",
        Box::new(|geste: Geste, _r: &Path, _g: &Path| {
            if geste == Geste::Retrait {
                Err(std::io::Error::other("retrait refusé par le témoin"))
            } else {
                Ok(())
            }
        }),
        "retrait refusé par le témoin",
    );
}

/// Le crochet qui, juste avant la relecture des identités, applique `changer` au fichier à retirer (`du_retire`) ou au
/// fichier gardé, puis relève l'identité de ce fichier avant et après dans `releve`.
type CyReleve = std::rc::Rc<std::cell::RefCell<Option<(std::fs::Metadata, std::fs::Metadata)>>>;

fn cy_changer_avant_la_relecture(du_retire: bool, changer: fn(&Path), releve: CyReleve) -> super::super::dedoublonnage::crochet_de_la_passe::Crochet {
    Box::new(move |geste: Geste, retire: &Path, garde: &Path| {
        if geste == Geste::RelectureDesIdentites {
            let cible = if du_retire { retire } else { garde };
            let avant = std::fs::symlink_metadata(cible).unwrap();
            changer(cible);
            *releve.borrow_mut() = Some((avant, std::fs::symlink_metadata(cible).unwrap()));
        }
        Ok(())
    })
}

fn cy_remplacer_par_renommage(cible: &Path) {
    let copie = cible.with_extension("copie-du-temoin");
    std::fs::write(&copie, std::fs::read(cible).unwrap()).unwrap();
    std::fs::rename(&copie, cible).unwrap();
}

fn cy_reecrire_sur_place(cible: &Path) {
    let octets = std::fs::read(cible).unwrap();
    std::io::Write::write_all(&mut std::fs::OpenOptions::new().write(true).open(cible).unwrap(), &octets).unwrap();
}

fn cy_changer_les_droits(cible: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(cible, std::fs::Permissions::from_mode(0o640)).unwrap();
}

/// (12) IDENTITÉ CHANGÉE ENTRE LA COMPARAISON ET LE RETRAIT, juste avant la relecture des identités, les mêmes octets
/// toujours : le fichier gardé changé de droits (ctime changée) ; le fichier à retirer ou le fichier gardé remplacé par
/// renommage (autre inœud), ou réécrit sur place en gardant l'inœud (ctime changée). Dans chaque cas les deux
/// restent, le journal le dit. Une ctime que la machine n'a pas fait avancer laisse le cas non joué, et c'est dit.
#[test]
fn cy_identite_changee_entre_la_comparaison_et_le_retrait_les_deux_gardes() {
    use std::os::unix::fs::MetadataExt;
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let cas: [(&str, bool, fn(&Path), bool); 5] = [
        ("gardé changé de droits", false, cy_changer_les_droits, true),
        ("retiré remplacé par renommage", true, cy_remplacer_par_renommage, false),
        ("gardé remplacé par renommage", false, cy_remplacer_par_renommage, false),
        ("retiré réécrit sur place", true, cy_reecrire_sur_place, true),
        ("gardé réécrit sur place", false, cy_reecrire_sur_place, true),
    ];
    for (i, (nom, du_retire, changer, meme_inoeud)) in cas.into_iter().enumerate() {
        let f = cx_jour(&format!("cy-identite-{i}"));
        let clair = cy_clair(CY_TAILLE);
        let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
        let releve: CyReleve = Default::default();
        cy_crochet_de_la_passe(Some(cy_changer_avant_la_relecture(du_retire, changer, releve.clone())));
        let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
        cy_crochet_de_la_passe(None);
        r.expect("la publication aboutit");
        let (avant, apres) = releve.borrow_mut().take().expect("contrôle : la relecture des identités a été atteinte");
        assert_eq!(avant.ino() == apres.ino(), meme_inoeud, "{nom} : contrôle de l'inœud");
        if meme_inoeud && (avant.ctime(), avant.ctime_nsec()) == (apres.ctime(), apres.ctime_nsec()) {
            crate::tests::canal_de_refus::refuser_de_conclure(module_path!(), "cy_identite_changee_entre_la_comparaison_et_le_retrait_les_deux_gardes", &format!("{nom} : ctime non avancée par la machine, cas NON joué"));
            continue;
        }
        assert_eq!(
            cy_journal(&f),
            vec![cy_ligne_non_etabli(&cy_nom_cote(1), &cy_nom_cote(0), "identité changée depuis la comparaison")],
            "{nom}"
        );
        cy_les_deux_gardes(&f, &garde, &sans_ligne, nom);
    }
}

/// (13) SYNCHRONISATION DU RÉPERTOIRE REFUSÉE APRÈS LE RETRAIT (le crochet rend une erreur à sa place) : le retrait est
/// fait, compté, dit, et le journal dit sa durabilité non établie.
#[test]
fn cy_repertoire_non_synchronise_apres_le_retrait_dit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-sync-repertoire");
    let clair = cy_clair(CY_TAILLE);
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    cy_crochet_de_la_passe(Some(Box::new(|geste: Geste, _r: &Path, _g: &Path| {
        if geste == Geste::SynchronisationDuRepertoire {
            Err(std::io::Error::other("synchronisation du répertoire refusée par le témoin"))
        } else {
            Ok(())
        }
    })));
    let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
    cy_crochet_de_la_passe(None);
    r.expect("la publication aboutit");
    assert_eq!(
        cy_journal(&f),
        vec![
            cy_ligne_retire(&cy_nom_cote(1), &cy_nom_cote(0)),
            format!(
                "[cold] prod/{} seq 0 : synchronisation du répertoire refusée après le retrait de `{}` (synchronisation du répertoire refusée par le témoin) — durabilité du retrait non établie : une coupure peut le faire revenir, la passe suivante le retire de nouveau",
                ymd_from_day(CX_J),
                cy_nom_cote(1)
            ),
        ]
    );
    assert_eq!(cy_lire(cy_cote(&f, 0)), garde, "le fichier gardé intact");
    assert!(!cy_cote(&f, 1).exists(), "le doublon est retiré");
    assert_eq!(cy_plan(&f).doublons_retires, 1, "le retrait fait est compté");
}

/// (14) RELEVÉ DES FICHIERS MIS DE CÔTÉ REFUSÉ (le répertoire passé en `-wx` au crochet de la dernière publication,
/// après la synchronisation de son répertoire) : rien n'est comparé ni retiré, le journal le dit. Sous un compte
/// privilégié : non joué, et dit.
#[test]
fn cy_releve_refuse_les_deux_gardes() {
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-releve-refuse");
    let clair = cy_clair(CY_TAILLE);
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    let dir = cx_p(&f, 0).parent().unwrap().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
    let privilegie = std::fs::read_dir(&dir).is_ok();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    if privilegie {
        crate::tests::canal_de_refus::refuser_de_conclure(module_path!(), "cy_releve_refuse_les_deux_gardes", "compte privilégié : la privation de lecture ne mord pas, scénario NON joué");
        return;
    }
    let seq1 = cx_p(&f, 1);
    {
        let dir = dir.clone();
        cy_crochet_de_publication(Some(Box::new(move |p: &Path| {
            if p == seq1 {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
            }
        })));
    }
    let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
    cy_crochet_de_publication(None);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    r.expect("la publication aboutit");
    assert_eq!(
        cy_journal(&f),
        vec![format!("[cold] prod/{} : fichiers mis de côté non relevés (PermissionDenied) — aucun comparé ni retiré", ymd_from_day(CX_J))]
    );
    cy_les_deux_gardes(&f, &garde, &sans_ligne, "relevé refusé");
}

/// (15) UN FICHIER CHIFFRÉ AU-DESSUS DU PLAFOND SCRYPT (`COLD_SCRYPT_MAX_LOG_N + 1`), même clair, de chaque côté : le
/// déchiffrement de comparaison est refusé avant tout calcul scrypt, c'est un doute, les deux fichiers sont gardés.
/// Un fichier qu'aucune ligne ne désigne peut venir d'un tiers : son facteur ne commande pas la mémoire du démon.
#[test]
fn cy_fichier_au_dessus_du_plafond_scrypt_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    let au_dessus = COLD_SCRYPT_MAX_LOG_N + 1;
    for (cas, cote_garde) in [("fichier gardé au-dessus du plafond", true), ("fichier sans ligne au-dessus du plafond", false)] {
        let f = cx_jour(&format!("cy-plafond-{cote_garde}"));
        let (couteux, nominal) = (cy_chiffre_au_facteur(&clair, &f.pass, au_dessus), cy_chiffre(&clair, &f.pass));
        let (essai, autre) = (f.root.join("essai-du-facteur"), f.root.join("essai-nominal"));
        std::fs::write(&essai, &couteux).unwrap();
        std::fs::write(&autre, &nominal).unwrap();
        let refus = format!(
            "déchiffrement cold {} REFUSÉ : facteur scrypt log_n={au_dessus} au-dessus du plafond log_n={COLD_SCRYPT_MAX_LOG_N}, rien n'est calculé",
            essai.display()
        );
        assert_eq!(cold_decrypt_to_bytes(&essai, &f.pass).unwrap_err(), refus, "la lecture refuse ce facteur et le dit");
        let (fe, fa) = (std::fs::File::open(&essai).unwrap(), std::fs::File::open(&autre).unwrap());
        assert_eq!(super::super::crypto::memes_clairs_octet_pour_octet(&essai, &fe, &autre, &fa, &f.pass), Err(refus.clone()), "la comparaison aussi");
        assert_eq!(super::super::crypto::memes_clairs_octet_pour_octet(&autre, &fa, &essai, &fe, &f.pass), Err(refus), "de chaque côté");
        let (garde, sans_ligne) = if cote_garde { (couteux, nominal) } else { (nominal, couteux) };
        cy_poser_puis_ecrire(&f, &garde, &sans_ligne).expect("la publication aboutit");
        cy_les_deux_gardes(&f, &garde, &sans_ligne, cas);
    }
}

/// `clair` chiffré sous `pass` au facteur scrypt `log_n` (l'écrivain froid chiffre à `COLD_SCRYPT_LOG_N`).
fn cy_chiffre_au_facteur(clair: &[u8], pass: &str, log_n: u8) -> Vec<u8> {
    let mut destinataire = age::scrypt::Recipient::new(age::secrecy::SecretString::from(pass.to_owned()));
    destinataire.set_work_factor(log_n);
    let chiffreur = age::Encryptor::with_recipients(std::iter::once(&destinataire as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = chiffreur.wrap_output(&mut out).unwrap();
    std::io::Write::write_all(&mut w, clair).unwrap();
    w.finish().unwrap();
    out
}

/// (16) UN FICHIER APPARU PENDANT LA PASSE (posé au rang 7, même clair, pendant la comparaison des rangs 0 et 1) n'est
/// pas relevé par cette passe : il attend la suivante, qui le retire (une réécriture du jour la rejoue).
#[test]
fn cy_fichier_apparu_pendant_la_passe_attend_la_suivante() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-apparu");
    let clair = cy_clair(CY_TAILLE);
    let (garde, sans_ligne, apparu) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    {
        let (rang7, apparu) = (cy_cote(&f, 7), apparu.clone());
        cy_crochet_de_comparaison(Some(Box::new(move || {
            if !rang7.exists() {
                std::fs::write(&rang7, &apparu).unwrap();
            }
        })));
    }
    let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
    cy_crochet_de_comparaison(None);
    r.expect("la publication aboutit");
    assert_eq!(cy_lire(cy_cote(&f, 7)), apparu, "le fichier apparu pendant la passe reste");
    assert!(!cy_cote(&f, 1).exists(), "contrôle : le doublon relevé est retiré");
    cx_ecrire(&f).expect("réécriture du jour : la passe suivante");
    assert!(!cy_cote(&f, 7).exists(), "la passe suivante le retire");
    assert_eq!(cy_lire(cy_cote(&f, 0)), garde, "le rang 0 reste");
    assert_eq!(
        cy_journal(&f),
        vec![cy_ligne_retire(&cy_nom_cote(1), &cy_nom_cote(0)), cy_ligne_retire(&cy_nom_cote(7), &cy_nom_cote(0))]
    );
}

// ---- (D) LES CANDIDATS, LE NOM GARDÉ ---------------------------------------------------------------------------------

/// (17) LE NOM GARDÉ EST LE PLUS PETIT RANG ÉGAL, ÉPINGLÉ AU-DELÀ DU RANG 0 : un autre clair au rang 0, le même clair aux
/// rangs 1 et 2. Le rang 2 est retiré, le rang 1 reste et le journal le nomme ; le rang 0 intact ; un retrait compté.
#[test]
fn cy_nom_garde_au_dela_du_rang_zero() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-rang-un");
    let clair = cy_clair(CY_TAILLE);
    let (rang0, rang1, rang2) = (cy_chiffre(&cy_clair_de(CY_TAILLE / 2, 0x1234_5678), &f.pass), cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    for (rang, octets) in [(0, &rang0), (1, &rang1), (2, &rang2)] {
        std::fs::write(cy_cote(&f, rang), octets).unwrap();
    }
    cx_ecrire(&f).expect("la publication aboutit");
    assert_eq!((cy_lire(cy_cote(&f, 0)), cy_lire(cy_cote(&f, 1))), (rang0, rang1), "rangs 0 et 1 intacts");
    assert!(!cy_cote(&f, 2).exists(), "le rang 2 est retiré");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(2), &cy_nom_cote(1))], "le journal nomme le rang 1");
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (2, 1), "{:?}", c.aveux());
}

/// (18) LE RANG EST NUMÉRIQUE, PAS L'ORDRE DES NOMS : le même clair aux rangs 9 et 10 (`-10` précède `-9` dans l'ordre
/// des noms). Le rang 10 est retiré, le rang 9 reste.
#[test]
fn cy_rang_numerique_le_rang_neuf_reste_devant_le_rang_dix() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-rang-numerique");
    let clair = cy_clair(CY_TAILLE);
    let (rang9, rang10) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    std::fs::write(cy_cote(&f, 9), &rang9).unwrap();
    std::fs::write(cy_cote(&f, 10), &rang10).unwrap();
    cx_ecrire(&f).expect("la publication aboutit");
    assert_eq!(cy_lire(cy_cote(&f, 9)), rang9, "le rang 9 reste");
    assert!(!cy_cote(&f, 10).exists(), "le rang 10 est retiré");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(10), &cy_nom_cote(9))]);
}

/// (19) CE QUI N'EST PAS UN CANDIDAT : un fichier mis de côté d'un AUTRE jour-file (`seq 1`) du même clair ; un LIEN au
/// rang 0 vers un fichier du même clair. Le fichier sans ligne est mis de côté dans les deux cas, rien n'est retiré,
/// la cible du lien est intacte.
#[test]
fn cy_autre_jour_file_et_lien_jamais_candidats() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    let f = cx_jour("cy-autre-jour-file");
    let (autre_jour_file, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    let cote_seq1 = chemin_mis_de_cote(&cx_p(&f, 1), 0);
    std::fs::write(&cote_seq1, &autre_jour_file).unwrap();
    std::fs::write(cx_p(&f, 0), &sans_ligne).unwrap();
    cx_ecrire(&f).expect("la publication aboutit");
    assert_eq!(cy_lire(&cote_seq1), autre_jour_file, "le fichier de seq 1 intact");
    assert_eq!(cy_lire(cy_cote(&f, 0)), sans_ligne, "le fichier sans ligne de seq 0 est mis de côté");
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (2, 0), "{:?}", c.aveux());
    let f = cx_jour("cy-lien");
    let cible = f.root.join("hors-du-repertoire-froid");
    let (vise, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    std::fs::write(&cible, &vise).unwrap();
    std::os::unix::fs::symlink(&cible, cy_cote(&f, 0)).unwrap();
    std::fs::write(cx_p(&f, 0), &sans_ligne).unwrap();
    cx_ecrire(&f).expect("la publication aboutit");
    assert!(std::fs::symlink_metadata(cy_cote(&f, 0)).unwrap().file_type().is_symlink(), "le lien reste au rang 0");
    assert_eq!(cy_lire(&cible), vise, "la cible du lien intacte");
    assert_eq!(cy_lire(cy_cote(&f, 1)), sans_ligne, "le fichier sans ligne est mis de côté au rang 1");
    assert_eq!(cy_plan(&f).doublons_retires, 0);
}

/// (20) UN LIEN AU NOM FINAL vers un fichier du même clair qu'un fichier déjà mis de côté : mis de côté comme avant (le
/// lien lui-même), jamais comparé ni retiré, sa cible intacte.
#[test]
fn cy_lien_au_nom_final_mis_de_cote_jamais_retire() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    let f = cx_jour("cy-lien-final");
    let (garde, vise) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    let cible = f.root.join("hors-du-repertoire-froid");
    std::fs::write(&cible, &vise).unwrap();
    std::fs::write(cy_cote(&f, 0), &garde).unwrap();
    std::os::unix::fs::symlink(&cible, cx_p(&f, 0)).unwrap();
    cx_ecrire(&f).expect("la publication aboutit");
    assert_eq!(cy_lire(cy_cote(&f, 0)), garde, "le rang 0 intact");
    assert!(std::fs::symlink_metadata(cy_cote(&f, 1)).unwrap().file_type().is_symlink(), "le lien est mis de côté au rang 1");
    assert_eq!(cy_lire(&cible), vise, "la cible du lien intacte");
    assert_eq!(cy_plan(&f).doublons_retires, 0);
}

/// (21) UN FICHIER NON RÉGULIER SOUS UN NOM DE MISE DE CÔTÉ (un tube nommé au rang 0, un répertoire au rang 3) n'est
/// jamais ouvert ni retiré, et la passe ne s'y arrête pas (un tube ouvert en lecture attendrait un écrivain) : le même
/// clair aux rangs 1 et 2, le rang 2 retiré.
#[test]
fn cy_fichier_non_regulier_jamais_candidat() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-non-regulier");
    let clair = cy_clair(CY_TAILLE);
    let tube = std::ffi::CString::new(cy_cote(&f, 0).to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(tube.as_ptr(), 0o600) }, 0, "contrôle : tube nommé posé au rang 0");
    std::fs::create_dir(cy_cote(&f, 3)).unwrap();
    let (rang1, rang2) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    std::fs::write(cy_cote(&f, 1), &rang1).unwrap();
    std::fs::write(cy_cote(&f, 2), &rang2).unwrap();
    cx_ecrire(&f).expect("la publication aboutit");
    assert!(!std::fs::symlink_metadata(cy_cote(&f, 0)).unwrap().file_type().is_file(), "le tube reste au rang 0");
    assert!(cy_cote(&f, 3).is_dir(), "le répertoire reste au rang 3");
    assert_eq!(cy_lire(cy_cote(&f, 1)), rang1, "le rang 1 reste");
    assert!(!cy_cote(&f, 2).exists(), "le rang 2 est retiré");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(2), &cy_nom_cote(1))]);
}

/// (22) UN NOM VOISIN N'EST JAMAIS UN CANDIDAT : des fichiers réguliers du même clair nommés `<nom final>.mis-de-cote-`
/// (sans rang), `<nom final>.mis-de-cote-0.bak` (rang suivi d'autre chose) et `<nom final>.mis-de-cote-01` (rang écrit
/// avec un zéro de tête) commencent comme un nom de mise de côté sans en être un. Le fichier sans ligne est mis de côté
/// au rang 0 et n'est jamais retiré, les voisins intacts, le plan compte un fichier mis de côté et aucun doublon.
#[test]
fn cy_nom_voisin_d_un_nom_de_mise_de_cote_jamais_candidat() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-nom-voisin");
    let clair = cy_clair(CY_TAILLE);
    let nom_final = cx_p(&f, 0).file_name().unwrap().to_string_lossy().into_owned();
    let voisins: Vec<(PathBuf, Vec<u8>)> = [format!("{nom_final}.mis-de-cote-"), format!("{nom_final}.mis-de-cote-0.bak"), format!("{nom_final}.mis-de-cote-01")]
        .into_iter()
        .map(|nom| (cx_p(&f, 0).with_file_name(nom), cy_chiffre(&clair, &f.pass)))
        .collect();
    for (p, octets) in &voisins {
        std::fs::write(p, octets).unwrap();
    }
    let sans_ligne = cy_chiffre(&clair, &f.pass);
    std::fs::write(cx_p(&f, 0), &sans_ligne).unwrap();
    cx_ecrire(&f).expect("la publication aboutit");
    assert_eq!(cy_lire(cy_cote(&f, 0)), sans_ligne, "le fichier sans ligne est mis de côté au rang 0, jamais retiré");
    for (p, octets) in &voisins {
        assert_eq!(&cy_lire(p), octets, "voisin {} intact", p.display());
    }
    assert!(cy_journal(&f).is_empty(), "rien comparé à un voisin");
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (2, 0), "le voisin au zéro de tête est compté par le plan, jamais retiré : {:?}", c.aveux());
}

// ---- (E) LA PASSE NE TIENT NI LE VERROU DE L'ÉCRIVAIN NI UNE TRANSACTION --------------------------------------------

/// (23) PENDANT CHAQUE COMPARAISON, le crochet prend le verrou de l'écrivain (sans attendre : il est libre), constate
/// qu'aucune transaction n'y est ouverte, et écrit une ligne dans la base. Les écritures sont toutes là après la passe.
#[test]
fn cy_la_passe_ne_tient_ni_le_verrou_ni_une_transaction() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-hors-verrou");
    f.db.lock().execute_batch("CREATE TABLE cy_ecrit_pendant_la_comparaison(n INTEGER)").unwrap();
    let clair = cy_clair(CY_TAILLE);
    let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    let ecrits = std::rc::Rc::new(std::cell::Cell::new(0i64));
    {
        let (db, ecrits) = (f.db.clone(), ecrits.clone());
        cy_crochet_de_comparaison(Some(Box::new(move || {
            let conn = db.try_lock().expect("le verrou de l'écrivain est libre pendant la comparaison");
            assert!(conn.is_autocommit(), "aucune transaction ouverte sur l'écrivain pendant la comparaison");
            conn.execute("INSERT INTO cy_ecrit_pendant_la_comparaison(n) VALUES (1)", []).expect("l'écrivain écrit pendant la comparaison");
            ecrits.set(ecrits.get() + 1);
        })));
    }
    let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
    cy_crochet_de_comparaison(None);
    r.expect("la publication aboutit");
    assert!(ecrits.get() > 0, "contrôle : la passe a comparé");
    let lus: i64 = f.db.lock().query_row("SELECT COUNT(*) FROM cy_ecrit_pendant_la_comparaison", [], |r| r.get(0)).unwrap();
    assert_eq!(lus, ecrits.get(), "chaque écriture faite pendant une comparaison est validée");
    assert!(!cy_cote(&f, 1).exists(), "contrôle : le doublon est retiré");
}

// ---- (F) LE JOUR-FILE SCELLÉ EST UN CANDIDAT À GARDER ---------------------------------------------------------------

/// Un jour vieilli, puis au rang 0 de `seq 0` un autre chiffrement du clair du jour-file scellé.
fn cy_froid_et_double_du_scelle(tag: &str) -> Cx {
    let f = cx_froid(tag);
    let clair_scelle = cold_decrypt_to_bytes(&cx_p(&f, 0), &f.pass).unwrap();
    std::fs::write(cy_cote(&f, 0), cy_chiffre(&clair_scelle, &f.pass)).unwrap();
    f
}

/// La ligne `cold_seal` de `seq 0`, champ par champ.
fn cy_ligne_seq0(f: &Cx) -> (i64, bool, i64, i64, i64, i64, i64, i64, bool, Option<Condense>) {
    let s = cx_seals_valides(f).into_iter().find(|s| s.seq == 0).expect("contrôle : ligne de seq 0");
    (s.expected, s.purged, s.max_id, s.ts_min, s.ts_max, s.lo_ts, s.lo_id, s.hi_id, s.last_file, s.condense)
}

/// (24) UN FICHIER MIS DE CÔTÉ AU CLAIR DU JOUR-FILE SCELLÉ (ligne présente, condensé concordant) est retiré par la passe
/// (jouée par l'écrivain sur ce jour) ; le jour-file scellé intact : mêmes octets, même inœud, même ligne. Le journal
/// nomme le jour-file scellé comme gardé ; un retrait compté.
#[test]
fn cy_mis_de_cote_egal_au_jour_scelle_retire_le_scelle_intact() {
    use std::os::unix::fs::MetadataExt;
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cy_froid_et_double_du_scelle("cy-egal-au-scelle");
    let (octets, inoeud, ligne) = (cy_lire(cx_p(&f, 0)), std::fs::metadata(cx_p(&f, 0)).unwrap().ino(), cy_ligne_seq0(&f));
    cx_ecrire(&f).expect("l'écrivain joue la passe du jour");
    assert!(!cy_cote(&f, 0).exists(), "le double du jour-file scellé est retiré");
    assert_eq!(cy_lire(cx_p(&f, 0)), octets, "le jour-file scellé garde ses octets");
    assert_eq!(std::fs::metadata(cx_p(&f, 0)).unwrap().ino(), inoeud, "ni renommé ni remplacé");
    assert_eq!(cy_ligne_seq0(&f), ligne, "sa ligne inchangée");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(0), &cy_nom_final())]);
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (0, 1), "{:?}", c.aveux());
}

/// (25) LE JOUR-FILE SCELLÉ N'EST UN FICHIER À GARDER QUE SI SA LIGNE LE LIE : (a) condensé discordant, (b) condensé
/// absent (scellé avant le condensé), (c) aucune ligne au nom final. Le double de son clair n'est jamais retiré, rien
/// n'est compté ni dit.
#[test]
fn cy_jour_scelle_sans_lien_jamais_garde() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let cas = [
        ("condensé discordant", "UPDATE cold_seal SET condense = zeroblob(32) WHERE env_id='prod' AND day=?1 AND seq=0"),
        ("condensé absent", "UPDATE cold_seal SET condense = NULL WHERE env_id='prod' AND day=?1 AND seq=0"),
        ("aucune ligne", "DELETE FROM cold_seal WHERE env_id='prod' AND day=?1 AND seq=0"),
    ];
    for (i, (nom, sql)) in cas.into_iter().enumerate() {
        let f = cy_froid_et_double_du_scelle(&format!("cy-scelle-sans-lien-{i}"));
        let double = cy_lire(cy_cote(&f, 0));
        assert_eq!(f.db.lock().execute(sql, params![CX_J]).unwrap(), 1, "{nom} : contrôle");
        cx_ecrire(&f).expect("l'écrivain joue la passe du jour");
        assert_eq!(cy_lire(cy_cote(&f, 0)), double, "{nom} : le double reste, à l'octet");
        assert!(cy_journal(&f).is_empty(), "{nom} : rien comparé au jour-file");
        assert_eq!(cy_plan(&f).doublons_retires, 0, "{nom}");
    }
}

// ---- (G) UN ARRÊT PENDANT LA PASSE NE PERD RIEN ---------------------------------------------------------------------

/// (26) ARRÊT ENTRE LA SYNCHRONISATION DU FICHIER GARDÉ ET LE RETRAIT (panique au crochet du retrait) : les deux fichiers
/// restent, la fin de la phase d'écriture n'est pas validée ; la reprise par le vieillissement réel rejoue la passe, qui
/// retire le double, et le jour finit de vieillir.
#[test]
fn cy_arret_avant_le_retrait_la_passe_suivante_finit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-arret-avant-retrait");
    cy_arreter_la_publication(&f);
    let laisse = cy_lire(cx_p(&f, 0));
    cy_crochet_de_la_passe(Some(Box::new(|geste: Geste, _r: &Path, _g: &Path| {
        if geste == Geste::Retrait {
            panic!("arrêt simulé avant le retrait");
        }
        Ok(())
    })));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cx_ecrire(&f)));
    cy_crochet_de_la_passe(None);
    assert!(r.is_err(), "contrôle : arrêt au crochet du retrait");
    assert_eq!(cy_lire(cy_cote(&f, 0)), laisse, "le fichier mis de côté reste, à l'octet");
    let scelle = cy_lire(cx_p(&f, 0));
    assert!(cx_seals_valides(&f).iter().all(|s| !s.last_file), "la fin de la phase d'écriture n'est pas validée");
    assert_eq!(cy_plan(&f).doublons_retires, 0, "rien compté");
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert!(!cy_cote(&f, 0).exists(), "la passe suivante retire le double");
    assert_eq!(cy_lire(cx_p(&f, 0)), scelle, "le jour-file scellé intact");
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "le jour finit de vieillir");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(0), &cy_nom_final())]);
}

/// (27) ARRÊT ENTRE LE RETRAIT ET LA SYNCHRONISATION DU RÉPERTOIRE (panique au crochet de cette synchronisation) : le
/// retrait est fait et compté, le jour-file scellé intact. Une coupure à cet instant peut faire revenir le fichier
/// retiré : il est remis tel quel, et la reprise le retire de nouveau. Rien n'est perdu.
#[test]
fn cy_arret_apres_le_retrait_la_passe_suivante_finit() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-arret-apres-retrait");
    cy_arreter_la_publication(&f);
    let laisse = cy_lire(cx_p(&f, 0));
    cy_crochet_de_la_passe(Some(Box::new(|geste: Geste, _r: &Path, _g: &Path| {
        if geste == Geste::SynchronisationDuRepertoire {
            panic!("arrêt simulé avant la synchronisation du répertoire");
        }
        Ok(())
    })));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cx_ecrire(&f)));
    cy_crochet_de_la_passe(None);
    assert!(r.is_err(), "contrôle : arrêt au crochet de la synchronisation du répertoire");
    assert!(!cy_cote(&f, 0).exists(), "le retrait est fait");
    let scelle = cy_lire(cx_p(&f, 0));
    assert!(cx_seals_valides(&f).iter().all(|s| !s.last_file), "la fin de la phase d'écriture n'est pas validée");
    assert_eq!(cy_plan(&f).doublons_retires, 1, "le retrait fait est compté");
    std::fs::write(cy_cote(&f, 0), &laisse).unwrap();
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert!(!cy_cote(&f, 0).exists(), "le fichier revenu est retiré de nouveau");
    assert_eq!(cy_lire(cx_p(&f, 0)), scelle, "le jour-file scellé intact");
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "le jour finit de vieillir");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(0), &cy_nom_final()), cy_ligne_retire(&cy_nom_cote(0), &cy_nom_final())]);
}

// ---- (H) LA DESTINATION DE L'ESCROW LOCAL : MESURÉE, RIEN N'Y CHANGE --------------------------------------------------

/// (28) UNE COPIE D'UN AUTRE CONTENU SOUS LA CLÉ, TROIS PASSAGES : mise de côté au premier passage seulement (la recopie
/// note le contenu établi), jamais aux suivants ; un seul nom mis de côté à la destination.
#[test]
fn cy_escrow_copie_d_un_autre_contenu_mise_de_cote_une_seule_fois() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_froid("cy-escrow-passages");
    let destination = f.root.join("backups");
    let copie0 = destination.join(cx_cle(0));
    std::fs::create_dir_all(copie0.parent().unwrap()).unwrap();
    std::fs::write(&copie0, b"autre contenu distant").unwrap();
    let recopies: Vec<usize> = (0..3).map(|_| cx_escrow(&f, &destination).recopies).collect();
    assert_eq!(recopies, vec![1, 0, 0], "une recopie au premier passage seulement");
    assert_eq!(cy_lire(chemin_mis_de_cote(&copie0, 0)), b"autre contenu distant");
    assert!(!chemin_mis_de_cote(&copie0, 1).exists(), "rien de plus mis de côté aux passages suivants");
    assert_eq!(cy_lire(&copie0), cy_lire(cx_p(&f, 0)), "la clé porte le fichier scellé");
}

/// (29) ARRÊTS DE L'ÉCRIVAIN ENTRE LE RENOMMAGE ET LA LIGNE, UN PASSAGE D'ESCROW APRÈS CHACUN, puis la reprise et deux
/// passages : un fichier sans ligne n'est jamais copié, rien n'est jamais mis de côté à la destination, la clé finit par
/// porter le fichier scellé.
#[test]
fn cy_escrow_arrets_de_l_ecrivain_rien_mis_de_cote_a_la_destination() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-escrow-arrets");
    let destination = f.root.join("backups");
    let mis_de_cote_a_la_destination = || -> usize {
        let rep = destination.join("cold/default/prod");
        std::fs::read_dir(&rep)
            .map(|it| it.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.contains(SUFFIXE_MIS_DE_COTE)).count())
            .unwrap_or(0)
    };
    for arret in 0..3 {
        cy_arreter_la_publication(&f);
        let e = cx_escrow(&f, &destination);
        assert_eq!((e.copies, e.recopies), (0, 0), "arrêt {arret} : {}", e.phrase());
        assert!(!destination.join(cx_cle(0)).exists(), "arrêt {arret} : un fichier sans ligne n'est jamais copié");
        assert_eq!(mis_de_cote_a_la_destination(), 0, "arrêt {arret}");
    }
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    let copies: Vec<usize> = (0..2).map(|_| cx_escrow(&f, &destination).copies).collect();
    assert_eq!(copies, vec![2, 0]);
    assert_eq!(mis_de_cote_a_la_destination(), 0, "rien mis de côté à la destination");
    assert_eq!(cy_lire(destination.join(cx_cle(0))), cy_lire(cx_p(&f, 0)), "la clé porte le fichier scellé");
}

// ---- (I) LE COMPTE ET LE JOURNAL ------------------------------------------------------------------------------------

/// (30) LE COMPTE DES DOUBLONS RETIRÉS EST TENU PAR RACINE FROIDE (une racine par tenant) : un doublon retiré sous la
/// racine A n'est jamais annoncé par le plan de la racine B, même relevé en premier ; le plan de A le dit.
#[test]
fn cy_doublons_retires_comptes_par_racine_froide() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let clair = cy_clair(CY_TAILLE);
    let a = cx_jour("cy-racine-a");
    let b = cx_jour("cy-racine-b");
    assert_ne!(a.cold, b.cold, "contrôle : deux racines froides");
    cy_poser_puis_ecrire(&a, &cy_chiffre(&clair, &a.pass), &cy_chiffre(&clair, &a.pass)).expect("la publication aboutit");
    assert!(!cy_cote(&a, 1).exists(), "contrôle : doublon retiré sous A");
    assert_eq!(cy_plan(&b).doublons_retires, 0, "le plan de B n'annonce pas le retrait fait sous A");
    assert_eq!(cy_plan(&a).doublons_retires, 1, "le plan de A le dit");
}

/// (31) TABLE `cold_seal` ABSENTE AU MOMENT DU PLAN : les doublons retirés y sont relevés et remis à zéro comme
/// ailleurs (un doublon retiré, puis la table supprimée, puis deux plans).
#[test]
fn cy_plan_sans_table_cold_seal_releve_les_doublons() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-sans-table");
    let clair = cy_clair(CY_TAILLE);
    cy_poser_puis_ecrire(&f, &cy_chiffre(&clair, &f.pass), &cy_chiffre(&clair, &f.pass)).expect("la publication aboutit");
    f.db.lock().execute_batch("DROP TABLE cold_seal").unwrap();
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (1, 1), "branche de la table absente : {:?}", c.aveux());
    assert_eq!(cy_plan(&f).doublons_retires, 0, "relevé une fois, remis à zéro");
}

/// (32) LE RETRAIT EST DIT SUR LA SORTIE D'ERREUR, au journal `[cold]`, avec le nom gardé : une ligne et une seule, à la
/// lettre, lue sur le stderr d'un sous-processus ; la mise de côté d'un contenu distinct n'écrit aucune ligne de
/// retrait.
#[test]
fn cy_retrait_dit_au_journal_avec_le_nom_garde() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    const ENFANT: &str = "CY_ENFANT_JOURNAL_DU_RETRAIT";
    const PHASE: &str = "CY-PHASE:";
    const RETIRE: &str = "DOUBLON RETIRÉ";
    if std::env::var(ENFANT).is_ok() {
        let clair = cy_clair(CY_TAILLE);
        eprintln!("{PHASE}doublon");
        let f = cx_jour("cy-journal-doublon");
        cy_poser_puis_ecrire(&f, &cy_chiffre(&clair, &f.pass), &cy_chiffre(&clair, &f.pass)).expect("la publication aboutit");
        assert!(!cy_cote(&f, 1).exists(), "contrôle : doublon retiré");
        eprintln!("{PHASE}distinct");
        let f = cx_jour("cy-journal-distinct");
        cy_poser_puis_ecrire(&f, &cy_chiffre(&clair, &f.pass), &cy_chiffre(&clair[..CY_TAILLE - 1], &f.pass)).expect("la publication aboutit");
        assert!(cy_cote(&f, 1).exists(), "contrôle : contenu distinct mis de côté");
        eprintln!("{PHASE}fin");
        return;
    }
    let nom = format!("{}::cy_retrait_dit_au_journal_avec_le_nom_garde", module_path!().split_once("::").unwrap().1);
    let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
        .args(["--exact", "--nocapture", "--test-threads=1", &nom])
        .env(ENFANT, "1")
        .output()
        .expect("ré-exécution du binaire de test");
    let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
    assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "contrôle : l'enfant a joué le témoin : {stdout}");
    let phase = |nom: &str| -> Vec<String> {
        let debut = stderr.split_once(&format!("{PHASE}{nom}")).unwrap_or_else(|| panic!("contrôle : phase {nom} : {stderr}")).1;
        let corps = debut.split_once(PHASE).map(|(c, _)| c).unwrap_or(debut);
        corps.lines().filter(|l| l.starts_with("[cold] ") && l.contains(RETIRE)).map(str::to_string).collect()
    };
    assert_eq!(phase("doublon"), vec![cy_ligne_retire(&cy_nom_cote(1), &cy_nom_cote(0))], "une ligne de retrait, à la lettre");
    assert!(phase("distinct").is_empty(), "un contenu distinct n'écrit aucune ligne de retrait");
}

// ---- (J) CHAQUE JOUR-FILE EST COMPARÉ À SA PROPRE LIGNE ; UN DOUTE À L'ÉTAPE 1 N'ÉCARTE PAS L'ÉTAPE 2 ---------------

/// (33) ARRÊT ENTRE LE RENOMMAGE ET LA LIGNE À LA PUBLICATION DE `seq 1` (le jour en a deux) : `seq 0` est scellé, le
/// fichier de `seq 1` reste au nom final sans ligne. La reprise par le vieillissement réel le met de côté au rang 0 de
/// `seq 1`, publie `seq 1`, puis la passe le compare au jour-file scellé de `seq 1` — sa ligne, son condensé — et le
/// retire. Aucun fichier mis de côté ne reste, sous aucun des deux jours-files.
#[test]
fn cy_arret_a_la_publication_de_seq1_le_mis_de_cote_retire_contre_son_propre_jour_file() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-arret-seq1");
    let p1 = cx_p(&f, 1);
    let vise = p1.clone();
    cy_crochet_de_publication(Some(Box::new(move |p: &Path| {
        if p == vise {
            panic!("arrêt simulé entre le renommage et la ligne de seq 1");
        }
    })));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cx_ecrire(&f)));
    cy_crochet_de_publication(None);
    assert!(r.is_err(), "contrôle : arrêt au crochet de publication de seq 1");
    assert_eq!(cx_seals_valides(&f).iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0], "contrôle : seq 0 scellé, seq 1 sans ligne");
    assert!(p1.exists(), "contrôle : le fichier de seq 1 au nom final");
    cold_age_run(&f.db, &f.dbp, &f.conf, n_now(), RET_DAYS);
    assert_eq!(count_hot_day(&f.db, "prod", CX_J), 0, "la reprise vieillit le jour");
    assert_eq!(cx_seals_valides(&f).iter().map(|s| s.seq).collect::<Vec<_>>(), vec![0, 1]);
    assert!(!chemin_mis_de_cote(&p1, 0).exists(), "le fichier mis de côté de seq 1 est retiré");
    assert!(!chemin_mis_de_cote(&p1, 1).exists() && !cy_cote(&f, 0).exists(), "aucun autre fichier mis de côté");
    let ymd = ymd_from_day(CX_J);
    assert_eq!(
        cy_journal(&f),
        vec![format!(
            "[cold] prod/{ymd} seq 1 : `{ymd}-0001.parquet.mis-de-cote-0`, mis de côté, a, déchiffré, le contenu octet pour octet de `{ymd}-0001.parquet` — DOUBLON RETIRÉ, `{ymd}-0001.parquet` reste"
        )]
    );
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (0, 1), "{:?}", c.aveux());
}

/// (34) UN DOUBLON DONT LE RETRAIT N'EST PAS ÉTABLI À L'ÉTAPE 1 RESTE CANDIDAT À L'ÉTAPE 2 : les rangs 0 et 1, deux
/// chiffrements du clair du jour-file scellé ; la synchronisation du fichier gardé est refusée une fois, au premier
/// retrait (le rang 1 contre le rang 0). Le rang 1 reste donc après l'étape 1, puis l'étape 2 retire le rang 0 et le
/// rang 1 contre le jour-file scellé. Le journal dit les trois, dans l'ordre ; deux retraits comptés.
#[test]
fn cy_doublon_non_retire_a_l_etape_1_compare_ensuite_au_jour_file_scelle() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cy_froid_et_double_du_scelle("cy-doute-etape-1-puis-scelle");
    let clair_scelle = cold_decrypt_to_bytes(&cx_p(&f, 0), &f.pass).unwrap();
    std::fs::write(cy_cote(&f, 1), cy_chiffre(&clair_scelle, &f.pass)).unwrap();
    let scelle = cy_lire(cx_p(&f, 0));
    let mut refus = 1;
    cy_crochet_de_la_passe(Some(Box::new(move |geste: Geste, _r: &Path, _g: &Path| {
        if geste == Geste::SynchronisationDuGarde && refus > 0 {
            refus -= 1;
            return Err(std::io::Error::other("synchronisation refusée une fois par le témoin"));
        }
        Ok(())
    })));
    let r = cx_ecrire(&f);
    cy_crochet_de_la_passe(None);
    r.expect("l'écrivain joue la passe du jour");
    assert_eq!(
        cy_journal(&f),
        vec![
            cy_ligne_non_etabli(&cy_nom_cote(1), &cy_nom_cote(0), "synchronisation refusée une fois par le témoin"),
            cy_ligne_retire(&cy_nom_cote(0), &cy_nom_final()),
            cy_ligne_retire(&cy_nom_cote(1), &cy_nom_final()),
        ]
    );
    assert!(!cy_cote(&f, 0).exists() && !cy_cote(&f, 1).exists(), "les deux doubles du jour-file scellé sont retirés");
    assert_eq!(cy_lire(cx_p(&f, 0)), scelle, "le jour-file scellé intact");
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (0, 2), "{:?}", c.aveux());
}

/// (35) DEUX FICHIERS ÉGAUX RESTENT APRÈS L'ÉTAPE 1, PUIS UN TROISIÈME ÉGAL : LE PLUS PETIT RANG EST LE NOM GARDÉ. Le
/// même clair aux rangs 0, 1 et 2 ; la synchronisation du fichier gardé est refusée une fois, au premier retrait (le
/// rang 1 contre le rang 0) : le rang 1 reste. Le rang 2 est ensuite égal aux deux fichiers qui restent ; il est
/// retiré contre le rang 0, que le journal nomme. Les rangs 0 et 1 intacts ; un retrait compté.
#[test]
fn cy_deux_egaux_restes_apres_l_etape_1_le_troisieme_garde_le_plus_petit_rang() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-deux-egaux-restes");
    let clair = cy_clair(CY_TAILLE);
    let (rang0, rang1, rang2) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
    for (rang, octets) in [(0, &rang0), (1, &rang1), (2, &rang2)] {
        std::fs::write(cy_cote(&f, rang), octets).unwrap();
    }
    let mut refus = 1;
    cy_crochet_de_la_passe(Some(Box::new(move |geste: Geste, _r: &Path, _g: &Path| {
        if geste == Geste::SynchronisationDuGarde && refus > 0 {
            refus -= 1;
            return Err(std::io::Error::other("synchronisation refusée une fois par le témoin"));
        }
        Ok(())
    })));
    let r = cx_ecrire(&f);
    cy_crochet_de_la_passe(None);
    r.expect("l'écrivain joue la passe du jour");
    let ymd = ymd_from_day(CX_J);
    assert_eq!(
        cy_journal(&f),
        vec![
            format!(
                "[cold] prod/{ymd} seq 0 : `{ymd}-0000.parquet.mis-de-cote-1` a, déchiffré, le contenu de `{ymd}-0000.parquet.mis-de-cote-0`, mais le retrait n'est pas établi (synchronisation refusée une fois par le témoin) — les deux restent"
            ),
            format!(
                "[cold] prod/{ymd} seq 0 : `{ymd}-0000.parquet.mis-de-cote-2`, mis de côté, a, déchiffré, le contenu octet pour octet de `{ymd}-0000.parquet.mis-de-cote-0` — DOUBLON RETIRÉ, `{ymd}-0000.parquet.mis-de-cote-0` reste"
            ),
        ],
        "le rang 2 est retiré contre le rang 0, le plus petit rang égal qui reste"
    );
    assert_eq!((cy_lire(cy_cote(&f, 0)), cy_lire(cy_cote(&f, 1))), (rang0, rang1), "rangs 0 et 1 intacts");
    assert!(!cy_cote(&f, 2).exists(), "le rang 2 est retiré");
    let c = cy_plan(&f);
    assert_eq!((c.mis_de_cote, c.doublons_retires), (2, 1), "{:?}", c.aveux());
}

/// (36) UN INDEX NON LU NE RELÈVE PAS LE COMPTE DES DOUBLONS RETIRÉS : un retrait sous la racine froide ; puis un plan
/// sur une connexion dont la table `cold_seal` a un schéma inattendu (index non lu, plan vide) ; puis un plan normal,
/// qui dit le retrait ; le plan d'après n'en dit plus (relevé une seule fois).
#[test]
fn cy_index_non_lu_ne_releve_pas_le_compte_des_doublons() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    let f = cx_jour("cy-index-non-lu");
    let clair = cy_clair(CY_TAILLE);
    cy_poser_puis_ecrire(&f, &cy_chiffre(&clair, &f.pass), &cy_chiffre(&clair, &f.pass)).expect("la publication aboutit");
    assert!(!cy_cote(&f, 1).exists(), "contrôle : un doublon retiré");
    assert_eq!(cy_journal(&f), vec![cy_ligne_retire(&cy_nom_cote(1), &cy_nom_cote(0))], "contrôle : le retrait est dit");
    let non_lu = Connection::open_in_memory().unwrap();
    non_lu
        .execute_batch("CREATE TABLE cold_seal(env_id TEXT NOT NULL, day INTEGER NOT NULL); INSERT INTO cold_seal VALUES('prod', 19000)")
        .unwrap();
    let plan = cold_backup_plan(&non_lu, &f.conf, n_now(), &f.cold, "default", &HashSet::new());
    assert!(plan.etat.index_non_lu.is_some(), "contrôle : l'index est non lu, et c'est dit");
    assert_eq!(plan.contenu.doublons_retires, 0, "index non lu : le plan vide ne dit aucun doublon");
    let c = cy_plan(&f);
    assert_eq!(c.doublons_retires, 1, "le plan qui lit l'index dit le retrait que le plan non lu n'a pas relevé : {:?}", c.aveux());
    assert_eq!(cy_plan(&f).doublons_retires, 0, "relevé une seule fois, remis à zéro");
}

/// Le mot `AUDIT_ARCH_*` de l'architecture de compilation, que le noyau inscrit dans chaque appel système filtré par
/// seccomp ; `None` hors Linux x86_64 ou aarch64 (aucun filtre posé).
fn cy_arch_seccomp() -> Option<u32> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(0xC000_003E)
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some(0xC000_00B7)
    } else {
        None
    }
}

/// Pose, sur le FIL APPELANT seulement (sans `SECCOMP_FILTER_FLAG_TSYNC`), un filtre seccomp qui fait échouer
/// `fsync` et `fdatasync` sur le descripteur `fd` avec `ENOTRECOVERABLE` (aucune erreur qu'un disque rende) ; tout
/// autre appel passe. Irréversible : réservé à un processus enfant jetable.
#[cfg(target_os = "linux")]
fn cy_refuser_la_synchronisation_du_descripteur(fd: i32, arch: u32) -> std::io::Result<()> {
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    let instr = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let mut filtre = [
        instr(LD_W_ABS, 0, 0, 4),
        instr(JEQ_K, 0, 6, arch),
        instr(LD_W_ABS, 0, 0, 0),
        instr(JEQ_K, 1, 0, libc::SYS_fsync as u32),
        instr(JEQ_K, 0, 3, libc::SYS_fdatasync as u32),
        instr(LD_W_ABS, 0, 0, 16),
        instr(JEQ_K, 0, 1, fd as u32),
        instr(RET_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOTRECOVERABLE as u32),
        instr(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let programme = libc::sock_fprog { len: filtre.len() as libc::c_ushort, filter: filtre.as_mut_ptr() };
    // SAFETY : deux prctl documentés ; `programme` et `filtre` vivent jusqu'au retour, le noyau copie le filtre.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &programme as *const libc::sock_fprog as libc::c_ulong) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn cy_refuser_la_synchronisation_du_descripteur(_fd: i32, _arch: u32) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Les descripteurs ouverts de ce processus qui désignent `chemin` (lus sous `/proc/self/fd`).
fn cy_descripteurs_de(chemin: &Path) -> Vec<i32> {
    let cible = std::fs::canonicalize(chemin).unwrap();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| std::fs::read_link(e.path()).ok().as_deref() == Some(cible.as_path()))
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
        .collect()
}

/// (37) LA SYNCHRONISATION RÉELLE DU FICHIER GARDÉ A LIEU, SUR SON DESCRIPTEUR, ET SON REFUS GARDE : dans un processus
/// enfant, au crochet qui précède la synchronisation du fichier gardé (rang 0), un filtre seccomp est posé sur le fil
/// de la passe : `fsync`/`fdatasync` sur le descripteur du fichier gardé échouent avec `ENOTRECOVERABLE`. Le crochet
/// laisse ensuite le geste réel se jouer : c'est le NOYAU qui le refuse. Le journal dit le retrait non établi avec
/// cette cause, les deux fichiers restent, rien n'est compté. Un geste remplacé par un succès retirerait le rang 1.
#[test]
fn cy_synchronisation_reelle_du_fichier_garde_refusee_par_le_noyau_les_deux_gardes() {
    let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
    const ENFANT: &str = "CY_ENFANT_SYNCHRONISATION_REELLE_DU_GARDE";
    let Some(arch) = cy_arch_seccomp() else {
        crate::tests::canal_de_refus::refuser_de_conclure(
            module_path!(),
            "cy_synchronisation_reelle_du_fichier_garde_refusee_par_le_noyau_les_deux_gardes",
            "aucun filtre seccomp hors Linux x86_64/aarch64 : scénario NON joué",
        );
        return;
    };
    if std::env::var(ENFANT).is_ok() {
        let f = cx_jour("cy-sync-reelle-du-garde");
        // Le filtre vise un NUMÉRO de descripteur, que le noyau rend à la prochaine ouverture une fois la passe finie :
        // la connexion de l'écrivain ne synchronise donc plus rien dans l'enfant, sans quoi son `fsync` de fin de phase
        // pourrait tomber sur ce numéro et être refusé à son tour.
        f.db.lock().execute_batch("PRAGMA synchronous=OFF").unwrap();
        let clair = cy_clair(CY_TAILLE);
        let (garde, sans_ligne) = (cy_chiffre(&clair, &f.pass), cy_chiffre(&clair, &f.pass));
        let pose =std::rc::Rc::new(std::cell::Cell::new(None::<i32>));
        let pose_au_crochet = pose.clone();
        cy_crochet_de_la_passe(Some(Box::new(move |geste: Geste, _r: &Path, g: &Path| {
            if geste == Geste::SynchronisationDuGarde && pose_au_crochet.get().is_none() {
                let fds = cy_descripteurs_de(g);
                assert_eq!(fds.len(), 1, "contrôle : un seul descripteur ouvert sur le fichier gardé : {fds:?}");
                cy_refuser_la_synchronisation_du_descripteur(fds[0], arch).expect("contrôle : filtre seccomp posé");
                pose_au_crochet.set(Some(fds[0]));
            }
            Ok(())
        })));
        let r = cy_poser_puis_ecrire(&f, &garde, &sans_ligne);
        cy_crochet_de_la_passe(None);
        r.expect("la publication aboutit");
        assert!(pose.get().is_some(), "contrôle : le crochet de la synchronisation du gardé a été atteint");
        assert_eq!(
            cy_journal(&f),
            vec![format!(
                "[cold] prod/{} seq 0 : `{}` a, déchiffré, le contenu de `{}`, mais le retrait n'est pas établi (State not recoverable (os error 131)) — les deux restent",
                ymd_from_day(CX_J),
                cy_nom_cote(1),
                cy_nom_cote(0)
            )],
            "la synchronisation réelle, refusée par le noyau, garde les deux fichiers"
        );
        cy_les_deux_gardes(&f, &garde, &sans_ligne, "synchronisation réelle refusée par le noyau");
        return;
    }
    let nom = format!("{}::cy_synchronisation_reelle_du_fichier_garde_refusee_par_le_noyau_les_deux_gardes", module_path!().split_once("::").unwrap().1);
    let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
        .args(["--exact", "--nocapture", "--test-threads=1", &nom])
        .env(ENFANT, "1")
        .output()
        .expect("ré-exécution du binaire de test");
    let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
    assert_eq!(sortie.status.code(), Some(0), "l'enfant sort en 0 : {stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "contrôle : l'enfant a joué le témoin : {stdout}");
}
