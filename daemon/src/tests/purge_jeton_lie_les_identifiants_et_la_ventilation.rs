// =====================================================================================
// `P10.32-e` (vague CV) — PURGE : LE JETON LIE L'ENSEMBLE DES IDENTIFIANTS ET LA VENTILATION PAR SOURCE SANS AMBIGUÏTÉ,
// À LA FORME `plume-purge-v2:` SEULE.
//
// LES DÉFAUTS, MESURÉS ROUGES SUR 2cb5ee17 (jeton `plume-purge/v1`, condensé d'une mesure AGRÉGÉE) :
//  (1) `pjl_ventilations_distinctes_rendent_des_jetons_distincts` : deux bases aux mêmes identifiants, mêmes dates, même
//      compte, dont la ventilation diffère (sources « a » et « b:1,c » contre « a:1,b » et « c ») rendaient LE MÊME
//      jeton : la ventilation y était écrite `source:compte` jointe par des virgules ;
//  (2) `pjl_echange_entre_la_simulation_montree_et_la_re_simulation_refuse` : deux lignes du périmètre sorties et deux
//      lignes neuves entrées entre la simulation montrée (CLI sans `--confirm`) et la confirmation, à compte, bornes,
//      somme et ventilation égaux : le jeton montré restait celui de la re-simulation, la confirmation passait, la
//      relecture sous le verrou (qui compare à la RE-SIMULATION) ne voyait rien, et la purge détruisait les deux lignes
//      neuves, jamais montrées. Un échange placé APRÈS la re-simulation est refusé sous le verrou (`scope_changed`,
//      `purge_ensemble_des_identifiants_relu_dans_la_transaction.rs`) ; placé AVANT, il n'était refusé nulle part.
//
// CE QUE CES TÉMOINS JUGENT :
//  - (1) et (2) refusés : jetons distincts pour deux ventilations distinctes (deux paires : séparateurs de l'ancienne
//    forme, et séparateur de champ de la forme neuve, que seule la longueur préfixée désambiguïse) ; échange refusé
//    `stale_token` à la confirmation, `expected` égal au jeton recalculé ICI sur les identifiants atteints, rien
//    supprimé, rien inscrit ;
//  - le jeton de la forme ANTÉRIEURE (recalculé ici par sa formule, sur le plan courant) refusé par la sous-commande
//    (`--json` et texte) et par la route : code `stale_token`, phrase du format changé ENTIÈRE (écrite ici), distincte
//    de « CONFIRMATION CADUQUE », rien supprimé ni inscrit ; de même le condensé courant privé de son préfixe et une
//    chaîne de 64 zéros ;
//  - un jeton de la forme courante d'un AUTRE périmètre : `stale_token` « CONFIRMATION CADUQUE », comme avant ;
//  - CE QUE LE JETON LIE, jugé par la PROPRIÉTÉ (la confirmation au jeton montré est refusée, rien supprimé), pas par
//    l'épinglage de la formule : une ligne qui change de source à identifiants égaux (comptes par source), une ligne
//    qui déplace une borne de date (haute, basse), un jeton d'un périmètre canonique distinct qui atteint la même
//    mesure ;
//  - la sous-commande accepte le jeton courant entouré de blancs (`--confirm` n'y est pas rogné ; `confirm` rogne
//    avant le contrôle du préfixe), comme avant la forme `plume-purge-v2:` ;
//  - la purge nominale : jeton = formule recalculée ici (`pjl_jeton_attendu`), préfixe puis 64 chiffres hexadécimaux ;
//    plan servi, reçu, détail inscrit au registre (ventilation comprise) et message SOC À L'OCTET, la valeur du jeton
//    mise à part (`<jeton>`) — la même comparaison, rejouée sur 2cb5ee17, y était verte ;
//  - COÛT : parcours des identifiants comptés (`temoin_des_parcours_d_identifiants`) : un à la simulation montrée, un
//    à la re-simulation, un sous le verrou ; aucun de plus ; un jeton refusé à la confirmation n'en paie aucun sous le
//    verrou.
// CE QUE CES TÉMOINS NE TIENNENT PAS :
//  - le coût du parcours n'est pas mesuré en temps sur une base réelle ; il couvre la plage d'identifiants
//    `[id_lo, id_hi]` du périmètre, lignes hors périmètre comprises, trois fois par purge confirmée ;
//  - le jeton ne lie pas le CONTENU des lignes (message, champs, date d'une ligne qui reste entre les bornes).
// =====================================================================================

/// JETON RECALCULÉ ICI, hors de `purge_digest` : `plume-purge-v2:` suivi du SHA-256 hexadécimal de la préimage faite de
/// champs `<longueur décimale>:<octets>,` — domaine `plume-purge/v2`, périmètre canonique, compte, bornes et somme des
/// `id`, bornes de `ts`, empreinte des identifiants (`pei_empreinte_des_ids`), puis chaque source et son compte.
fn pjl_jeton_attendu(canonique: &str, agregat: (i64, i64, i64, i64, i64, i64), ids: &[i64], ventilation: &[(&str, i64)]) -> String {
    let mut pre: Vec<u8> = Vec::new();
    let mut champ = |o: &[u8]| {
        pre.extend_from_slice(format!("{}:", o.len()).as_bytes());
        pre.extend_from_slice(o);
        pre.push(b',');
    };
    champ(b"plume-purge/v2");
    champ(canonique.as_bytes());
    let (rows, id_lo, id_hi, id_sum, ts_lo, ts_hi) = agregat;
    for n in [rows, id_lo, id_hi, id_sum, ts_lo, ts_hi] {
        champ(n.to_string().as_bytes());
    }
    champ(pei_empreinte_des_ids(ids).as_bytes());
    for (s, n) in ventilation {
        champ(s.as_bytes());
        champ(n.to_string().as_bytes());
    }
    use sha2::{Digest, Sha256};
    let h: String = Sha256::digest(&pre).iter().map(|b| format!("{b:02x}")).collect();
    format!("plume-purge-v2:{h}")
}

/// Jeton de la forme ANTÉRIEURE (`plume-purge/v1`, 64 chiffres hexadécimaux nus), recalculé ici par sa formule : celui
/// qu'une version antérieure aurait servi pour la même mesure.
fn pjl_jeton_v1(canonique: &str, agregat: (i64, i64, i64, i64, i64, i64), ventilation: &str) -> String {
    let (rows, id_lo, id_hi, id_sum, ts_lo, ts_hi) = agregat;
    sha256_hex(
        format!("plume-purge/v1|{canonique}|rows={rows}|id=[{id_lo},{id_hi}]|idsum={id_sum}|ts=[{ts_lo},{ts_hi}]|src={ventilation}")
            .as_bytes(),
    )
}

/// Lignes `(id, ts, source)` du périmètre de `pcr_scope` (env `prod`).
fn pjl_semer(c: &Connection, lignes: &[(i64, i64, &str)]) {
    for (id, ts, source) in lignes {
        c.execute(
            "INSERT INTO event(id,ts,source,category,severity,message,host,env_id,origin,engagement_id) \
             VALUES(?1,?2,?3,'test',1,'preuve','h1','prod','','')",
            params![id, ts, source],
        )
        .unwrap();
    }
}

mod purge_jeton_lie_les_identifiants_et_la_ventilation {
    use super::*;

    /// Phrase du refus d'un jeton de forme antérieure, écrite ICI.
    const PJL_PHRASE_FORMAT: &str = "REFUS — FORMAT DU JETON CHANGÉ : le jeton fourni ne commence pas par \
         `plume-purge-v2:`. C'est la forme d'un jeton d'une version antérieure, qui ne liait pas l'ensemble des \
         identifiants du périmètre, ou une chaîne qui n'est pas un jeton de purge ; aucun jeton de l'ancienne forme \
         n'est accepté. Rien n'est supprimé ni inscrit au registre. Re-simuler pour obtenir un jeton de la forme \
         courante, puis re-confirmer.";

    /// Base trouée de `pec_semer_troue` : agrégat (compte, bornes et somme des `id`, bornes de `ts`).
    const PJL_AGREGAT: (i64, i64, i64, i64, i64, i64) = (6, 10, 60, 210, 1_000, 1_005);
    const PJL_IDS: [i64; 6] = [10, 20, 30, 40, 50, 60];
    const PJL_VENTILATION: [(&str, i64); 2] = [("flux-a", 3), ("flux-b", 3)];

    /// Jeton de la base trouée, recalculé ici.
    fn pjl_jeton_de_la_base_trouee() -> String {
        pjl_jeton_attendu(&pcr_scope().canonical(), PJL_AGREGAT, &PJL_IDS, &PJL_VENTILATION)
    }

    /// Jeton servi par la simulation MONTRÉE : la sous-commande sans `--confirm`, en `--json`.
    fn pjl_jeton_montre(c: &Connection) -> String {
        let s = crate::purge::purge_cli_sur(c, pcr_scope(), None, "", "cli:t", true);
        assert_eq!(s.code, 0, "simulation montrée : {}", s.stderr);
        let plan: Value = serde_json::from_str(&s.stdout).expect("plan JSON");
        plan["token"].as_str().expect("jeton servi").to_string()
    }

    fn pjl_releve() -> (u64, u64, u64) {
        crate::purge::temoin_des_parcours_d_identifiants::relever()
    }

    /// (1) DEUX VENTILATIONS DISTINCTES, DEUX JETONS DISTINCTS. Mêmes identifiants, mêmes dates, même compte ; seuls
    /// les noms de source diffèrent. Paire « ancienne » : séparateurs `:` et `,` de la forme `plume-purge/v1` ; paire
    /// « champ » : séparateur `,` de fin de champ de la forme neuve, que seule la longueur préfixée désambiguïse.
    #[test]
    fn pjl_ventilations_distinctes_rendent_des_jetons_distincts() {
        let paires: [(&str, [&str; 2], [&str; 2]); 2] =
            [("ancienne", ["a", "b:1,c"], ["a:1,b", "c"]), ("champ", ["a", "b,1,c"], ["a,1,b", "c"])];
        for (quoi, gauche, droite) in paires {
            let mut plans = Vec::new();
            for noms in [gauche, droite] {
                let c = test_db();
                pjl_semer(&c, &[(10, 1_000, noms[0]), (20, 1_001, noms[1])]);
                plans.push(purge_plan(&c, pcr_scope()).expect("plan"));
            }
            let (g, d) = (&plans[0], &plans[1]);
            assert_ne!(g.per_source(), d.per_source(), "{quoi} : instrument — deux ventilations distinctes");
            assert_eq!(
                (g.rows(), g.id_range(), g.ts_range()),
                (d.rows(), d.id_range(), d.ts_range()),
                "{quoi} : instrument — compte, bornes des `id` et des `ts` égaux"
            );
            assert_eq!(
                g.per_source().iter().map(|(_, n)| *n).collect::<Vec<_>>(),
                d.per_source().iter().map(|(_, n)| *n).collect::<Vec<_>>(),
                "{quoi} : instrument — mêmes comptes par rang"
            );
            assert_ne!(
                g.digest(),
                d.digest(),
                "{quoi} : ventilations {:?} et {:?} : même jeton, la ventilation n'est pas liée sans ambiguïté",
                g.per_source(),
                d.per_source()
            );
        }
        // Le jeton de la première base est celui de la formule (noms à séparateurs compris).
        let c = test_db();
        pjl_semer(&c, &[(10, 1_000, "a"), (20, 1_001, "b:1,c")]);
        let attendu =
            pjl_jeton_attendu(&pcr_scope().canonical(), (2, 10, 20, 30, 1_000, 1_001), &[10, 20], &[("a", 1), ("b:1,c", 1)]);
        assert_eq!(purge_plan(&c, pcr_scope()).expect("plan").digest(), attendu, "jeton de la formule");
    }

    /// Échange : lignes 20 (flux-a) et 50 (flux-b) sorties du périmètre (autre environnement), lignes neuves 25
    /// (flux-a, ts 1002) et 45 (flux-b, ts 1003) entrées. Compte 6, bornes 10..60, somme 210, `ts` 1000..1005,
    /// ventilation flux-a:3, flux-b:3 : l'agrégat de la base trouée.
    const PJL_ECHANGE: &str = "\
        UPDATE event SET env_id='staging' WHERE id IN (20, 50); \
        INSERT INTO event(id,ts,source,category,severity,message,host,env_id,origin,engagement_id) \
          VALUES(25,1002,'flux-a','test',1,'neuve','h1','prod','',''), \
                (45,1003,'flux-b','test',1,'neuve','h1','prod','','');";

    /// (2) ÉCHANGE ENTRE LA SIMULATION MONTRÉE ET LA RE-SIMULATION, à mesure agrégée égale : refusé à la confirmation
    /// (`stale_token`, `expected` = jeton recalculé ici sur les identifiants atteints), rien supprimé, rien inscrit,
    /// aucun parcours sous le verrou.
    #[test]
    fn pjl_echange_entre_la_simulation_montree_et_la_re_simulation_refuse() {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        let _ = pjl_releve();
        let montre = pjl_jeton_montre(&c);
        c.execute_batch(PJL_ECHANGE).unwrap();
        assert_eq!(
            pec_mesure_atteinte(&c),
            (6, 10, 60, 210, 1_000, 1_005, "flux-a:3,flux-b:3".to_string()),
            "instrument : la mesure agrégée après l'échange est celle d'avant"
        );
        let _ = pjl_releve();
        let r = purge_confirm_and_apply(&c, pcr_scope(), &montre, "t", "témoin P10.32-e vague CV");
        let restants = pec_ids(&c);
        match &r {
            Err(PurgeRefusal::StaleToken { expected, got }) => {
                assert_eq!(got, &montre, "`got` : le jeton montré");
                assert_eq!(
                    expected,
                    &pjl_jeton_attendu(&pcr_scope().canonical(), PJL_AGREGAT, &[10, 25, 30, 40, 45, 60], &PJL_VENTILATION),
                    "`expected` : jeton du périmètre re-simulé, identifiants atteints"
                );
            }
            Err(e) => panic!("refus `{}` : {e}", purge_refusal_code(e)),
            Ok(recu) => panic!(
                "l'échange passe : {} ligne(s) détruite(s), restent {restants:?} (25 et 45, jamais montrées, détruites), \
                 registre {registre} -> {}",
                recu.rows_deleted,
                pcr_registre(&c)
            ),
        }
        assert_eq!(purge_refusal_code(r.as_ref().err().unwrap()), "stale_token", "code du refus");
        assert_eq!(restants, vec![10, 20, 25, 30, 40, 45, 50, 60], "rien supprimé");
        assert_eq!(pcr_registre(&c), registre, "rien inscrit au registre");
        assert_eq!(pjl_releve(), (1, 0, 6), "un parcours, à la re-simulation ; aucun sous le verrou");
    }

    /// CHANGEMENT À IDENTIFIANTS ÉGAUX entre la simulation montrée et la re-simulation : `sql` est joué après la
    /// simulation montrée ; la mesure atteinte doit valoir `mesure` (instrument) et la confirmation au jeton montré est
    /// refusée `stale_token`, `expected` = jeton d'une re-simulation ; rien supprimé, rien inscrit, aucun parcours sous
    /// le verrou. PROPRIÉTÉ jugée sur la purge, indépendante de la formule du jeton (épinglée par
    /// `pjl_purge_nominale_a_l_octet_hors_la_forme_du_jeton`) : une formule qui cesserait de lier ce champ rougit ici
    /// même si son épinglage est changé avec elle.
    fn pjl_changement_a_identifiants_egaux_refuse(quoi: &str, sql: &str, mesure: (i64, i64, i64, i64, i64, i64, &str)) {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        let montre = pjl_jeton_montre(&c);
        c.execute_batch(sql).unwrap();
        let (rows, id_lo, id_hi, id_sum, ts_lo, ts_hi, vent) = mesure;
        assert_eq!(
            pec_mesure_atteinte(&c),
            (rows, id_lo, id_hi, id_sum, ts_lo, ts_hi, vent.to_string()),
            "{quoi} : instrument — mesure atteinte après le changement"
        );
        assert_eq!(pec_ids(&c), PJL_IDS.to_vec(), "{quoi} : instrument — mêmes identifiants");
        let _ = pjl_releve();
        let r = purge_confirm_and_apply(&c, pcr_scope(), &montre, "t", "témoin P10.32-e vague CV");
        let parcours = pjl_releve();
        match &r {
            Err(PurgeRefusal::StaleToken { expected, got }) => {
                assert_eq!(got, &montre, "{quoi} : `got` : le jeton montré");
                assert_eq!(
                    expected,
                    purge_plan(&c, pcr_scope()).expect("re-simulation").digest(),
                    "{quoi} : `expected` : jeton du périmètre re-simulé"
                );
            }
            Err(e) => panic!("{quoi} : refus `{}` : {e}", purge_refusal_code(e)),
            Ok(recu) => panic!(
                "{quoi} : la confirmation au jeton montré passe : {} ligne(s) détruite(s), restent {:?}, registre {registre} \
                 -> {} ; la purge a détruit des lignes dans un état jamais montré",
                recu.rows_deleted,
                pec_ids(&c),
                pcr_registre(&c)
            ),
        }
        assert_eq!(pec_ids(&c), PJL_IDS.to_vec(), "{quoi} : rien supprimé");
        assert_eq!(pcr_registre(&c), registre, "{quoi} : rien inscrit au registre");
        assert_eq!(parcours, (1, 0, 6), "{quoi} : re-simulation seule, aucun parcours sous le verrou");
    }

    /// LA VENTILATION PAR SOURCE EST LIÉE PAR SES COMPTES : la ligne 30 passe de `flux-a` à `flux-b` (mêmes
    /// identifiants, mêmes dates, mêmes noms de source ; comptes 3/3 devenus 2/4) : la confirmation au jeton montré
    /// est refusée.
    #[test]
    fn pjl_ligne_qui_change_de_source_a_identifiants_egaux_refusee() {
        pjl_changement_a_identifiants_egaux_refuse(
            "changement de source",
            "UPDATE event SET source='flux-b' WHERE id=30;",
            (6, 10, 60, 210, 1_000, 1_005, "flux-a:2,flux-b:4"),
        );
    }

    /// LA BORNE HAUTE DE `ts` EST LIÉE : la ligne 60 passe de 1005 à 1500, toujours dans la fenêtre (mêmes
    /// identifiants, même ventilation) : la confirmation au jeton montré est refusée. De même la borne basse (ligne 10
    /// de 1000 à 500).
    #[test]
    fn pjl_ligne_qui_deplace_une_borne_de_date_refusee() {
        pjl_changement_a_identifiants_egaux_refuse(
            "borne haute de ts",
            "UPDATE event SET ts=1500 WHERE id=60;",
            (6, 10, 60, 210, 1_000, 1_500, "flux-a:3,flux-b:3"),
        );
        pjl_changement_a_identifiants_egaux_refuse(
            "borne basse de ts",
            "UPDATE event SET ts=500 WHERE id=10;",
            (6, 10, 60, 210, 500, 1_005, "flux-a:3,flux-b:3"),
        );
    }

    /// LE PÉRIMÈTRE CANONIQUE EST LIÉ : un jeton de la forme courante servi pour `ts[0,3000] env=prod`, qui atteint
    /// EXACTEMENT les mêmes lignes (même mesure) que `ts[0,2000] env=prod`, est refusé pour ce dernier.
    #[test]
    fn pjl_jeton_d_un_perimetre_a_mesure_egale_refuse() {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        let large =
            purge_scope_from_args(&[("env".to_string(), "prod".to_string())], "0", "3000", now()).expect("périmètre valide");
        assert_ne!(large.canonical(), pcr_scope().canonical(), "instrument : deux périmètres canoniques distincts");
        let plan_large = purge_plan(&c, large).expect("plan du périmètre large");
        let plan = purge_plan(&c, pcr_scope()).expect("plan");
        assert_eq!(
            (plan_large.rows(), plan_large.id_range(), plan_large.ts_range(), plan_large.per_source()),
            (plan.rows(), plan.id_range(), plan.ts_range(), plan.per_source()),
            "instrument : les deux périmètres atteignent la même mesure"
        );
        let jeton_large = plan_large.digest().to_string();
        let e = purge_confirm_and_apply(&c, pcr_scope(), &jeton_large, "t", "témoin").expect_err(
            "le jeton du périmètre `ts[0,3000] env=prod` confirme une purge de `ts[0,2000] env=prod` : le périmètre \
             canonique n'est pas lié",
        );
        match &e {
            PurgeRefusal::StaleToken { expected, got } => {
                assert_eq!(expected, plan.digest(), "`expected` : jeton du périmètre confirmé");
                assert_eq!(got, &jeton_large, "`got`");
            }
            autre => panic!("refus `{}` : {autre}", purge_refusal_code(autre)),
        }
        assert_eq!(pec_ids(&c), PJL_IDS.to_vec(), "rien supprimé");
        assert_eq!(pcr_registre(&c), registre, "rien inscrit au registre");
    }

    /// LA SOUS-COMMANDE accepte le jeton courant entouré de blancs (` <jeton>`, `<jeton>\n`, `\t<jeton> `), comme avant
    /// la forme `plume-purge-v2:` : `--confirm` n'est pas rogné par la sous-commande, `PurgePlan::confirm` rogne AVANT
    /// le contrôle du préfixe. La purge aboutit, le reçu porte le jeton sans blanc.
    #[test]
    fn pjl_jeton_courant_entoure_de_blancs_accepte_par_la_sous_commande() {
        for habille in [" {}", "{}\n", "\t{} "] {
            let c = test_db();
            pec_semer_troue(&c);
            let registre = pcr_registre(&c);
            let jeton = pjl_jeton_montre(&c);
            let fourni = habille.replace("{}", &jeton);
            assert_ne!(fourni, jeton, "instrument : jeton entouré de blancs");
            let s = crate::purge::purge_cli_sur(&c, pcr_scope(), Some(&fourni), "témoin blancs", "cli:t", true);
            assert_eq!(s.code, 0, "{fourni:?} : la purge aboutit : {} {}", s.stdout, s.stderr);
            let recu: Value = serde_json::from_str(&s.stdout).expect("reçu JSON");
            assert_eq!((recu["rows_deleted"].clone(), recu["token"].clone()), (json!(6), json!(jeton)), "{fourni:?} : reçu");
            assert_eq!(pec_ids(&c), Vec::<i64>::new(), "{fourni:?} : le périmètre est vide");
            assert_eq!(pcr_registre(&c), registre + 1, "{fourni:?} : une inscription");
        }
    }

    /// Jetons refusés sous la phrase du format changé : forme antérieure du plan courant, condensé courant sans son
    /// préfixe, 64 zéros.
    fn pjl_jetons_de_forme_anterieure() -> Vec<(&'static str, String)> {
        let courant = pjl_jeton_de_la_base_trouee();
        vec![
            ("forme antérieure du plan courant", pjl_jeton_v1(&pcr_scope().canonical(), PJL_AGREGAT, "flux-a:3,flux-b:3")),
            ("condensé courant sans préfixe", courant.trim_start_matches("plume-purge-v2:").to_string()),
            ("64 zéros", "0".repeat(64)),
        ]
    }

    /// LA SOUS-COMMANDE refuse un jeton de forme antérieure : sortie 3, en `--json` le corps entier sur la sortie
    /// standard, en texte la phrase entière sur la sortie d'erreur ; rien supprimé, rien inscrit, aucun parcours sous le
    /// verrou.
    #[test]
    fn pjl_jeton_de_forme_anterieure_refuse_par_la_sous_commande() {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        for (quoi, jeton) in pjl_jetons_de_forme_anterieure() {
            assert!(!jeton.starts_with("plume-purge-v2:"), "{quoi} : instrument — sans le préfixe courant");
            let _ = pjl_releve();
            let s = crate::purge::purge_cli_sur(&c, pcr_scope(), Some(&jeton), "témoin", "cli:t", true);
            assert_eq!(s.code, 3, "{quoi} : `--json` : sortie 3 : {} {}", s.stdout, s.stderr);
            let corps: Value = serde_json::from_str(&s.stdout).expect("corps JSON");
            assert_eq!(
                corps,
                json!({ "ok": false, "refusal": "stale_token", "message": PJL_PHRASE_FORMAT }),
                "{quoi} : `--json` : corps entier"
            );
            assert_eq!(s.stderr, "", "{quoi} : `--json` : rien sur la sortie d'erreur");
            assert_eq!(pjl_releve(), (1, 0, 6), "{quoi} : re-simulation seule, aucun parcours sous le verrou");
            let s = crate::purge::purge_cli_sur(&c, pcr_scope(), Some(&jeton), "témoin", "cli:t", false);
            assert_eq!(s.code, 3, "{quoi} : texte : sortie 3");
            assert_eq!(s.stderr, format!("{PJL_PHRASE_FORMAT}\n"), "{quoi} : texte : phrase entière");
            assert_eq!(s.stdout, "", "{quoi} : texte : rien sur la sortie standard");
            assert_eq!(pec_ids(&c), PJL_IDS.to_vec(), "{quoi} : rien supprimé");
            assert_eq!(pcr_registre(&c), registre, "{quoi} : rien inscrit au registre");
        }
    }

    /// LA ROUTE refuse un jeton de forme antérieure : 409, corps entier, rien supprimé ni inscrit.
    #[tokio::test]
    async fn pjl_jeton_de_forme_anterieure_refuse_par_la_route() {
        let _ouverte = porte_de_purge_de_temoin::ouvrir();
        let path = ff_tmp_path("pjl-route-forme-anterieure");
        {
            let conn = open_db(&path).unwrap();
            conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
            assert!(migrate(&conn), "fixture P10.32-e : migrations complètes");
            pec_semer_troue(&conn);
        }
        let st = ds_file_state(&path);
        let au = pcr_admin();
        let (s, plan) = pcr_plan(&st, &au).await;
        assert_eq!((s, plan["token"].clone()), (200, json!(pjl_jeton_de_la_base_trouee())), "plan servi : {plan}");
        for (quoi, jeton) in pjl_jetons_de_forme_anterieure() {
            let (statut, corps) = pcr_apply(&st, &au, &jeton).await;
            assert_eq!(statut, 409, "{quoi} : 409 : {corps}");
            assert_eq!(
                corps,
                json!({ "ok": false, "refusal": "stale_token", "message": PJL_PHRASE_FORMAT }),
                "{quoi} : corps entier"
            );
        }
        assert_eq!(pcr_events_servis(&st, &au), 6, "rien supprimé");
        assert_eq!(with_write(&st, &au, |c| pcr_registre(c)), 0, "rien inscrit au registre");
    }

    /// UN JETON DE LA FORME COURANTE D'UN AUTRE PÉRIMÈTRE : refusé `stale_token` « CONFIRMATION CADUQUE », comme avant
    /// (`expected` le jeton du périmètre re-simulé, `got` le jeton fourni), rien supprimé ni inscrit.
    #[test]
    fn pjl_jeton_courant_d_un_autre_perimetre_refuse_comme_avant() {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        let autre = purge_scope_from_args(&[("source".to_string(), "flux-a".to_string())], "0", "2000", now()).unwrap();
        let jeton_autre = purge_plan(&c, autre).expect("plan de l'autre périmètre").digest().to_string();
        assert!(jeton_autre.starts_with("plume-purge-v2:"), "instrument : jeton de la forme courante");
        let e = purge_confirm_and_apply(&c, pcr_scope(), &jeton_autre, "t", "témoin").expect_err("autre périmètre");
        match &e {
            PurgeRefusal::StaleToken { expected, got } => {
                assert_eq!(expected, &pjl_jeton_de_la_base_trouee(), "`expected`");
                assert_eq!(got, &jeton_autre, "`got`");
            }
            autre => panic!("refus `{}` : {autre}", purge_refusal_code(autre)),
        }
        assert_eq!(purge_refusal_code(&e), "stale_token");
        let m = e.to_string();
        assert!(m.starts_with("REFUS — CONFIRMATION CADUQUE : le jeton fourni (") && m.contains(&jeton_autre), "phrase : {m}");
        assert_eq!(pec_ids(&c), PJL_IDS.to_vec(), "rien supprimé");
        assert_eq!(pcr_registre(&c), registre, "rien inscrit au registre");
    }

    /// Remplace la valeur du jeton par `<jeton>` partout où elle apparaît dans `v`.
    fn pjl_sans_jeton(v: &str, jeton: &str) -> String {
        v.replace(jeton, "<jeton>")
    }

    /// PURGE NOMINALE : jeton de la formule, forme `plume-purge-v2:` + 64 hexadécimaux ; plan servi, reçu, détail
    /// inscrit au registre et message SOC À L'OCTET, la valeur du jeton mise à part ; trois parcours des identifiants.
    #[test]
    fn pjl_purge_nominale_a_l_octet_hors_la_forme_du_jeton() {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        let _ = pjl_releve();
        let s = crate::purge::purge_cli_sur(&c, pcr_scope(), None, "", "cli:t", true);
        assert_eq!(s.code, 0, "simulation : {}", s.stderr);
        assert_eq!(pjl_releve(), (1, 0, 6), "simulation montrée : un parcours des six identifiants");
        let plan: Value = serde_json::from_str(&s.stdout).expect("plan JSON");
        let jeton = plan["token"].as_str().expect("jeton").to_string();
        assert_eq!(jeton, pjl_jeton_de_la_base_trouee(), "jeton de la formule");
        let hex = jeton.strip_prefix("plume-purge-v2:").expect("préfixe lisible");
        assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "condensé : {hex}");
        let mut plan_sans = plan.clone();
        plan_sans["sample"] = json!(null);
        plan_sans["not_covered"] = json!(null);
        assert_eq!(
            pjl_sans_jeton(&plan_sans.to_string(), &jeton),
            json!({
                "ok": true,
                "scope": {
                    "window": { "start_ts": 0, "end_ts": 2000 },
                    "selectors": [{ "kind": "env", "value": "prod" }],
                    "canonical": "ts[0,2000] env=prod",
                },
                "rows": 6,
                "per_source": [{ "source": "flux-a", "rows": 3 }, { "source": "flux-b", "rows": 3 }],
                "id_range": [10, 60],
                "ts_range": [1000, 1005],
                "sample": null,
                "token": "<jeton>",
                "not_covered": null,
            })
            .to_string(),
            "plan servi, échantillon et non-couvert mis à part"
        );

        let s = crate::purge::purge_cli_sur(&c, pcr_scope(), Some(&jeton), "témoin nominal", "cli:t", true);
        assert_eq!(s.code, 0, "purge : {} {}", s.stdout, s.stderr);
        assert_eq!(pjl_releve(), (1, 1, 12), "purge : un parcours à la re-simulation, un sous le verrou");
        let recu: Value = serde_json::from_str(&s.stdout).expect("reçu JSON");
        assert_eq!(
            pjl_sans_jeton(&recu.to_string(), &jeton),
            json!({
                "ok": true,
                "rows_deleted": 6,
                "token": "<jeton>",
                "scope": "ts[0,2000] env=prod",
                "rollup_buckets_rebuilt": [0, 3600],
                "rollup_reaggregated": false,
                "panel_cache_cleared": 0,
                "ledger_kind": PURGE_LEDGER_KIND,
                "not_covered": { "backups": PURGE_BACKUP_WARNING },
            })
            .to_string(),
            "reçu servi"
        );
        assert_eq!(pec_ids(&c), Vec::<i64>::new(), "le périmètre est vide");
        assert_eq!(pcr_registre(&c), registre + 1, "une inscription");
        let detail: String = c
            .query_row(
                "SELECT COALESCE(detail,'') FROM ledger WHERE kind=?1 ORDER BY id DESC LIMIT 1",
                params![PURGE_LEDGER_KIND],
                |r| r.get(0),
            )
            .unwrap();
        let attendu = json!({
            "op": "purge",
            "kind": "event",
            "scope": {
                "window": { "start_ts": 0, "end_ts": 2000 },
                "selectors": [{ "kind": "env", "value": "prod" }],
                "canonical": "ts[0,2000] env=prod",
            },
            "rows": 6,
            "per_source": [{ "source": "flux-a", "rows": 3 }, { "source": "flux-b", "rows": 3 }],
            "digest": "<jeton>",
            "actor": "cli:t",
            "reason": "témoin nominal",
        })
        .to_string();
        assert_eq!(pjl_sans_jeton(&detail, &jeton), attendu, "détail inscrit au registre, à l'octet");
        let message: String = c
            .query_row(
                "SELECT message FROM event WHERE source='plume-config' AND origin='daemon' \
                 AND message LIKE 'PURGE D''ÉVÉNEMENTS%' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            message,
            "PURGE D'ÉVÉNEMENTS : 6 ligne(s) détruite(s) par cli:t sur le périmètre [ts[0,2000] env=prod] — raison : \
             témoin nominal",
            "message SOC"
        );
    }

    // =================================================================================================================
    // `P10.32-e` — ORDRE DES CONTRÔLES DE LA CONFIRMATION : raison (rognée) d'abord, puis forme du jeton (préfixe
    // `plume-purge-v2:`), puis égalité au condensé ; sur la route, le jeton vide est refusé avant tout. Chaque témoin lit
    // AVANT et APRÈS : identifiants du périmètre, toutes les lignes d'événement (message SOC compris) et tout le registre.
    // =================================================================================================================

    /// Relevé de ce qu'une purge détruit ou inscrit : identifiants semés, compte de TOUTES les lignes d'`event`, compte
    /// de TOUT le `ledger`, compte des inscriptions de purge.
    fn pjl_ordre_releve(c: &Connection) -> (Vec<i64>, i64, i64, i64) {
        let tout_event: i64 = c.query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0)).unwrap();
        let tout_ledger: i64 = c.query_row("SELECT COUNT(*) FROM ledger", [], |r| r.get(0)).unwrap();
        (pec_ids(c), tout_event, tout_ledger, pcr_registre(c))
    }

    /// Jetons SANS le préfixe courant : forme antérieure du plan courant, condensé courant sans préfixe, 64 zéros,
    /// chaîne quelconque.
    fn pjl_ordre_jetons_sans_prefixe() -> Vec<(&'static str, String)> {
        let mut v = pjl_jetons_de_forme_anterieure();
        v.push(("chaîne quelconque", "x".to_string()));
        for (quoi, j) in &v {
            assert!(!j.trim().starts_with("plume-purge-v2:"), "{quoi} : instrument — sans le préfixe courant");
        }
        v
    }

    /// E1 + E5 — RAISON VIDE ET JETON SANS LE PRÉFIXE : le refus est `ReasonRequired` (servi 400 `reason_required`),
    /// pas `TokenFormatChanged` ; rien supprimé, rien inscrit.
    #[test]
    fn pjl_ordre_raison_vide_avant_la_forme_du_jeton() {
        let c = test_db();
        pec_semer_troue(&c);
        let avant = pjl_ordre_releve(&c);
        assert_eq!(avant.0, PJL_IDS.to_vec(), "instrument : base semée");
        for (quoi, jeton) in pjl_ordre_jetons_sans_prefixe() {
            let r = purge_confirm_and_apply(&c, pcr_scope(), &jeton, "t", "");
            match &r {
                Err(PurgeRefusal::ReasonRequired) => {}
                Err(e) => panic!("{quoi} : raison vide, refus `{}` ({e:?}) au lieu de ReasonRequired", purge_refusal_code(e)),
                Ok(recu) => panic!("{quoi} : raison vide, la purge passe : {} ligne(s)", recu.rows_deleted),
            }
            let e = r.err().unwrap();
            assert_eq!(purge_refusal_code(&e), "reason_required", "{quoi} : code");
            assert_eq!(crate::handlers::purge::statut_du_refus_de_purge(&e).as_u16(), 400, "{quoi} : statut servi");
            assert_eq!(pjl_ordre_releve(&c), avant, "{quoi} : rien supprimé, rien inscrit");
        }
    }

    /// E2 + E5 — RAISON FAITE SEULEMENT DE BLANCS ET JETON VALIDE DU PÉRIMÈTRE : `ReasonRequired` ; rien supprimé,
    /// rien inscrit.
    #[test]
    fn pjl_ordre_raison_de_blancs_et_jeton_valide_refusee() {
        let c = test_db();
        pec_semer_troue(&c);
        let avant = pjl_ordre_releve(&c);
        let jeton = purge_plan(&c, pcr_scope()).expect("plan").digest().to_string();
        assert_eq!(jeton, pjl_jeton_de_la_base_trouee(), "instrument : jeton valide du périmètre");
        for blancs in [" ", "   ", "\t", "\n", " \t\r\n "] {
            let r = purge_confirm_and_apply(&c, pcr_scope(), &jeton, "t", blancs);
            match &r {
                Err(PurgeRefusal::ReasonRequired) => {}
                Err(e) => panic!("raison {blancs:?} : refus `{}` ({e:?}) au lieu de ReasonRequired", purge_refusal_code(e)),
                Ok(recu) => panic!(
                    "raison {blancs:?} : la purge passe : {} ligne(s) détruite(s), relevé {:?}",
                    recu.rows_deleted,
                    pjl_ordre_releve(&c)
                ),
            }
            assert_eq!(pjl_ordre_releve(&c), avant, "raison {blancs:?} : rien supprimé, rien inscrit");
        }
    }

    /// E3 + E5 — RAISON VALIDE ET JETON SANS LE PRÉFIXE : `TokenFormatChanged` (pas `StaleToken`) ; rien supprimé,
    /// rien inscrit.
    #[test]
    fn pjl_ordre_raison_valide_et_jeton_sans_prefixe() {
        let c = test_db();
        pec_semer_troue(&c);
        let avant = pjl_ordre_releve(&c);
        for (quoi, jeton) in pjl_ordre_jetons_sans_prefixe() {
            let r = purge_confirm_and_apply(&c, pcr_scope(), &jeton, "t", "témoin de l'ordre");
            match &r {
                Err(PurgeRefusal::TokenFormatChanged) => {}
                Err(e) => panic!("{quoi} : refus `{}` ({e:?}) au lieu de TokenFormatChanged", purge_refusal_code(e)),
                Ok(recu) => panic!("{quoi} : la purge passe : {} ligne(s)", recu.rows_deleted),
            }
            assert_eq!(r.err().unwrap().to_string(), PJL_PHRASE_FORMAT, "{quoi} : phrase du format changé");
            assert_eq!(pjl_ordre_releve(&c), avant, "{quoi} : rien supprimé, rien inscrit");
        }
    }

    /// Fixture de route : base sur disque, base trouée semée.
    fn pjl_ordre_etat(tag: &str) -> (AppState, crate::tmp_possede::TmpDb) {
        let path = ff_tmp_path(tag);
        {
            let conn = open_db(&path).unwrap();
            conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
            assert!(migrate(&conn), "fixture P10.32-e : migrations complètes");
            pec_semer_troue(&conn);
        }
        (ds_file_state(&path), path)
    }

    async fn pjl_ordre_apply(st: &AppState, au: &AuthUser, jeton: &str, raison: &str) -> (u16, Value) {
        let corps = json!({ "env": "prod", "since": 0, "until": 2000, "token": jeton, "reason": raison });
        pcr_lire(purge_apply_route(State(st.clone()), Extension(au.clone()), Json(corps)).await).await
    }

    /// E4 + E5 — PAR LA ROUTE, JETON VIDE ET RAISON VIDE : 400 « jeton de confirmation requis » (le contrôle du jeton
    /// vide passe avant celui de la raison) ; rien supprimé, rien inscrit.
    #[tokio::test]
    async fn pjl_ordre_route_jeton_vide_avant_la_raison() {
        let _ouverte = porte_de_purge_de_temoin::ouvrir();
        let (st, _p) = pjl_ordre_etat("pjl-ordre-route-jeton-vide");
        let au = pcr_admin();
        let avant = with_write(&st, &au, |c| pjl_ordre_releve(c));
        assert_eq!(avant.0, PJL_IDS.to_vec(), "instrument : base semée");
        for (jeton, raison) in [("", ""), ("  ", ""), ("", " \t ")] {
            let (statut, corps) = pjl_ordre_apply(&st, &au, jeton, raison).await;
            assert_eq!(
                (statut, corps),
                (
                    400,
                    json!({ "error": "jeton de confirmation requis : simuler d'abord (POST /api/purge/plan) et rendre le \
                                      `token` obtenu" })
                ),
                "jeton {jeton:?}, raison {raison:?}"
            );
            assert_eq!(with_write(&st, &au, |c| pjl_ordre_releve(c)), avant, "jeton {jeton:?} : rien supprimé, rien inscrit");
        }
    }

    /// E1 + E5 PAR LA ROUTE — jeton non vide sans le préfixe et raison vide : 400 `reason_required` ; rien supprimé,
    /// rien inscrit.
    #[tokio::test]
    async fn pjl_ordre_route_raison_vide_et_jeton_sans_prefixe() {
        let _ouverte = porte_de_purge_de_temoin::ouvrir();
        let (st, _p) = pjl_ordre_etat("pjl-ordre-route-raison-vide");
        let au = pcr_admin();
        let avant = with_write(&st, &au, |c| pjl_ordre_releve(c));
        for (quoi, jeton) in pjl_ordre_jetons_sans_prefixe() {
            let (statut, corps) = pjl_ordre_apply(&st, &au, &jeton, "").await;
            assert_eq!((statut, corps["refusal"].clone()), (400, json!("reason_required")), "{quoi} : {corps}");
            assert_eq!(with_write(&st, &au, |c| pjl_ordre_releve(c)), avant, "{quoi} : rien supprimé, rien inscrit");
        }
    }
}
