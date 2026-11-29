// `P11.25-a` — LA BOUCLE DE MAINTENANCE DU STORE `net_ban`, JOUÉE : bornée (tours, pauses, horloge, registre et
// journal relevés) et SANS BORNE (le chemin de production, `tours = None`, ne rend jamais la main).
//
// `server::boucles_de_fond::netban_maintenance_du_store` porte le corps du fil (`spawn_netban_maintenance` l'appelle
// avec ses délais, `now` et `None`, texte lu par (7) de `netban_purge_des_echus_juge_l_echeance_entiere.rs`).
// (10) et (11) y étaient ; ils vivent ici, avec le témoin (12) du chemin sans borne. Les fixtures (`npe_poser`,
// `npe_restantes`, `npe_refuser_la_purge_de`, `NPE_T`) sont celles du module voisin.
//
// (12) : la seule sortie d'une boucle sans borne est un déroulement levé PAR LA PAUSE injectée
// (`std::panic::resume_unwind`, sans crochet de panique) ; la pause jouée HORS du verrou n'est pas affirmée ici (un
// déroulement relâche tout garde tenu : le verrou serait libre après coup de toute façon), elle l'est par (11) ;
// un corps qui rend la main de lui-même rend `Ok(())`, et le témoin rougit.
//
// NE TIENT PAS : l'attente réelle de 15 s et l'horloge `now` ne sont pas jouées (texte lu par (7)) ; les refus sont
// FABRIQUÉS (déclencheur `BEFORE DELETE` et fonction substituée).

#[cfg(test)]
mod netban_boucle_de_maintenance {
    use super::netban_purge_des_echus::{npe_poser, npe_refuser_la_purge_de, npe_restantes, NPE_T};
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Arc;

    /// L'horloge du compte des erreurs du support, lue comme la production la lit (secondes unix).
    fn npe_horloge_murale() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    }

    /// Ce que le registre des erreurs du support a pris pendant un geste : la hausse du total, et si l'instant noté
    /// tombe dans la fenêtre murale du geste (l'horodatage d'un classement, jamais l'instant injecté du tick).
    fn npe_registre_pendant(geste: impl FnOnce()) -> String {
        let avant = crate::sqlite_plafond::ErreursDuSupport::du_processus();
        let mur_avant = npe_horloge_murale();
        geste();
        let mur_apres = npe_horloge_murale();
        let apres = crate::sqlite_plafond::ErreursDuSupport::du_processus();
        let ts = if apres.total == avant.total {
            if apres.derniere_ts == avant.derniere_ts { "inchange" } else { "bouge" }
        } else if (mur_avant..=mur_apres).contains(&apres.derniere_ts) {
            "mural"
        } else {
            "hors"
        };
        format!("+{} ts={ts} code={}", apres.total - avant.total, apres.dernier_code)
    }

    /// (10) SOUS UN REFUS DU SUPPORT QUI PERSISTE, LA LIGNE `[sqlite]` NE S'ÉCRIT QU'AU CHANGEMENT D'ÉTAT, ET LE
    /// REGISTRE DE LA SANTÉ EST NOTÉ À CHAQUE RAPPEL. Enfant (processus neuf : état de la purge et registre propres).
    /// Ticks : refus `SQLITE_IOERR_WRITE` à `NPE_T` (changement), au rappel, au second rappel, puis une horloge revenue
    /// en arrière (reclassement), puis un code étendu neuf `SQLITE_IOERR_READ` (changement), puis le retour. Lignes
    /// comparées ENTIÈRES ; le registre relevé à chaque tick : hausse du total, instant noté dans la fenêtre murale
    /// du tick, code noté. Mutants rouges : ligne `[sqlite]` remise au rappel, registre non noté au rappel, horloge
    /// en arrière tue.
    #[test]
    fn netban_purge_refus_persistant_sans_ligne_au_rappel() {
        const ENFANT: &str = "NETBAN_PURGE_RAPPEL_SANS_LIGNE_ENFANT";
        if std::env::var(ENFANT).is_ok() {
            let _g = NETBAN_TEST_LOCK.lock();
            let c = test_db();
            npe_poser(&c, "192.0.2.41", "1899999900");
            npe_poser(&c, "192.0.2.42", "1900099999");
            let code = npe_refuser_la_purge_de(&c, "192.0.2.41", rusqlite::ffi::SQLITE_IOERR_WRITE);
            let r = crate::server::boucles_de_fond::NETBAN_RAPPEL_DU_CLASSEMENT_S;
            let pas: [(&str, i64); 4] =
                [("refus", NPE_T), ("rappel-1", NPE_T + r), ("rappel-2", NPE_T + 2 * r), ("horloge-en-arriere", NPE_T + 2 * r - 50)];
            for (nom, t) in pas {
                let releve = npe_registre_pendant(|| crate::server::boucles_de_fond::netban_tick_de_maintenance(&c, t));
                eprintln!("NPE-MARQUE {nom} {releve}");
            }
            code.store(rusqlite::ffi::SQLITE_IOERR_READ, Ordering::SeqCst);
            let releve = npe_registre_pendant(|| crate::server::boucles_de_fond::netban_tick_de_maintenance(&c, NPE_T + 2 * r - 49));
            eprintln!("NPE-MARQUE code-neuf {releve}");
            c.execute_batch("DROP TRIGGER npe_refus;").unwrap();
            let releve = npe_registre_pendant(|| crate::server::boucles_de_fond::netban_tick_de_maintenance(&c, NPE_T + 2 * r - 48));
            eprintln!("NPE-MARQUE retour {releve}");
            println!("NPE-APRES-RETOUR={:?}", npe_restantes(&c));
            println!("NPE-A-JOUE");
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::netban_boucle_de_maintenance::netban_purge_refus_persistant_sans_ligne_au_rappel",
            ])
            .env(ENFANT, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert!(stdout.contains("NPE-A-JOUE"), "contrôle : l'enfant a joué : {stdout}\n{stderr}");
        assert!(stdout.contains("NPE-APRES-RETOUR={\"192.0.2.42\"}\n"), "contrôle : la purge rétablie retire l'échue : {stdout}");
        let lignes: Vec<&str> = stderr
            .lines()
            .filter(|l| l.starts_with("[netban]") || l.starts_with("[sqlite]") || l.starts_with("NPE-MARQUE"))
            .collect();
        let attendu = [
            "[netban] WARN purge des bans échus refusée : disk I/O error [SQLITE_IOERR_WRITE, code étendu 778] ; les lignes échues restent en base jusqu'à une purge réussie",
            "[sqlite] erreur du support de la base : disk I/O error [SQLITE_IOERR_WRITE, code étendu 778]",
            "NPE-MARQUE refus +1 ts=mural code=778",
            "NPE-MARQUE rappel-1 +1 ts=mural code=778",
            "NPE-MARQUE rappel-2 +1 ts=mural code=778",
            "NPE-MARQUE horloge-en-arriere +1 ts=mural code=778",
            "[netban] WARN purge des bans échus refusée : disk I/O error [SQLITE_IOERR_READ, code étendu 266] ; les lignes échues restent en base jusqu'à une purge réussie",
            "[sqlite] erreur du support de la base : disk I/O error [SQLITE_IOERR_READ, code étendu 266]",
            "NPE-MARQUE code-neuf +1 ts=mural code=266",
            "[netban] purge des bans échus rétablie",
            "NPE-MARQUE retour +0 ts=inchange code=266",
        ];
        let nb_sqlite = lignes.iter().filter(|l| l.starts_with("[sqlite]")).count();
        assert_eq!(nb_sqlite, 2, "une ligne [sqlite] par changement d'état, aucune au rappel :\n{stderr}");
        assert_eq!(lignes, attendu, "sortie d'erreur entière de l'enfant :\n{stderr}");
    }

    /// (11) LA BOUCLE SE JOUE : `netban_maintenance_du_store` dans un ENFANT (processus neuf), six tours, pauses et
    /// horloge injectées. Préchauffage, puis tour 1 purge faite (l'échue 31 part), tour 2 refus `SQLITE_IOERR_WRITE`
    /// (déclencheur posé dans la pause 2 sur l'échue 33), tour 3 refus sous le rappel, tours 4 et 5 aux deux rappels,
    /// tour 6 retour (déclencheur retiré dans la pause 6, l'échue 33 part). Chaque pause relève, verrou LIBRE, le
    /// cache laissé par le tour d'avant (le préchauffage pour la première) puis pose une adresse neuve à échéance
    /// lointaine, que le tour suivant doit recharger ; l'horloge est lue une fois par tour, verrou TENU. Affirmé :
    /// lignes ENTIÈRES (une `[netban]` au refus et sa `[sqlite]`, une `[netban]` au retour, rien d'autre), hausse du
    /// registre de la santé par tour (0, 1, 0, 1, 1, 0) à instant mural, cache relevé à chaque tour, ensemble restant
    /// en base, nombre exact de pauses et de lectures de l'horloge, aucune pause du préchauffage. Mutants rouges :
    /// ligne remise au rappel, registre non noté au rappel, rechargement retiré d'un tour refusé, pause jouée après le
    /// tick, horloge lue hors du verrou, un tour de plus, pause jouée verrou TENU (relevé `libre=false`, l'enfant
    /// finit : la pause n'attend jamais le verrou).
    #[test]
    fn netban_boucle_de_maintenance_jouee_sur_plusieurs_tours() {
        const ENFANT: &str = "NETBAN_BOUCLE_DE_MAINTENANCE_ENFANT";
        if std::env::var(ENFANT).is_ok() {
            let _g = NETBAN_TEST_LOCK.lock();
            let c = test_db();
            npe_poser(&c, "192.0.2.31", "1899999900");
            npe_poser(&c, "192.0.2.32", "1900099999");
            netban_cache().write().clear();
            let db = Mutex::new(c);
            let r = crate::server::boucles_de_fond::NETBAN_RAPPEL_DU_CLASSEMENT_S;
            let instants = [NPE_T, NPE_T + 1, NPE_T + 2, NPE_T + 1 + r, NPE_T + 1 + 2 * r, NPE_T + 2 + 2 * r];
            let mut prochain_instant = instants.iter();
            let mut horloge_sous_verrou: Vec<bool> = Vec::new();
            let mut pauses_du_prechauffage = 0u32;
            let mut releves: Vec<String> = Vec::new();
            let mut registre_avant = crate::sqlite_plafond::ErreursDuSupport::du_processus();
            let mut mur_avant = npe_horloge_murale();
            let mut pause = 0u32;
            let mut code: Option<Arc<AtomicI32>> = None;
            crate::server::boucles_de_fond::netban_maintenance_du_store(
                &db,
                || pauses_du_prechauffage += 1,
                || {
                    pause += 1;
                    // Verrou essayé SANS attendre et gardé : pris par le fil même (pause jouée sous le verrou), un
                    // `lock()` ne se rentrerait pas (`parking_lot`) et l'enfant pendrait ; le relevé dit alors
                    // `libre=false` et la pause rend la main sans rien poser.
                    let garde = db.try_lock();
                    let libre = garde.is_some();
                    let cache: BTreeSet<String> = netban_cache().read().keys().cloned().collect();
                    let registre = crate::sqlite_plafond::ErreursDuSupport::du_processus();
                    let mur = npe_horloge_murale();
                    let ts = if registre.total == registre_avant.total {
                        "inchange"
                    } else if (mur_avant..=mur).contains(&registre.derniere_ts) {
                        "mural"
                    } else {
                        "hors"
                    };
                    releves.push(format!("pause {pause} libre={libre} registre=+{} ts={ts} cache={cache:?}", registre.total - registre_avant.total));
                    eprintln!("NPE-MARQUE pause-{pause}");
                    let Some(c) = garde else { return };
                    if pause == 2 {
                        npe_poser(&c, "192.0.2.33", "1899999950");
                        code = Some(npe_refuser_la_purge_de(&c, "192.0.2.33", rusqlite::ffi::SQLITE_IOERR_WRITE));
                    }
                    if pause == 6 {
                        c.execute_batch("DROP TRIGGER npe_refus;").unwrap();
                    }
                    npe_poser(&c, &format!("192.0.2.1{pause}"), "1900099999");
                    registre_avant = crate::sqlite_plafond::ErreursDuSupport::du_processus();
                    mur_avant = npe_horloge_murale();
                },
                || {
                    horloge_sous_verrou.push(db.try_lock().is_none());
                    *prochain_instant.next().expect("une lecture d'horloge par tour, pas plus")
                },
                Some(instants.len() as u64),
            );
            let cache: BTreeSet<String> = netban_cache().read().keys().cloned().collect();
            let registre = crate::sqlite_plafond::ErreursDuSupport::du_processus();
            let ts = if registre.total == registre_avant.total { "inchange" } else { "change" };
            releves.push(format!("fin registre=+{} ts={ts} cache={cache:?}", registre.total - registre_avant.total));
            netban_cache().write().clear();
            println!("NPE-REFUS-POSE={}", code.is_some());
            for l in &releves {
                println!("NPE-RELEVE {l}");
            }
            println!("NPE-HORLOGE={horloge_sous_verrou:?}");
            println!("NPE-PAUSES={pause},{pauses_du_prechauffage}");
            println!("NPE-RESTANTES={:?}", npe_restantes(&db.lock()));
            println!("NPE-A-JOUE");
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::netban_boucle_de_maintenance::netban_boucle_de_maintenance_jouee_sur_plusieurs_tours",
            ])
            .env(ENFANT, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert!(stdout.contains("NPE-A-JOUE"), "contrôle : l'enfant a joué : {stdout}\n{stderr}");
        let releves: Vec<&str> = stdout.lines().filter_map(|l| l.split_once("NPE-RELEVE ").map(|(_, r)| r)).collect();
        let attendu_releves = [
            r#"pause 1 libre=true registre=+0 ts=inchange cache={"192.0.2.31", "192.0.2.32"}"#,
            r#"pause 2 libre=true registre=+0 ts=inchange cache={"192.0.2.11", "192.0.2.32"}"#,
            r#"pause 3 libre=true registre=+1 ts=mural cache={"192.0.2.11", "192.0.2.12", "192.0.2.32", "192.0.2.33"}"#,
            r#"pause 4 libre=true registre=+0 ts=inchange cache={"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.32", "192.0.2.33"}"#,
            r#"pause 5 libre=true registre=+1 ts=mural cache={"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.32", "192.0.2.33"}"#,
            r#"pause 6 libre=true registre=+1 ts=mural cache={"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15", "192.0.2.32", "192.0.2.33"}"#,
            r#"fin registre=+0 ts=inchange cache={"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15", "192.0.2.16", "192.0.2.32"}"#,
        ];
        assert_eq!(releves, attendu_releves, "relevés de chaque pause, puis de la fin :\n{stdout}");
        assert!(stdout.contains("NPE-REFUS-POSE=true\n"), "contrôle : le refus a été posé dans la pause 2 : {stdout}");
        assert!(stdout.contains("NPE-HORLOGE=[true, true, true, true, true, true]\n"), "horloge lue une fois par tour, verrou tenu : {stdout}");
        assert!(stdout.contains("NPE-PAUSES=6,0\n"), "six pauses entre les ticks, aucune du préchauffage (chargé au premier essai) : {stdout}");
        assert!(
            stdout.contains(r#"NPE-RESTANTES={"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15", "192.0.2.16", "192.0.2.32"}"#),
            "les deux échues sont purgées, au tour 1 et au retour : {stdout}"
        );
        let lignes: Vec<&str> = stderr
            .lines()
            .filter(|l| l.starts_with("[netban]") || l.starts_with("[sqlite]") || l.starts_with("NPE-MARQUE"))
            .collect();
        let attendu = [
            "NPE-MARQUE pause-1",
            "NPE-MARQUE pause-2",
            "[netban] WARN purge des bans échus refusée : disk I/O error [SQLITE_IOERR_WRITE, code étendu 778] ; les lignes échues restent en base jusqu'à une purge réussie",
            "[sqlite] erreur du support de la base : disk I/O error [SQLITE_IOERR_WRITE, code étendu 778]",
            "NPE-MARQUE pause-3",
            "NPE-MARQUE pause-4",
            "NPE-MARQUE pause-5",
            "NPE-MARQUE pause-6",
            "[netban] purge des bans échus rétablie",
        ];
        assert_eq!(lignes, attendu, "sortie d'erreur entière de l'enfant :\n{stderr}");
    }

    /// Charge du déroulement levé par la pause de (12) : la seule sortie d'une boucle sans borne.
    struct NbmArretDuTemoin;

    /// (12) LE CHEMIN DE PRODUCTION NE REND JAMAIS LA MAIN : `netban_maintenance_du_store` avec `tours = None`, pauses
    /// et horloge injectées, dans le processus (aucun journal lu). La pause compte ses appels et, au cinquième, lève un
    /// déroulement (`resume_unwind`) : quatre ticks joués, le corps n'est sorti que par lui. Affirmé : la sortie est
    /// CE déroulement (pas `Ok`), cinq pauses, quatre lectures de l'horloge, aucune pause du préchauffage,
    /// l'échue purgée et le cache rechargé au premier tick. Mutants rouges : `None` rend la main après un
    /// tick (MC1), `None` traité comme `Some(0)`.
    #[test]
    fn netban_boucle_de_maintenance_sans_borne_ne_rend_pas_la_main() {
        let _g = NETBAN_TEST_LOCK.lock();
        let c = test_db();
        npe_poser(&c, "192.0.2.51", "1899999900");
        npe_poser(&c, "192.0.2.52", "1900099999");
        netban_cache().write().clear();
        let db = Mutex::new(c);
        let mut pauses = 0u32;
        let mut lectures = 0u32;
        let mut pauses_du_prechauffage = 0u32;
        let issue = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::server::boucles_de_fond::netban_maintenance_du_store(
                &db,
                || pauses_du_prechauffage += 1,
                || {
                    pauses += 1;
                    if pauses == 5 {
                        std::panic::resume_unwind(Box::new(NbmArretDuTemoin));
                    }
                },
                || {
                    lectures += 1;
                    NPE_T + i64::from(lectures)
                },
                None,
            )
        }));
        let cache: BTreeSet<String> = netban_cache().read().keys().cloned().collect();
        netban_cache().write().clear();
        let sortie = match issue {
            Ok(()) => "le corps a rendu la main".to_string(),
            Err(charge) if charge.is::<NbmArretDuTemoin>() => "arrêt du témoin".to_string(),
            Err(_) => "autre panique".to_string(),
        };
        assert_eq!(sortie, "arrêt du témoin", "sans borne, seule la pause du témoin sort de la boucle");
        assert_eq!((pauses, lectures, pauses_du_prechauffage), (5, 4, 0), "(pauses, lectures de l'horloge, pauses du préchauffage)");
        let attendu: BTreeSet<String> = ["192.0.2.52".to_string()].into_iter().collect();
        assert_eq!(npe_restantes(&db.lock()), attendu, "l'échue purgée par les ticks");
        assert_eq!(cache, attendu, "cache rechargé par les ticks");
    }
}
