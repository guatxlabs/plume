    // ============================================================================================
    // P8.25-a + P8.26-a — LES SIGNAUX DE POSTURE SUIVENT L'ARCHIVE, SUR LE CHEMIN NATIF AUSSI.
    // --------------------------------------------------------------------------------------------
    // Deux signaux SOC non purgeables n'avaient qu'un appelant, la sous-commande `backup` : « sauvegarde
    // symétrique : aucun destinataire d'escrow » (P8.25-a) et « restauration non éprouvée » (P8.3-a, le
    // trou jumeau : P8.26-a). Le cycle NATIF (`server::scheduled_backup_cycle`), celui que
    // `deploy/k3s.yaml` active, publiait des archives déchiffrables par le nœud, jamais restaurées,
    // avec pour seul témoin une ligne sur la sortie d'erreur. Trois témoins par signal ci-dessous,
    // puis UNE garde DÉRIVÉE de ce qui écrit l'archive et de ce qui signale — jamais une liste.
    //
    // Chaque témoin relit la base SOURCE après le cycle : c'est là que les signaux s'écrivent (le
    // cycle n'a pas d'autre base), et l'archive, prise AVANT eux, n'en porte pas la trace.
    // ============================================================================================

    /// Une base plume chiffrée, au contrat, sans aucun événement de posture.
    fn base_source_au_contrat(dir: &crate::tmp_possede::TmpPossede, key: &str) -> String {
        let src = dir.sous("source.db").as_str().to_owned();
        let c = open_db_keyed(&src, Some(key)).unwrap();
        c.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&c);
        c.execute("INSERT INTO event(ts,source,category,severity,host,message,fields) VALUES(?1,'sshd','auth',3,'h','m','{}')",
            params![now()]).unwrap();
        src
    }

    /// Les signaux d'une famille présents dans la base : (nombre, nombre que la purge de rétention
    /// AURAIT le droit d'effacer). Le second terme est ce que « non purgeable » veut dire, lu sur le
    /// prédicat de production et non sur une phrase.
    fn signaux(src: &str, key: &str, famille: &str) -> (i64, i64) {
        signaux_cle(src, Some(key), famille)
    }
    /// MÊME lecture, clé OPTIONNELLE : le cas `P9.4-b` porte sur une base EN CLAIR (`PLUME_DB_KEY`
    /// vide, ce que livrent `docker-compose.yml` et `deploy/k3s.yaml`), qui s'ouvre SANS clé.
    fn signaux_cle(src: &str, key: Option<&str>, famille: &str) -> (i64, i64) {
        let c = open_db_keyed(src, key).unwrap();
        let ou = format!("source='plume-config' AND category='health' AND {famille}");
        let n: i64 = c.query_row(&format!("SELECT COUNT(*) FROM event WHERE {ou}"), [], |r| r.get(0)).unwrap();
        let purgeables: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM event WHERE {ou} AND {}", crate::rollups::RETENTION_NONPURGE), [], |r| r.get(0)).unwrap();
        (n, purgeables)
    }
    /// P8.25-a — la posture « symétrique ».
    fn signaux_de_posture(src: &str, key: &str) -> (i64, i64) {
        signaux(src, key, "fields LIKE '%no-age-recipient%'")
    }
    /// P8.26-a — l'exercice de restauration dû, tel que `signal_exercice_du` le marque dans ses
    /// `fields` (`restore_drill` = l'état), tout état confondu. Pas sur `dedup` : la clé STOCKÉE est
    /// cloisonnée par hôte (`dedup_scoped_by_host`), un motif ancré sur la clé de l'émetteur ne trouverait
    /// jamais rien — et le témoin (a) rendrait « aucun signal » pour la mauvaise raison.
    const FAMILLE_EXERCICE: &str = "fields LIKE '%\"restore_drill\":%'";
    fn signaux_d_exercice(src: &str, key: &str) -> (i64, i64) {
        signaux(src, key, FAMILLE_EXERCICE)
    }
    /// L'état d'exercice que porte le DERNIER signal d'exercice (`fields.restore_drill`), s'il y en a un.
    fn etat_du_dernier_signal_d_exercice(src: &str, key: &str) -> Option<String> {
        let c = open_db_keyed(src, Some(key)).unwrap();
        c.query_row(&format!("SELECT json_extract(fields,'$.restore_drill') FROM event WHERE {FAMILLE_EXERCICE} ORDER BY id DESC LIMIT 1"),
            [], |r| r.get(0)).ok()
    }
    /// Un exercice de restauration enregistré À L'INSTANT sur la base source, sur le mode donné.
    fn enregistrer_un_exercice_frais(src: &str, key: &str, chiffrement: crate::backup::BackupKind) {
        let c = open_db_keyed(src, Some(key)).unwrap();
        let ex = crate::exercice_de_restauration::Exercice {
            ts: now(), archive: "plume-exercice.db.age".into(), archive_octets: 4096, chiffrement, tables: 3, lignes: 12,
        };
        crate::exercice_de_restauration::enregistrer(&c, &ex, now()).expect("enregistrement de l'exercice");
    }

    fn archives_publiees(dest: &str) -> Vec<String> {
        std::fs::read_dir(dest).unwrap().filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("plume-") && n.ends_with(".db.age")).collect()
    }

    /// (a) Le cycle natif SANS destinataire publie une archive ET écrit le signal — un seul, non
    /// purgeable, dédupliqué à l'heure (un second cycle dans la même heure n'en ajoute pas).
    #[test]
    fn le_cycle_natif_sans_destinataire_emet_le_signal_de_posture() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p825-sym");
        let key = "p825-cle-symetrique";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();
        assert_eq!(signaux_de_posture(&src, key), (0, 0), "TÉMOIN : aucun signal avant le cycle");

        let seau_avant = now() / 3600; // le seau de dédup est l'heure (cf. `emit_backup_symmetric_signal`)
        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), None);
        assert!(publie.is_some(), "le cycle doit avoir publié une archive");
        assert_eq!(archives_publiees(&dest).len(), 1);
        assert_eq!(signaux_de_posture(&src, key), (1, 0),
            "archive symétrique publiée -> UN signal de posture, que la rétention n'a pas le droit d'effacer");

        // Dédup horaire : le cycle suivant, dans la même heure, n'ajoute pas de second signal. Si l'heure a
        // tourné entre les deux cycles, un second signal est légitime : l'attente est bornée par les seaux
        // traversés, pas figée à 1 (sinon le test rougirait quelques secondes par heure).
        std::thread::sleep(std::time::Duration::from_millis(1100)); // un nom d'archive à la seconde
        let publie2 = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), None);
        assert!(publie2.is_some() && publie2 != publie, "second cycle : une seconde archive, un autre nom");
        let seau_apres = now() / 3600;
        let n = signaux_de_posture(&src, key).0;
        if seau_avant == seau_apres {
            assert_eq!(n, 1, "même heure -> toujours un seul signal (dédup)");
        } else {
            assert!((1..=2).contains(&n), "heure tournée entre les cycles -> un ou deux signaux, jamais plus : {n}");
        }
    }

    /// (b) Le témoin inverse : AVEC destinataire, l'archive est publiée et AUCUN signal de posture
    /// symétrique n'est écrit. Un appel inconditionnel du signal rougit ici. (Le signal d'EXERCICE,
    /// lui, ne regarde pas le destinataire : son témoin inverse est un exercice frais, plus bas.)
    #[test]
    fn le_cycle_natif_avec_destinataire_n_emet_aucun_signal_de_posture() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p825-asym");
        let key = "p825-cle-asymetrique";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();
        let destinataire = age::x25519::Identity::generate().to_public().to_string();

        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), Some(&destinataire));
        assert!(publie.is_some(), "le cycle doit avoir publié une archive");
        assert_eq!(archives_publiees(&dest).len(), 1);
        assert_eq!(signaux_de_posture(&src, key), (0, 0), "destinataire présent -> posture saine, AUCUN signal");
    }

    /// (c) Un cycle qui ÉCHOUE n'avoue aucune posture D'ARCHIVE : on ne signale pas le chiffrement ni
    /// l'éprouvé d'une sauvegarde qui n'existe pas. Ce qu'un tel cycle dit désormais, il le dit dans SA
    /// famille — le signal `P9.4-b` « aucune archive publiée », dont les témoins suivent ce bloc.
    /// Deux échecs distincts, parce qu'ils n'ont pas le même point de sortie : la sauvegarde
    /// refusée (clé fausse : `backup_compressed` rend Err), et la sauvegarde PRODUITE mais jamais
    /// PUBLIÉE (le rename échoue : le chemin final est un répertoire). Un signal posé sur le `Ok` de
    /// `backup_compressed`, avant le rename, passerait le premier et rougirait au second.
    #[test]
    fn un_cycle_natif_qui_echoue_n_avoue_aucune_posture_d_archive() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p825-echec");
        let key = "p825-la-bonne-cle";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();

        // Échec 1 : clé fausse -> `backup_compressed` refuse, rien n'est publié.
        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some("p825-la-MAUVAISE-cle"), None);
        assert!(publie.is_none() && archives_publiees(&dest).is_empty(), "clé fausse : aucune archive");
        assert_eq!((signaux_de_posture(&src, key), signaux_d_exercice(&src, key)), ((0, 0), (0, 0)),
            "sauvegarde refusée -> aucun signal, ni de posture ni d'exercice (P8.26-a)");

        // Échec 2 : le nom canonique est OCCUPÉ par un répertoire non vide -> le rename échoue, le
        // cycle abandonne. Le nom porte l'instant de DÉBUT du cycle (à la seconde) : on occupe la
        // seconde courante et les deux suivantes.
        let t = now();
        for s in t..t + 3 {
            let occupe = format!("{dest}/plume-{}.db.age/occupe", crate::backup::fmt_backup_ts(s));
            std::fs::create_dir_all(&occupe).unwrap();
        }
        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), None);
        assert!(publie.is_none(), "rename impossible : le cycle n'a rien publié");
        assert!(!std::fs::read_dir(&dest).unwrap().filter_map(|e| e.ok()).any(|e| e.path().is_file()),
            "rename impossible : ni archive ni temporaire ne subsiste");
        assert_eq!((signaux_de_posture(&src, key), signaux_d_exercice(&src, key)), ((0, 0), (0, 0)),
            "sauvegarde produite mais JAMAIS publiée -> aucun signal, ni de posture ni d'exercice (ils ne partent qu'après le rename, sur UNE porte — P8.26-a)");
    }

    /// P8.26-a (a) — Le cycle natif publie une archive sur une installation où AUCUN exercice de
    /// restauration n'a jamais été enregistré : le signal « restauration non éprouvée » est écrit — un
    /// seul, non purgeable, dédupliqué au JOUR (un second cycle le même jour n'en ajoute pas). La
    /// condition n'est PAS le destinataire : une archive qui part vers un séquestre et que personne n'a
    /// jamais restaurée est tout aussi non éprouvée, et reçoit le même signal.
    #[test]
    fn le_cycle_natif_sans_exercice_enregistre_emet_le_signal_d_exercice_du() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p826-jamais");
        let key = "p826-cle-jamais";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();
        assert_eq!(signaux_d_exercice(&src, key), (0, 0), "TÉMOIN : aucun signal avant le cycle");

        let jour_avant = now() / 86_400; // le seau de dédup est le JOUR (cf. `signal_exercice_du`)
        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), None);
        assert!(publie.is_some(), "le cycle doit avoir publié une archive");
        assert_eq!(archives_publiees(&dest).len(), 1);
        assert_eq!(signaux_d_exercice(&src, key), (1, 0),
            "archive publiée sans exercice enregistré -> UN signal d'exercice dû, que la rétention n'a pas le droit d'effacer");
        assert_eq!(etat_du_dernier_signal_d_exercice(&src, key).as_deref(), Some("jamais"), "le signal dit QUEL défaut : jamais éprouvée");

        // Dédup quotidienne : le cycle suivant, le même jour, n'ajoute rien. Si le jour a tourné entre les
        // deux cycles, un second signal est légitime : borné par les seaux traversés, pas figé à 1.
        std::thread::sleep(std::time::Duration::from_millis(1100)); // un nom d'archive à la seconde
        let publie2 = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), None);
        assert!(publie2.is_some() && publie2 != publie, "second cycle : une seconde archive, un autre nom");
        let n = signaux_d_exercice(&src, key).0;
        if jour_avant == now() / 86_400 {
            assert_eq!(n, 1, "même jour -> toujours un seul signal d'exercice (dédup)");
        } else {
            assert!((1..=2).contains(&n), "jour tourné entre les cycles -> un ou deux signaux, jamais plus : {n}");
        }

        // Le témoin qui sépare CE signal de celui de P8.25-a : AVEC destinataire, la posture est saine
        // (aucun signal symétrique) mais la restauration reste non éprouvée (un signal d'exercice).
        let dir2 = crate::tmp_possede::TmpPossede::neuf("p826-jamais-asym");
        let src2 = base_source_au_contrat(&dir2, key);
        let dest2 = dir2.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest2).unwrap();
        let destinataire = age::x25519::Identity::generate().to_public().to_string();
        assert!(crate::server::scheduled_backup_cycle(&src2, &dest2, 4, Some(key), Some(&destinataire)).is_some());
        assert_eq!(signaux_de_posture(&src2, key), (0, 0), "destinataire présent -> posture saine");
        assert_eq!(signaux_d_exercice(&src2, key), (1, 0), "…mais jamais restaurée -> le signal d'exercice part quand même");
    }

    /// P8.26-a (b) — Le témoin inverse : un exercice FRAIS est enregistré, sur le mode de l'archive qui
    /// va partir ; le cycle publie et AUCUN signal d'exercice n'est écrit (la posture symétrique, elle,
    /// l'est : la porte a bien été ouverte). Un appel qui émettrait sans lire l'état rougit ici. Puis la
    /// seconde moitié de la condition : le MÊME exercice, symétrique, ne clôt rien si l'archive part vers
    /// un séquestre — le chemin de reprise réel n'a pas été éprouvé, le signal le dit par son état. C'est
    /// ce qui prouve que `escrow_asymetrique` est dérivé du destinataire de l'archive, pas figé.
    #[test]
    fn le_cycle_natif_apres_un_exercice_frais_n_emet_aucun_signal_d_exercice() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p826-frais");
        let key = "p826-cle-frais";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();
        enregistrer_un_exercice_frais(&src, key, crate::backup::BackupKind::Symmetric);

        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), None);
        assert!(publie.is_some(), "le cycle doit avoir publié une archive");
        assert_eq!(archives_publiees(&dest).len(), 1);
        assert_eq!(signaux_de_posture(&src, key), (1, 0), "la porte a été ouverte : la posture symétrique est signalée");
        assert_eq!(signaux_d_exercice(&src, key), (0, 0), "exercice frais sur le mode de l'archive -> AUCUN signal d'exercice");

        // Même exercice (symétrique), mais l'archive suivante part vers un destinataire : le chemin qui
        // servira au sinistre — l'identité d'escrow — n'a jamais servi. Le signal part, et nomme cet état.
        std::thread::sleep(std::time::Duration::from_millis(1100)); // un nom d'archive à la seconde
        let destinataire = age::x25519::Identity::generate().to_public().to_string();
        assert!(crate::server::scheduled_backup_cycle(&src, &dest, 4, Some(key), Some(&destinataire)).is_some());
        assert_eq!(signaux_d_exercice(&src, key), (1, 0), "exercice symétrique, archive vers un séquestre -> un signal");
        assert_eq!(etat_du_dernier_signal_d_exercice(&src, key).as_deref(), Some("mode_non_eprouve"),
            "le signal dit que c'est le MODE qui n'est pas éprouvé, pas l'âge");
    }

    // --------------------------------------------------------------------------------------------
    // L'INSTRUMENT DE LA GARDE DÉRIVÉE CI-DESSOUS : découper une source en UNITÉS — une par fonction —
    // par un VRAI ANALYSEUR SYNTAXIQUE (la caisse `syn`, dépendance de test seulement), puis juger un
    // corpus. Il vit HORS du test pour que les témoins de `posture_de_sauvegarde_reconnaissance.rs`
    // passent par la MÊME voie que le verdict livré, sur des sources d'essai (du texte, pas du code
    // compilé).
    // --------------------------------------------------------------------------------------------

    /// La fonction qui ÉCRIT une archive : ses appelants sont les écrivains jugés.
    const POSTURE_ECRIVAIN: &str = "backup_compressed";
    /// Les écrivains INTÉRIEURS, ÉPINGLÉS par un humain : les fonctions à qui `POSTURE_ECRIVAIN` délègue
    /// l'écriture. Leurs appelants de production (hors `#[cfg(test)]`) sont jugés comme ses appelants.
    /// L'épingle est tenue par le verdict : chaque nom est une fonction du corpus, `POSTURE_ECRIVAIN` en
    /// nomme au moins un, et tout ce qu'elle nomme d'autre est dans `POSTURE_NOMMES_PAR_L_ECRIVAIN`.
    const POSTURE_ECRIVAINS_INTERIEURS: &[&str] = &["backup_compressed_avec_la_cle_et_la_revocation"];
    /// ENSEMBLE NOMMÉ des MENTIONS que fait `POSTURE_ECRIVAIN` d'un nom du corpus (`posture_mentions`), jugé
    /// dans les deux sens par le verdict. Une entrée est une mention SOUS SA FORME, telle que la source
    /// l'écrit : le chemin qui précède le nom (`Vec::new`), un point devant un nom de méthode ou de champ
    /// (`.cle`), `(…)` quand elle appelle, rien pour une valeur ou un nom local (`cle`) ; et pour un alias
    /// que pose un `use … as …` du corpus, `<mention> = <nom qu'il désigne>`. Un nom du corpus est une
    /// fonction à corps, ou un statique ou une constante dont l'initialiseur n'est pas un littéral (ou que
    /// déclarent les jetons d'une macro, dont l'initialiseur n'est pas lu). Une
    /// entrée qui ENTRE — un nom neuf, ou un nom déjà présent sous une autre forme ou un autre chemin — peut
    /// écrire l'archive à sa place : un humain dit si elle l'écrit — alors il épingle la fonction dans
    /// `POSTURE_ECRIVAINS_INTERIEURS` — puis l'ajoute ici. Une entrée qui SORT dit que cet ensemble ne décrit
    /// plus son corps.
    const POSTURE_NOMMES_PAR_L_ECRIVAIN: &[&str] = &[
        // l'écrivain intérieur, épinglé
        "backup_compressed_avec_la_cle_et_la_revocation(…)",
        // lisent la configuration de signature, sans rien écrire
        "cle_de_signature_reglee(…)", "cles_revoquees_reglees(…)",
        // forme une ligne de journal
        "ligne_de_la_revocation_illisible_par_l_ecrivain(…)",
        // `Vec::new` de la bibliothèque standard, homonyme de fonctions `new` du corpus
        "Vec::new(…)",
        // la variable locale `cle`, homonyme de méthodes `cle` du corpus
        "cle",
    ];
    /// Le préfixe des signaux de posture (leurs RACINES sont dérivées, pas listées).
    const POSTURE_PREFIXE_SIGNAL: &str = "signal_";
    /// La pseudo-unité qui recueille, par fichier, ce qui n'est le code d'AUCUNE fonction : constantes,
    /// statiques et autres éléments — au niveau du fichier comme dans le bloc d'une fonction, qui ne les
    /// exécute pas en s'exécutant —, appels de macro au niveau des éléments. Personne ne peut l'appeler :
    /// elle n'émet jamais. Si elle nomme l'écrivain, elle ÉCRIT, et elle est accusée de TOUS les signaux,
    /// même quand ses jetons les nomment : elle rassemble des éléments indépendants, dont aucun n'exécute
    /// les autres. Une écriture hors de toute fonction n'est jamais perdue de vue, ni acquittée.
    const POSTURE_HORS_FONCTION: &str = "(hors fonction)";
    /// Le nom de l'unité d'une DÉFINITION de macro (`macro_rules! nom { … }`), où qu'elle soit écrite :
    /// `macro_rules! <nom>, ligne <L>` — la ligne distingue deux définitions du même nom. Chaque définition
    /// est SA PROPRE unité, jugée sur ses seuls jetons ; personne ne peut l'appeler, elle n'émet pour
    /// personne ; si elle écrit, elle est accusée de TOUS les signaux, même quand ses jetons les nomment :
    /// le bras que choisit l'invocation, et la résolution des noms au site d'appel, décident de ce que son
    /// expansion exécute, ce que ses jetons ne disent pas.
    fn posture_nom_de_definition(d: &syn::ItemMacro) -> String {
        let nom = d.ident.as_ref().map(|i| i.to_string()).unwrap_or_default();
        format!("macro_rules! {nom}, ligne {}", d.ident.as_ref().map(|i| i.span().start().line).unwrap_or_default())
    }
    /// Les sources que la production INCLUT par `include!` : (expression de chemin du site, texte de la
    /// source). Chacune est lue à la compilation des tests par la MÊME expression que son site, puis jugée
    /// comme une source de production, nommée `<fichier qui l'inclut> > include!(<expression>)`. Un site
    /// dont l'expression n'est pas ici fait REFUSER DE CONCLURE en nommant son fichier ; une entrée
    /// qu'aucun site n'atteint est nommée par le verdict (`inclusions_non_atteintes`), et la garde la refuse.
    const POSTURE_INCLUSIONS: &[(&str, &str)] = &[
        (r#"concat!(env!("OUT_DIR"), "/cim_config_version.rs")"#, include_str!(concat!(env!("OUT_DIR"), "/cim_config_version.rs"))),
    ];

    /// Ce que le verdict lit en dur : les inclusions connues, les écrivains intérieurs épinglés et
    /// l'ensemble nommé de ce que nomme `POSTURE_ECRIVAIN`. Les témoins jugent leurs sources d'essai avec
    /// leurs propres tables, par la même voie.
    struct PostureTables<'a> {
        inclusions: &'a [(&'a str, &'a str)],
        ecrivains_interieurs: &'a [&'a str],
        nommes_par_l_ecrivain: &'a [&'a str],
    }
    /// Les tables de production.
    const POSTURE_TABLES: PostureTables<'static> = PostureTables {
        inclusions: POSTURE_INCLUSIONS,
        ecrivains_interieurs: POSTURE_ECRIVAINS_INTERIEURS,
        nommes_par_l_ecrivain: POSTURE_NOMMES_PAR_L_ECRIVAIN,
    };

    /// Une fonction À CORPS retirée de l'arbre de syntaxe, en attente d'être jugée sous son nom.
    struct PostureFonction {
        attributs: Vec<syn::Attribute>,
        signature: syn::Signature,
        corps: syn::Block,
        /// Déclarée dans un module, un `impl`, un trait ou une fonction portés par `#[cfg(test)]`.
        herite_test: bool,
    }

    /// Une UNITÉ jugée : une fonction à corps, la définition d'une macro, ou la pseudo-unité
    /// `POSTURE_HORS_FONCTION` d'un fichier.
    struct PostureUnite {
        nom: String,
        /// Ses attributs, puis ce qui suit son nom, puis son bloc (cf. `posture_unites`).
        jetons: proc_macro2::TokenStream,
        /// Pour une fonction nommée `POSTURE_ECRIVAIN` seulement (vide pour toute autre unité) : chaque
        /// identifiant de ses attributs, de ce qui suit son nom et de son bloc tels que la source les écrit,
        /// ce qui est déclaré en elle compris, avec la forme de sa mention (`posture_mentions`).
        mentions: std::collections::BTreeSet<(String, String)>,
        /// Portée par `#[cfg(test)]`, la sienne ou celle d'un module, d'un `impl`, d'un trait ou d'une
        /// fonction qui l'englobe : absente du programme livré.
        hors_production: bool,
        /// Une fonction, qu'un appel par son nom exécute. La pseudo-unité hors fonction et une définition
        /// de macro ne le sont pas : elles n'émettent jamais, et leurs signaux ne les acquittent pas.
        appelable: bool,
    }

    /// Porté par `#[cfg(test)]` (et rien d'autre : `cfg(any(test, …))` ou `cfg(not(test))` restent du programme livré).
    fn posture_cfg_test(attributs: &[syn::Attribute]) -> bool {
        attributs.iter().any(|a| a.path().is_ident("cfg") && a.parse_args::<syn::Ident>().is_ok_and(|i| i == "test"))
    }

    /// Le genre d'une liaison posée par un motif (`let`, paramètre…), qui ne porte un nom que dans son fichier.
    const POSTURE_LIAISON_DE_MOTIF: &str = "nom lié par un motif";

    /// Une source découpée : ses unités, chaque site `include!` qu'elle porte (position, expression de chemin),
    /// chaque renommage d'un `use … as …` (position, nom importé, alias), le nom de chaque statique ou
    /// constante dont l'initialiseur n'est pas un littéral, et chaque LIAISON qui n'est pas une fonction
    /// (position, genre, nom).
    struct PostureSource {
        unites: Vec<PostureUnite>,
        inclusions: Vec<(String, proc_macro2::TokenStream)>,
        renommages: Vec<(String, String, String)>,
        statiques: Vec<String>,
        liaisons: Vec<(String, String, String)>,
    }

    /// Le parcours qui RETIRE de l'arbre de syntaxe chaque fonction à corps qu'il rencontre — fonction
    /// libre, méthode d'un `impl`, méthode par défaut d'un trait — à toute profondeur (module en ligne,
    /// bloc d'une fonction, d'une fermeture ou d'une constante), et la met de côté sans la parcourir :
    /// elle le sera à son tour, comme unité. Ce qui reste de l'arbre parcouru est donc le corps de son
    /// propriétaire SANS les fonctions déclarées en lui. Il retire de même chaque DÉFINITION de macro
    /// (`macro_rules! nom { … }`), où qu'elle soit écrite : ses jetons ne sont le code d'aucune fonction,
    /// elle sera son unité (`posture_nom_de_definition`). Ce qui reste d'éléments dans un bloc, une fois
    /// le bloc parcouru (statique, constante, `impl`, module, type…), n'est pas le code de la fonction qui
    /// le porte : il est retiré du bloc et ira à la pseudo-unité hors fonction. Il relève aussi chaque
    /// construction que l'analyseur rend TELLE QUELLE, en jetons qu'il n'a pas structurés (`Verbatim`),
    /// chaque renommage d'un `use … as …`, à toute profondeur de l'arbre d'import, chaque statique ou
    /// constante (d'un fichier, d'un module, d'un bloc, d'un `impl` ou d'un trait) dont l'initialiseur n'est
    /// pas un littéral, ou que déclarent les jetons d'une invocation ou d'une définition de macro
    /// (`statiques_des_jetons`), et chaque LIAISON qui n'est pas une fonction : nom lié par un motif
    /// (`let`, paramètre de fonction ou de fermeture, bras de `match`…), statique, constante, structure ou
    /// variante tuple, fonction ou statique d'un bloc `extern`.
    #[derive(Default)]
    struct PostureExtraction {
        fonctions: std::collections::VecDeque<PostureFonction>,
        definitions_de_macro: Vec<syn::ItemMacro>,
        elements_hors_fonction: Vec<syn::Item>,
        /// Le parcours est sous un module, un `impl`, un trait ou une fonction portés par `#[cfg(test)]`.
        sous_test: bool,
        telles_quelles: Vec<String>,
        renommages: Vec<(String, String, String)>,
        statiques: Vec<String>,
        /// Un statique ou une constante que des jetons de macro déclarent sous le nom d'une métavariable.
        statiques_sans_nom: Vec<String>,
        liaisons: Vec<(String, String, String)>,
    }

    impl PostureExtraction {
        /// L'élément, ou rien s'il est une fonction à corps ou une définition de macro (alors mise de côté).
        fn garder(&mut self, element: syn::Item) -> Option<syn::Item> {
            match element {
                syn::Item::Fn(f) => {
                    self.fonctions.push_back(PostureFonction { attributs: f.attrs, signature: f.sig, corps: *f.block, herite_test: self.sous_test });
                    None
                }
                // Un élément-macro NOMMÉ est une définition (`macro_rules! nom { … }`) ; un appel de macro n'a pas de nom.
                syn::Item::Macro(m) if m.ident.is_some() => {
                    self.statiques_des_jetons(&m.mac.tokens);
                    self.definitions_de_macro.push(m);
                    None
                }
                autre => Some(autre),
            }
        }
        fn telle_quelle(&mut self, genre: &str, jetons: &proc_macro2::TokenStream) {
            let texte: String = jetons.to_string().chars().take(160).collect();
            let ou = jetons.clone().into_iter().next().map(|j| posture_position(j.span())).unwrap_or_default();
            self.telles_quelles.push(format!("{ou}{genre} `{texte}`"));
        }
        /// Un statique ou une constante : son nom est retenu quand son initialiseur n'est pas un littéral (un
        /// `_`, qui ne se nomme pas, ne l'est jamais).
        fn statique(&mut self, nom: &syn::Ident, initialiseur: &syn::Expr) {
            use syn::ext::IdentExt;
            if !matches!(initialiseur, syn::Expr::Lit(_)) && nom != "_" { self.statiques.push(nom.unraw().to_string()); }
        }
        /// Une liaison qui n'est pas une fonction, de ce genre, sous ce nom : elle porte le nom comme une
        /// définition le porterait, et un appel par ce nom peut l'exécuter.
        fn liaison(&mut self, genre: &str, nom: &syn::Ident) {
            use syn::ext::IdentExt;
            self.liaisons.push((posture_position(nom.span()), genre.to_string(), nom.unraw().to_string()));
        }
        /// Les statiques et constantes qu'écrivent les jetons d'une invocation ou d'une définition de macro, que
        /// l'analyseur ne structure pas, à toute profondeur de groupe : `static NOM`, `static mut NOM`, `static ref
        /// NOM` (`lazy_static!`) et `const NOM`. Leur initialiseur n'est pas lu : il est tenu pour non littéral,
        /// le côté sûr (un nom de plus dans le corpus). La durée de vie `'static` n'en déclare aucun ; `_` ne se
        /// nomme pas. Un nom de MÉTAVARIABLE (`static $n`) est fixé par chaque invocation, que ces jetons ne
        /// disent pas : il est relevé, et fait refuser de conclure. Cette lecture déborde, du côté sûr seulement :
        /// le mot qui suit `const` est pris pour un nom même quand il n'en déclare aucun (`const fn`, `*const T`
        /// versent `fn` ou `T` au corpus), et un matcher `static $x`, qui ne déclare rien, fait refuser de
        /// conclure ; cela ne peut qu'ajouter des entrées au corpus ou faire refuser, jamais en retirer.
        fn statiques_des_jetons(&mut self, jetons: &proc_macro2::TokenStream) {
            use proc_macro2::TokenTree;
            use syn::ext::IdentExt;
            let suite: Vec<TokenTree> = jetons.clone().into_iter().collect();
            let ponctuation = |m: usize, c: char| matches!(suite.get(m), Some(TokenTree::Punct(p)) if p.as_char() == c);
            for (k, jeton) in suite.iter().enumerate() {
                match jeton {
                    TokenTree::Group(g) => self.statiques_des_jetons(&g.stream()),
                    TokenTree::Ident(mot) if (mot == "static" && !(k >= 1 && ponctuation(k - 1, '\''))) || mot == "const" => {
                        let mut j = k + 1;
                        if mot == "static" && matches!(suite.get(j), Some(TokenTree::Ident(m)) if m == "mut" || m == "ref") { j += 1; }
                        match suite.get(j) {
                            Some(TokenTree::Ident(nom)) if nom != "_" => self.statiques.push(nom.unraw().to_string()),
                            Some(TokenTree::Punct(p)) if p.as_char() == '$' => {
                                let meta = suite.get(j + 1).map(|t| t.to_string()).unwrap_or_default();
                                self.statiques_sans_nom.push(format!("{}`{mot} ${meta}`", posture_position(mot.span())));
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// « ligne L, colonne C : » d'un emplacement de la source analysée (colonne comptée à partir de 1).
    /// La caisse `proc-macro2` ne situe ses jetons qu'avec son trait `span-locations` (dépendance de test).
    fn posture_position(s: proc_macro2::Span) -> String {
        let p = s.start();
        format!("ligne {}, colonne {} : ", p.line, p.column + 1)
    }

    impl syn::visit_mut::VisitMut for PostureExtraction {
        fn visit_file_mut(&mut self, f: &mut syn::File) {
            f.items = std::mem::take(&mut f.items).into_iter().filter_map(|e| self.garder(e)).collect();
            syn::visit_mut::visit_file_mut(self, f);
        }
        // Un module, un `impl` ou un trait porté par `#[cfg(test)]` le transmet aux fonctions déclarées en lui, à
        // toute profondeur ; l'état d'avant est rétabli à sa sortie, pour ce qui le suit.
        fn visit_item_mod_mut(&mut self, m: &mut syn::ItemMod) {
            let avant = self.sous_test;
            self.sous_test |= posture_cfg_test(&m.attrs);
            if let Some((_, elements)) = &mut m.content {
                *elements = std::mem::take(elements).into_iter().filter_map(|e| self.garder(e)).collect();
            }
            syn::visit_mut::visit_item_mod_mut(self, m);
            self.sous_test = avant;
        }
        fn visit_block_mut(&mut self, b: &mut syn::Block) {
            b.stmts = std::mem::take(&mut b.stmts).into_iter().filter_map(|s| match s {
                syn::Stmt::Item(e) => self.garder(e).map(syn::Stmt::Item),
                autre => Some(autre),
            }).collect();
            syn::visit_mut::visit_block_mut(self, b);
            let (elements, code): (Vec<syn::Stmt>, Vec<syn::Stmt>) = std::mem::take(&mut b.stmts).into_iter().partition(|s| matches!(s, syn::Stmt::Item(_)));
            b.stmts = code;
            self.elements_hors_fonction.extend(elements.into_iter().filter_map(|s| match s { syn::Stmt::Item(e) => Some(e), _ => None }));
        }
        fn visit_item_impl_mut(&mut self, i: &mut syn::ItemImpl) {
            let avant = self.sous_test;
            self.sous_test |= posture_cfg_test(&i.attrs);
            i.items = std::mem::take(&mut i.items).into_iter().filter_map(|e| match e {
                syn::ImplItem::Fn(f) => {
                    self.fonctions.push_back(PostureFonction { attributs: f.attrs, signature: f.sig, corps: f.block, herite_test: self.sous_test });
                    None
                }
                autre => Some(autre),
            }).collect();
            syn::visit_mut::visit_item_impl_mut(self, i);
            self.sous_test = avant;
        }
        fn visit_item_trait_mut(&mut self, t: &mut syn::ItemTrait) {
            let avant = self.sous_test;
            self.sous_test |= posture_cfg_test(&t.attrs);
            t.items = std::mem::take(&mut t.items).into_iter().filter_map(|e| match e {
                syn::TraitItem::Fn(syn::TraitItemFn { attrs, sig, default: Some(corps), .. }) => {
                    self.fonctions.push_back(PostureFonction { attributs: attrs, signature: sig, corps, herite_test: self.sous_test });
                    None
                }
                autre => Some(autre),
            }).collect();
            syn::visit_mut::visit_item_trait_mut(self, t);
            self.sous_test = avant;
        }
        fn visit_use_rename_mut(&mut self, r: &mut syn::UseRename) {
            use syn::ext::IdentExt;
            self.renommages.push((posture_position(r.ident.span()), r.ident.unraw().to_string(), r.rename.unraw().to_string()));
            syn::visit_mut::visit_use_rename_mut(self, r);
        }
        fn visit_item_static_mut(&mut self, s: &mut syn::ItemStatic) {
            self.statique(&s.ident, &s.expr);
            self.liaison("statique", &s.ident);
            syn::visit_mut::visit_item_static_mut(self, s);
        }
        fn visit_item_const_mut(&mut self, c: &mut syn::ItemConst) {
            self.statique(&c.ident, &c.expr);
            self.liaison("constante", &c.ident);
            syn::visit_mut::visit_item_const_mut(self, c);
        }
        fn visit_impl_item_const_mut(&mut self, c: &mut syn::ImplItemConst) {
            self.statique(&c.ident, &c.expr);
            self.liaison("constante d'`impl`", &c.ident);
            syn::visit_mut::visit_impl_item_const_mut(self, c);
        }
        fn visit_trait_item_const_mut(&mut self, c: &mut syn::TraitItemConst) {
            if let Some((_, initialiseur)) = &c.default { self.statique(&c.ident, initialiseur); }
            self.liaison("constante de trait", &c.ident);
            syn::visit_mut::visit_trait_item_const_mut(self, c);
        }
        // Les liaisons qui ne sont pas des fonctions : un nom lié par un motif (`let`, paramètre de fonction ou de
        // fermeture, bras de `match`, `for`…, compté seulement si son fichier appelle ce nom), une structure ou une
        // variante tuple (son nom appelé la construit), une fonction ou un statique d'un bloc `extern`.
        fn visit_pat_ident_mut(&mut self, p: &mut syn::PatIdent) {
            self.liaison(POSTURE_LIAISON_DE_MOTIF, &p.ident);
            syn::visit_mut::visit_pat_ident_mut(self, p);
        }
        fn visit_item_struct_mut(&mut self, s: &mut syn::ItemStruct) {
            if matches!(s.fields, syn::Fields::Unnamed(_)) { self.liaison("structure tuple", &s.ident); }
            syn::visit_mut::visit_item_struct_mut(self, s);
        }
        fn visit_variant_mut(&mut self, v: &mut syn::Variant) {
            if matches!(v.fields, syn::Fields::Unnamed(_)) { self.liaison("variante tuple", &v.ident); }
            syn::visit_mut::visit_variant_mut(self, v);
        }
        fn visit_foreign_item_fn_mut(&mut self, f: &mut syn::ForeignItemFn) {
            self.liaison("fonction `extern`", &f.sig.ident);
            syn::visit_mut::visit_foreign_item_fn_mut(self, f);
        }
        fn visit_foreign_item_static_mut(&mut self, s: &mut syn::ForeignItemStatic) {
            self.liaison("statique `extern`", &s.ident);
            syn::visit_mut::visit_foreign_item_static_mut(self, s);
        }
        // Les jetons d'une invocation de macro, que l'analyseur ne structure pas (les définitions sont lues à leur
        // retrait, dans `garder`).
        fn visit_macro_mut(&mut self, m: &mut syn::Macro) {
            self.statiques_des_jetons(&m.tokens);
            syn::visit_mut::visit_macro_mut(self, m);
        }
        // Les huit genres de construction que l'analyseur peut rendre telle quelle.
        fn visit_item_mut(&mut self, e: &mut syn::Item) {
            if let syn::Item::Verbatim(j) = e { self.telle_quelle("élément", j); }
            syn::visit_mut::visit_item_mut(self, e);
        }
        fn visit_impl_item_mut(&mut self, e: &mut syn::ImplItem) {
            if let syn::ImplItem::Verbatim(j) = e { self.telle_quelle("élément d'`impl`", j); }
            syn::visit_mut::visit_impl_item_mut(self, e);
        }
        fn visit_trait_item_mut(&mut self, e: &mut syn::TraitItem) {
            if let syn::TraitItem::Verbatim(j) = e { self.telle_quelle("élément de trait", j); }
            syn::visit_mut::visit_trait_item_mut(self, e);
        }
        fn visit_foreign_item_mut(&mut self, e: &mut syn::ForeignItem) {
            if let syn::ForeignItem::Verbatim(j) = e { self.telle_quelle("élément `extern`", j); }
            syn::visit_mut::visit_foreign_item_mut(self, e);
        }
        fn visit_expr_mut(&mut self, e: &mut syn::Expr) {
            if let syn::Expr::Verbatim(j) = e { self.telle_quelle("expression", j); }
            syn::visit_mut::visit_expr_mut(self, e);
        }
        fn visit_type_mut(&mut self, e: &mut syn::Type) {
            if let syn::Type::Verbatim(j) = e { self.telle_quelle("type", j); }
            syn::visit_mut::visit_type_mut(self, e);
        }
        fn visit_pat_mut(&mut self, e: &mut syn::Pat) {
            if let syn::Pat::Verbatim(j) = e { self.telle_quelle("motif", j); }
            syn::visit_mut::visit_pat_mut(self, e);
        }
        fn visit_type_param_bound_mut(&mut self, e: &mut syn::TypeParamBound) {
            if let syn::TypeParamBound::Verbatim(j) = e { self.telle_quelle("borne", j); }
            syn::visit_mut::visit_type_param_bound_mut(self, e);
        }
    }

    /// Les UNITÉS d'une source, une par FONCTION À CORPS — fonction libre, méthode d'un `impl`, méthode
    /// par défaut d'un trait, fonction imbriquée à toute profondeur, dans un module en ligne, un bloc de
    /// constante ou une fermeture —, précédées de la pseudo-unité `POSTURE_HORS_FONCTION` et suivies d'une
    /// unité par DÉFINITION de macro (`posture_nom_de_definition`) ; et ses sites `include!`. La source
    /// entière est analysée par `syn`. Le corps d'une unité est fait de ses attributs et de ce qui suit
    /// son nom (paramètres génériques, arguments, type rendu, clause `where`, bloc) : il EXCLUT les
    /// fonctions déclarées en elle, jugées seules, les définitions de macro écrites en elle, qui sont
    /// leurs propres unités, et les autres éléments déclarés dans ses blocs (statique, constante…), qui
    /// vont à la pseudo-unité ; il INCLUT ses fermetures, ses blocs et les jetons de ses appels de macro.
    /// Une fonction déclarée dans un module, un `impl`, un trait ou une fonction portés par `#[cfg(test)]`
    /// est hors production comme celle qui le porte elle-même. Une source que l'analyseur refuse, ou dont
    /// il rend une construction telle quelle sans la structurer, est une PANNE D'INSTRUMENT : `Err` situé
    /// (ligne, colonne), jamais un découpage approximatif.
    ///
    /// CE QUE CETTE LECTURE NE TIENT PAS : (1) une fonction engendrée par l'expansion d'une macro n'est pas une
    /// unité (ni un nom du corpus, ni une définition d'un nom d'émetteur), une liaison écrite dans les jetons
    /// d'une macro (un `let`, un paramètre, un statique…) n'est pas une définition d'un nom d'émetteur, et ce
    /// qu'une expansion exécute est jugé là où ses jetons sont écrits : dans le corps qui invoque la macro pour
    /// les jetons de l'appel, dans l'unité de la définition pour les jetons de la définition — le nom d'un
    /// écrivain parmi les uns ou les autres compte pour une écriture ; un `static` qu'un appel de macro déclare
    /// dans une fonction, ainsi `thread_local!`, reste le code de cette fonction, et une fonction imbriquée qui
    /// le lit n'est pas un écrivain ; un statique ou une constante que déclarent les jetons d'une macro est un
    /// nom du corpus quand le mot `static` ou `const` y précède immédiatement son nom (après `mut` ou `ref`) ;
    /// celui dont le mot et le nom ne se suivent pas dans les mêmes jetons (une macro définie hors du corpus
    /// sans ce mot dans l'invocation, ou une macro du corpus qui reçoit ce mot par une métavariable, `$k $n`)
    /// n'en est pas un et ne fait pas refuser de conclure ; un nom d'écrivain que l'expansion compose à partir
    /// de morceaux n'est écrit nulle part et n'est pas lu ; un `use … as …` écrit dans les jetons d'une macro
    /// n'est pas lu comme un import, et l'alias qu'il pose n'est pas résolu ; une macro que nomme
    /// `backup_compressed` n'est pas un nom du corpus ; (2) « appeler » se lit au NOM : une écriture par un
    /// pointeur de fonction, un objet de trait ou une méthode n'est pas un appel libre de l'écrivain (un
    /// `use … as …` lu hors des jetons d'une macro qui renomme un écrivain fait refuser de conclure ; un
    /// statique ou une constante que nomme `backup_compressed` entre dans l'ensemble nommé, sauf si un littéral
    /// l'initialise hors des jetons d'une macro) ; une mention que fait `backup_compressed` sous une forme et
    /// un chemin écrits inchangés ne change pas l'ensemble nommé quand ce qu'elle désigne change (un import, ou
    /// une définition ailleurs, qui reprend le même chemin écrit) ; un appel par le nom d'un émetteur qui
    /// exécute une fonction hors du corpus (d'une caisse externe, importée sans renommage ou écrite par son
    /// chemin) acquitte comme un appel de l'émetteur ; (3) les écrivains intérieurs sont épinglés sur un
    /// étage : l'appel direct d'une fonction qu'un écrivain intérieur appelle, et qui n'est pas épinglée, n'est
    /// pas une écriture, et une fonction de l'ensemble nommé jugée sans écriture n'est pas relue quand son
    /// corps change ; (4) `#[cfg(test)]` ne traverse pas les fichiers : un fichier que déclare ailleurs un
    /// `#[cfg(test)] mod x;`, ou qui porte `#![cfg(test)]` en tête, est jugé comme du code livré — il ne peut
    /// qu'être accusé à tort.
    fn posture_unites(src: &str) -> Result<PostureSource, String> {
        use quote::ToTokens;
        use syn::ext::IdentExt;
        use syn::visit_mut::VisitMut;
        let mut fichier = syn::parse_file(src).map_err(|e| format!("{}l'analyseur syntaxique refuse la source : {e}", posture_position(e.span())))?;
        let inclusions = posture_inclusions(&fichier.to_token_stream());
        let mut extraction = PostureExtraction::default();
        extraction.visit_file_mut(&mut fichier);
        let mut hors_fonction = fichier.into_token_stream();
        let mut unites = Vec::new();
        while let Some(PostureFonction { mut attributs, mut signature, mut corps, herite_test }) = extraction.fonctions.pop_front() {
            // Ce qui est déclaré dans une fonction portée par `#[cfg(test)]` l'est aussi.
            let hors_production = herite_test || posture_cfg_test(&attributs);
            extraction.sous_test = hors_production;
            // Les mentions de l'écrivain se lisent AVANT d'en retirer ce qui est déclaré en lui, sur ses
            // attributs, ce qui suit son nom et son bloc.
            let mentions = if signature.ident.unraw() == POSTURE_ECRIVAIN {
                let mut texte = proc_macro2::TokenStream::new();
                for a in &attributs { a.to_tokens(&mut texte); }
                texte.extend(signature.to_token_stream().into_iter()
                    .skip_while(|j| !matches!(j, proc_macro2::TokenTree::Ident(i) if i == "fn")).skip(2));
                corps.to_tokens(&mut texte);
                posture_mentions(&texte)
            } else {
                std::collections::BTreeSet::new()
            };
            for a in &mut attributs { extraction.visit_attribute_mut(a); }
            extraction.visit_signature_mut(&mut signature);
            extraction.visit_block_mut(&mut corps);
            let mut jetons = proc_macro2::TokenStream::new();
            for a in &attributs { a.to_tokens(&mut jetons); }
            // La signature APRÈS le nom : les qualificatifs, le mot `fn` et le nom sont retirés.
            jetons.extend(signature.to_token_stream().into_iter()
                .skip_while(|j| !matches!(j, proc_macro2::TokenTree::Ident(i) if i == "fn")).skip(2));
            corps.to_tokens(&mut jetons);
            unites.push(PostureUnite { nom: signature.ident.unraw().to_string(), jetons, mentions, hors_production, appelable: true });
        }
        // Les éléments retirés d'un bloc sont du code hors fonction.
        for e in &extraction.elements_hors_fonction { e.to_tokens(&mut hors_fonction); }
        unites.insert(0, PostureUnite { nom: POSTURE_HORS_FONCTION.to_string(), jetons: hors_fonction, mentions: Default::default(), hors_production: false, appelable: false });
        // Chaque définition de macro retirée, d'où qu'elle vienne, est son unité.
        for d in &extraction.definitions_de_macro {
            unites.push(PostureUnite { nom: posture_nom_de_definition(d), jetons: d.to_token_stream(), mentions: Default::default(), hors_production: false, appelable: false });
        }
        if let Some(premiere) = extraction.telles_quelles.first() {
            return Err(format!("l'analyseur rend {} construction(s) telle(s) quelle(s), sans la structurer ; la première : {premiere}",
                extraction.telles_quelles.len()));
        }
        if let Some(premiere) = extraction.statiques_sans_nom.first() {
            return Err(format!("{premiere} : des jetons de macro déclarent un statique ou une constante sous le nom d'une métavariable, que fixe \
                chaque invocation : l'ensemble nommé ne lirait pas ce nom"));
        }
        Ok(PostureSource { unites, inclusions, renommages: extraction.renommages, statiques: extraction.statiques, liaisons: extraction.liaisons })
    }

    /// Les sites `include!` de ces jetons, à toute profondeur de groupe : (position, expression de chemin).
    /// Un `include!` écrit dans un commentaire n'est pas un jeton ; dans une chaîne, il est un littéral.
    fn posture_inclusions(jetons: &proc_macro2::TokenStream) -> Vec<(String, proc_macro2::TokenStream)> {
        use proc_macro2::TokenTree;
        use syn::ext::IdentExt;
        let suite: Vec<TokenTree> = jetons.clone().into_iter().collect();
        let mut out = Vec::new();
        for (k, jeton) in suite.iter().enumerate() {
            match jeton {
                TokenTree::Group(g) => out.extend(posture_inclusions(&g.stream())),
                TokenTree::Ident(i) if i.unraw() == "include" => {
                    if let (Some(TokenTree::Punct(p)), Some(TokenTree::Group(g))) = (suite.get(k + 1), suite.get(k + 2)) {
                        if p.as_char() == '!' { out.push((posture_position(i.span()), g.stream())); }
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Les noms des fonctions LIBRES qu'appellent ces jetons, à toute profondeur de groupe (blocs,
    /// arguments, jetons d'un appel de macro) : un identifiant, brut ou non, suivi d'un groupe entre
    /// parenthèses — directement, ou après des arguments génériques en turbofish (`f::<T>(…)`, sautés
    /// jusqu'au chevron fermant qui les équilibre ; la flèche `->` d'un type de fonction n'en ferme
    /// aucun) —, et qui n'est pas un appel de MÉTHODE (`next.run(` dans chaque middleware ferait
    /// entrer `server::run` dans le point fixe, puis tout ce qui l'appelle), ni une DÉCLARATION (`fn nom(`
    /// d'une fonction sans corps, ou écrite dans les jetons d'une macro). Un appel par un chemin
    /// (`crate::backup::x(`) est un appel libre. Les ARGUMENTS D'UN ATTRIBUT (`#[…]`, `#![…]`) ne sont pas
    /// lus : une macro d'attribut n'exécute pas forcément ses jetons, et une émission qui s'y écrirait
    /// acquitterait sans rien émettre ; le nom d'un écrivain y reste une écriture
    /// (`posture_noms_dans_les_macros`). Un commentaire n'est pas un jeton ; une chaîne est un littéral,
    /// jamais un appel.
    fn posture_appels_libres(jetons: &proc_macro2::TokenStream) -> std::collections::BTreeSet<String> {
        use proc_macro2::{Delimiter, TokenTree};
        use syn::ext::IdentExt;
        fn parcourir(jetons: proc_macro2::TokenStream, out: &mut std::collections::BTreeSet<String>) {
            let suite: Vec<TokenTree> = jetons.into_iter().collect();
            for (k, jeton) in suite.iter().enumerate() {
                match jeton {
                    TokenTree::Group(g) if !posture_arguments_d_attribut(&suite, k) => parcourir(g.stream(), out),
                    TokenTree::Ident(i) => {
                        let apres = posture_turbofish(&suite, k + 1).unwrap_or(k + 1);
                        let appel = matches!(suite.get(apres), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis);
                        let methode = k > 0 && matches!(&suite[k - 1], TokenTree::Punct(p) if p.as_char() == '.');
                        let declaration = k > 0 && matches!(&suite[k - 1], TokenTree::Ident(f) if f == "fn");
                        if appel && !methode && !declaration { out.insert(i.unraw().to_string()); }
                    }
                    _ => {}
                }
            }
        }
        let mut out = std::collections::BTreeSet::new();
        parcourir(jetons.clone(), &mut out);
        out
    }

    /// Le jeton `k` de cette suite est le groupe entre crochets des arguments d'un attribut, extérieur (`#[…]`)
    /// ou intérieur (`#![…]`).
    fn posture_arguments_d_attribut(suite: &[proc_macro2::TokenTree], k: usize) -> bool {
        use proc_macro2::{Delimiter, TokenTree};
        let ponctuation = |m: usize, c: char| matches!(suite.get(m), Some(TokenTree::Punct(p)) if p.as_char() == c);
        matches!(suite.get(k), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Bracket)
            && k >= 1 && (ponctuation(k - 1, '#') || (k >= 2 && ponctuation(k - 1, '!') && ponctuation(k - 2, '#')))
    }

    /// L'indice qui suit les arguments génériques d'un turbofish commençant en `j` (`::<…>`), s'il y en a un.
    fn posture_turbofish(suite: &[proc_macro2::TokenTree], j: usize) -> Option<usize> {
        let ponctuation = |m: usize, c: char| matches!(suite.get(m), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == c);
        if !(ponctuation(j, ':') && ponctuation(j + 1, ':') && ponctuation(j + 2, '<')) { return None; }
        let mut profondeur = 0usize;
        for m in j + 2..suite.len() {
            if ponctuation(m, '<') { profondeur += 1; }
            if ponctuation(m, '>') && !ponctuation(m - 1, '-') {
                profondeur -= 1;
                if profondeur == 0 { return Some(m + 1); }
            }
        }
        None
    }

    /// Ce que ces jetons NOMMENT, avec la FORME de chaque mention : (identifiant, mention), pour chaque
    /// identifiant, brut ou non, à toute profondeur de groupe — appelé, passé comme valeur (`&f`, chemin en
    /// argument), suivi d'un turbofish, segment d'un chemin quel qu'il soit, nom de méthode ou de champ, nom
    /// local. La mention est l'identifiant précédé du chemin qui le précède tel qu'écrit (`Vec::new` ; un
    /// `::` que ne précède aucun identifiant — chemin global, `<T as Trait>::`, arguments génériques — est
    /// écrit `::`) ou d'un point (`.cle`, méthode ou champ ; `..` est un intervalle), et suivi de `(…)`
    /// quand il est appelé, directement ou après un turbofish. Un commentaire n'est pas un jeton ; une
    /// chaîne est un littéral.
    fn posture_mentions(jetons: &proc_macro2::TokenStream) -> std::collections::BTreeSet<(String, String)> {
        use proc_macro2::{Delimiter, TokenTree};
        use syn::ext::IdentExt;
        fn parcourir(jetons: proc_macro2::TokenStream, out: &mut std::collections::BTreeSet<(String, String)>) {
            let suite: Vec<TokenTree> = jetons.into_iter().collect();
            let ponctuation = |m: usize, c: char| matches!(suite.get(m), Some(TokenTree::Punct(p)) if p.as_char() == c);
            for (k, jeton) in suite.iter().enumerate() {
                match jeton {
                    TokenTree::Group(groupe) => parcourir(groupe.stream(), out),
                    TokenTree::Ident(i) => {
                        let nom = i.unraw().to_string();
                        let mut avant = String::new();
                        let mut debut = k;
                        while debut >= 2 && ponctuation(debut - 2, ':') && ponctuation(debut - 1, ':') {
                            match debut.checked_sub(3).and_then(|m| suite.get(m)) {
                                Some(TokenTree::Ident(segment)) => { avant = format!("{}::{avant}", segment.unraw()); debut -= 3; }
                                _ => { avant = format!("::{avant}"); break; }
                            }
                        }
                        if debut >= 1 && ponctuation(debut - 1, '.') && !(debut >= 2 && ponctuation(debut - 2, '.')) { avant = format!(".{avant}"); }
                        let suivant = posture_turbofish(&suite, k + 1).unwrap_or(k + 1);
                        let appel = matches!(suite.get(suivant), Some(TokenTree::Group(parentheses)) if parentheses.delimiter() == Delimiter::Parenthesis);
                        out.insert((nom.clone(), format!("{avant}{nom}{}", if appel { "(…)" } else { "" })));
                    }
                    _ => {}
                }
            }
        }
        let mut out = std::collections::BTreeSet::new();
        parcourir(jetons.clone(), &mut out);
        out
    }

    /// Les identifiants de ces jetons, brut ou non, à toute profondeur de groupe. Un commentaire n'est pas
    /// un jeton ; une chaîne est un littéral.
    fn posture_identifiants(jetons: &proc_macro2::TokenStream) -> std::collections::BTreeSet<String> {
        use syn::ext::IdentExt;
        let mut out = std::collections::BTreeSet::new();
        for jeton in jetons.clone() {
            match jeton {
                proc_macro2::TokenTree::Group(g) => out.extend(posture_identifiants(&g.stream())),
                proc_macro2::TokenTree::Ident(i) => { out.insert(i.unraw().to_string()); }
                _ => {}
            }
        }
        out
    }

    /// Ce que nomment les jetons des INVOCATIONS de macro (`nom!(…)`, `nom![…]`, `nom! {…}`) portées par ces
    /// jetons, à toute profondeur de groupe : l'expansion peut composer un appel avec un nom écrit dans
    /// l'invocation et des parenthèses écrites dans la définition. Un groupe qui suit un identifiant et un
    /// `!` est lu ainsi même quand l'identifiant est un mot-clé (`if !(…)`) : le côté sûr, il ne peut
    /// qu'ajouter une écriture. Sont lus de même les jetons d'une DÉFINITION de macro (`macro_rules! nom
    /// { … }`), où le nom peut être écrit et les parenthèses à l'invocation (`m!()(…)`), et les arguments
    /// d'un ATTRIBUT (`#[…]`, `#![…]`), qu'une macro d'attribut exécute.
    fn posture_noms_dans_les_macros(jetons: &proc_macro2::TokenStream) -> std::collections::BTreeSet<String> {
        use proc_macro2::{Delimiter, TokenTree};
        let suite: Vec<TokenTree> = jetons.clone().into_iter().collect();
        let ponctuation = |m: usize, c: char| matches!(suite.get(m), Some(TokenTree::Punct(p)) if p.as_char() == c);
        let mut out = std::collections::BTreeSet::new();
        for (k, jeton) in suite.iter().enumerate() {
            if let TokenTree::Group(g) = jeton {
                let invoque = k >= 2 && matches!(&suite[k - 1], TokenTree::Punct(p) if p.as_char() == '!') && matches!(&suite[k - 2], TokenTree::Ident(_));
                let definition = k >= 3 && matches!(&suite[k - 1], TokenTree::Ident(_)) && ponctuation(k - 2, '!')
                    && matches!(&suite[k - 3], TokenTree::Ident(m) if m == "macro_rules");
                let attribut = g.delimiter() == Delimiter::Bracket && k >= 1 && (ponctuation(k - 1, '#') || (k >= 2 && ponctuation(k - 1, '!') && ponctuation(k - 2, '#')));
                out.extend(if invoque || definition || attribut { posture_identifiants(&g.stream()) } else { posture_noms_dans_les_macros(&g.stream()) });
            }
        }
        out
    }

    /// Le verdict de la garde sur un corpus : les signaux dérivés, leurs émetteurs, et chaque écrivain
    /// avec les signaux qu'il n'atteint pas.
    struct PostureDesEcrivains {
        signaux: Vec<String>,
        emetteurs: Vec<(String, Vec<String>)>,
        /// (fichier, unité, signaux manquants)
        ecrivains: Vec<(String, String, Vec<String>)>,
        /// Les inclusions connues (expression de chemin) qu'aucun site `include!` du corpus n'atteint.
        inclusions_non_atteintes: Vec<String>,
    }

    impl PostureDesEcrivains {
        /// Les signaux dont AUCUN émetteur n'est parmi les fonctions libres `appels`.
        fn manquants(&self, appels: &std::collections::BTreeSet<String>) -> Vec<String> {
            self.emetteurs.iter().filter(|(_, em)| !em.iter().any(|e| appels.contains(e))).map(|(s, _)| s.clone()).collect()
        }
        /// Les écrivains accusés, nommés `fichier::unité n'atteint pas : …`.
        fn muets(&self) -> Vec<String> {
            self.ecrivains.iter().filter(|(_, _, m)| !m.is_empty())
                .map(|(f, n, m)| format!("{f}::{n} n'atteint pas : {}", m.join(", "))).collect()
        }
    }

    /// Juge un corpus `(nom de fichier, source)` avec les tables de production `POSTURE_TABLES`.
    fn posture_des_ecrivains(corpus: &[(String, String)]) -> Result<PostureDesEcrivains, String> {
        posture_des_ecrivains_selon(corpus, &POSTURE_TABLES)
    }

    /// Juge un corpus `(nom de fichier, source)`, chaque source qu'il inclut par `include!` comprise (lue dans
    /// `tables.inclusions`, cf. `POSTURE_INCLUSIONS`). Les SIGNAUX sont les fonctions dont le nom commence par
    /// `POSTURE_PREFIXE_SIGNAL` et qu'aucune autre d'entre elles n'appelle ; les ÉMETTEURS d'un signal, le
    /// point fixe de ses appelants (une unité qui n'est pas appelable — la pseudo-unité hors fonction, une
    /// définition de macro — n'en est jamais) ; les ÉCRIVAINS, les unités — `POSTURE_ECRIVAIN` exceptée —
    /// qui écrivent par `POSTURE_ECRIVAIN`, ou par un écrivain INTÉRIEUR épinglé (`tables.ecrivains_interieurs`)
    /// sans être hors production (`#[cfg(test)]`, le leur ou hérité). Écrire par une fonction, c'est l'appeler
    /// (appel LIBRE lu dans les jetons du corps, `posture_appels_libres`) ou écrire son nom dans les jetons
    /// d'une invocation de macro, d'une définition de macro ou d'un attribut (`posture_noms_dans_les_macros`) ;
    /// émettre reste un appel libre hors des arguments d'un attribut, jamais une simple mention. Un écrivain appelable manque les signaux dont
    /// il n'atteint aucun émetteur ; un écrivain qui n'est pas appelable les manque TOUS.
    ///
    /// L'ÉPINGLE EST TENUE, sinon la garde REFUSE DE CONCLURE en nommant ce qui a changé : un `use … as …`
    /// qui renomme un écrivain ; un écrivain intérieur épinglé qu'aucune fonction du corpus ne définit ;
    /// l'ensemble des mentions que fait `POSTURE_ECRIVAIN` d'un nom du corpus (`posture_mentions`, sur ses
    /// attributs, ce qui suit son nom et son bloc tels que la source les écrit, ce qui est déclaré en elle
    /// compris ; un nom du corpus est une unité appelable, de production ou non, ou un statique ou une
    /// constante qu'un littéral n'initialise pas, déclarés par l'analyseur ou par les jetons d'une macro ; un
    /// alias d'un `use … as …` du corpus est résolu, en chaîne, vers chaque nom du corpus qu'il désigne) qui
    /// n'est pas `tables.nommes_par_l_ecrivain`, dans un sens ou dans l'autre ; `POSTURE_ECRIVAIN` au corpus
    /// sans nommer aucun écrivain intérieur épinglé ; un statique ou une constante que des jetons de macro
    /// déclarent sous le nom d'une métavariable. LES ÉMETTEURS SONT TENUS PAR LEUR NOM : un nom d'émetteur
    /// qu'une unité appelle et que portent plusieurs définitions du corpus (fonctions ; alias d'un `use … as
    /// …` ; liaisons qui ne sont pas des fonctions : nom lié par un motif — `let`, paramètre de fonction ou de
    /// fermeture… — qu'une unité de son fichier appelle, statique, constante, structure ou variante tuple,
    /// fonction ou statique d'un bloc `extern`) fait refuser de conclure en les nommant.
    fn posture_des_ecrivains_selon(corpus: &[(String, String)], tables: &PostureTables) -> Result<PostureDesEcrivains, String> {
        /// (fichier, unité, appels libres, écrivains par qui elle écrit, hors production, appelable)
        type Jugee = (String, String, std::collections::BTreeSet<String>, std::collections::BTreeSet<String>, bool, bool);
        let inclusions = tables.inclusions;
        let ecrivains: Vec<&str> = std::iter::once(POSTURE_ECRIVAIN).chain(tables.ecrivains_interieurs.iter().copied()).collect();
        let mut production: Vec<Jugee> = Vec::new();
        let mut nommes_lus: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();
        // (fichier, position, nom importé, alias) de chaque `use … as …` du corpus ; noms des statiques et des
        // constantes du corpus dont l'initialiseur n'est pas un littéral.
        let mut renommages: Vec<(String, String, String, String)> = Vec::new();
        let mut statiques: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        // (fichier, position, genre, nom) de chaque liaison du corpus qui n'est pas une fonction.
        let mut liaisons: Vec<(String, String, String, String)> = Vec::new();
        let mut a_lire: std::collections::VecDeque<(String, String)> = corpus.iter().cloned().collect();
        let mut atteintes = std::collections::BTreeSet::new();
        while let Some((f, src)) = a_lire.pop_front() {
            let source = posture_unites(&src).map_err(|e| format!("{f} : {e}"))?;
            for (ou, chemin) in &source.inclusions {
                let k = inclusions.iter()
                    .position(|(expression, _)| expression.parse::<proc_macro2::TokenStream>().is_ok_and(|e| e.to_string() == chemin.to_string()))
                    .ok_or_else(|| format!("{f} : {ou}`include!({chemin})` inclut une source que le corpus ne lit pas"))?;
                if atteintes.insert(k) {
                    a_lire.push_back((format!("{f} > include!({})", inclusions[k].0), inclusions[k].1.to_string()));
                }
            }
            if let Some((ou, nom, alias)) = source.renommages.iter().find(|(_, nom, _)| ecrivains.contains(&nom.as_str())) {
                return Err(format!("{f} : {ou}`use … {nom} as {alias}` renomme un écrivain : ses appels sous l'alias ne se liraient pas au nom"));
            }
            renommages.extend(source.renommages.iter().map(|(ou, nom, alias)| (f.clone(), ou.clone(), nom.clone(), alias.clone())));
            statiques.extend(source.statiques);
            let mut appels_du_fichier: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for u in source.unites {
                let appels = posture_appels_libres(&u.jetons);
                appels_du_fichier.extend(appels.iter().cloned());
                let dans_les_macros = posture_noms_dans_les_macros(&u.jetons);
                let ecrit = ecrivains.iter().filter(|e| appels.contains(**e) || dans_les_macros.contains(**e)).map(|e| e.to_string()).collect();
                nommes_lus.extend(u.mentions);
                production.push((f.clone(), u.nom, appels, ecrit, u.hors_production, u.appelable));
            }
            // Un nom lié par un motif ne vit que dans la fonction qui l'écrit : il ne porte un nom que pour un appel
            // de SON fichier, et n'est compté que si une unité de ce fichier appelle ce nom (la production lie
            // `let run = …` sans appeler `run` là où elle l'écrit). Une liaison d'élément peut être importée
            // ailleurs : elle est toujours comptée.
            liaisons.extend(source.liaisons.into_iter()
                .filter(|(_, genre, nom)| genre != POSTURE_LIAISON_DE_MOTIF || appels_du_fichier.contains(nom))
                .map(|(ou, genre, nom)| (f.clone(), ou, genre, nom)));
        }
        let fonctions: std::collections::BTreeSet<&str> = production.iter().filter(|j| j.5).map(|j| j.1.as_str()).collect();
        if let Some(i) = tables.ecrivains_interieurs.iter().find(|i| !fonctions.contains(**i)) {
            return Err(format!("`{i}`, écrivain intérieur épinglé, n'est défini par aucune fonction du corpus : renommé ou disparu, l'épingle ne désigne plus rien"));
        }
        // Les noms qu'un nom DÉSIGNE à travers les `use … as …` du corpus, en chaîne : lui-même, et le nom importé
        // par chaque alias qui porte un nom déjà désigné. Un alias `_` ne se nomme pas.
        let designes = |nom: &str| -> std::collections::BTreeSet<String> {
            let mut d = std::collections::BTreeSet::from([nom.to_string()]);
            loop {
                let avant = d.len();
                for (_, _, importe, alias) in &renommages {
                    if alias != "_" && d.contains(alias) { d.insert(importe.clone()); }
                }
                if d.len() == avant { return d; }
            }
        };
        // L'ensemble lu : chaque mention d'un nom du corpus (fonction à corps, statique ou constante qu'un littéral
        // n'initialise pas) sous sa forme, et `<mention> = <nom>` pour chaque nom du corpus qu'elle désigne par un alias.
        let mut nommes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut noms_nommes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for (nom, mention) in &nommes_lus {
            for designe in designes(nom) {
                if !fonctions.contains(designe.as_str()) && !statiques.contains(&designe) { continue; }
                nommes.insert(if designe == *nom { mention.clone() } else { format!("{mention} = {designe}") });
                noms_nommes.insert(designe);
            }
        }
        let entrees: Vec<&String> = nommes.iter().filter(|n| !tables.nommes_par_l_ecrivain.contains(&n.as_str())).collect();
        let sorties: Vec<&&str> = tables.nommes_par_l_ecrivain.iter().filter(|n| !nommes.contains(**n)).collect();
        if !entrees.is_empty() || !sorties.is_empty() {
            return Err(format!("les mentions que fait `{POSTURE_ECRIVAIN}` des noms du corpus ont changé — entrées : {entrees:?} ; sorties : {sorties:?} : \
                une entrée peut écrire l'archive à sa place (un humain dit si elle l'écrit, et l'épingle), une sortie dit que l'ensemble nommé ne décrit plus son corps"));
        }
        if fonctions.contains(POSTURE_ECRIVAIN) && !tables.ecrivains_interieurs.iter().any(|i| noms_nommes.contains(*i)) {
            return Err(format!("`{POSTURE_ECRIVAIN}` ne nomme aucun écrivain intérieur épinglé ({:?}) : l'épingle ne dit plus à quelle fonction elle délègue l'écriture",
                tables.ecrivains_interieurs));
        }
        let candidats: Vec<&Jugee> = production.iter().filter(|(_, nom, ..)| nom.starts_with(POSTURE_PREFIXE_SIGNAL)).collect();
        let signaux: Vec<String> = candidats.iter()
            .filter(|(_, nom, ..)| !candidats.iter().any(|(_, autre, appels, ..)| autre != nom && appels.contains(nom)))
            .map(|(_, nom, ..)| nom.clone()).collect();
        let emetteurs_de = |racine: &str| -> Vec<String> {
            let mut emetteurs = vec![racine.to_string()];
            loop {
                let avant = emetteurs.len();
                for (_, nom, appels, _, _, appelable) in &production {
                    if *appelable && !emetteurs.contains(nom) && emetteurs.iter().any(|e| appels.contains(e)) {
                        emetteurs.push(nom.clone());
                    }
                }
                if emetteurs.len() == avant { return emetteurs; }
            }
        };
        let mut verdict = PostureDesEcrivains {
            emetteurs: signaux.iter().map(|s| (s.clone(), emetteurs_de(s))).collect(),
            signaux,
            ecrivains: Vec::new(),
            inclusions_non_atteintes: inclusions.iter().enumerate().filter(|(k, _)| !atteintes.contains(k)).map(|(_, (e, _))| e.to_string()).collect(),
        };
        // Un émetteur est tenu par son NOM : un nom d'émetteur que portent plusieurs définitions du corpus — fonctions,
        // alias d'un `use … as …`, liaisons qui ne sont pas des fonctions (une fermeture ou un pointeur lié par `let`, un
        // paramètre — appelés dans leur fichier —, un statique, une constante, une structure tuple…) — ne dit pas ce qu'exécute un appel par ce nom :
        // celle qui n'émet rien acquitterait qui l'appelle, et un émetteur qui masque ainsi son propre appel d'émetteur
        // n'émettrait plus en restant dans le point fixe. Un tel nom qu'une unité appelle fait refuser de conclure.
        for (s, em) in &verdict.emetteurs {
            for e in em.iter().filter(|e| production.iter().any(|j| j.2.contains(*e))) {
                let porteurs: Vec<String> = production.iter().filter(|j| j.5 && j.1 == *e).map(|j| format!("{}::{}", j.0, j.1))
                    .chain(renommages.iter().filter(|r| r.3 == *e).map(|(f, ou, importe, alias)| format!("{f} : {ou}`use … {importe} as {alias}`")))
                    .chain(liaisons.iter().filter(|l| l.3 == *e).map(|(f, ou, genre, nom)| format!("{f} : {ou}{genre} `{nom}`")))
                    .collect();
                if porteurs.len() > 1 {
                    return Err(format!("`{e}`, émetteur de `{s}` qu'une unité appelle, est porté par {} définitions ({}) : un appel par ce nom ne dit pas \
                        laquelle il exécute, et celle qui n'émet rien acquitterait qui l'appelle", porteurs.len(), porteurs.join(" ; ")));
                }
            }
        }
        verdict.ecrivains = production.iter()
            .filter(|(_, nom, _, ecrit, hors_production, _)| nom != POSTURE_ECRIVAIN && (ecrit.contains(POSTURE_ECRIVAIN)
                || (!hors_production && tables.ecrivains_interieurs.iter().any(|i| ecrit.contains(*i)))))
            .map(|(f, nom, appels, _, _, appelable)| (f.clone(), nom.clone(), if *appelable { verdict.manquants(appels) } else { verdict.signaux.clone() }))
            .collect();
        Ok(verdict)
    }

    /// Le corpus de production : chaque source de `src/` hors `src/tests/` et hors les `tests.rs` de
    /// module (cold_store en porte un), nommée par son CHEMIN sous `src/` — plusieurs modules s'appellent
    /// `mod.rs`, et un nom de fichier seul ne dirait pas lequel accuser ou lequel l'analyseur refuse.
    fn posture_corpus_de_production() -> Vec<(String, String)> {
        let racine = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut fichiers = Vec::new();
        crate::db_open::door_tests::rs_files(&racine, &mut fichiers);
        fichiers.iter()
            .filter(|f| !f.starts_with(racine.join("tests")) && f.file_name().is_some_and(|n| n != "tests.rs"))
            .map(|f| (f.strip_prefix(&racine).unwrap_or(f).to_string_lossy().into_owned(), std::fs::read_to_string(f).unwrap()))
            .collect()
    }

    /// GARDE DÉRIVÉE : tout chemin de production qui ÉCRIT une archive (appelle `backup_compressed`, ou un
    /// écrivain intérieur épinglé à qui elle délègue l'écriture) atteint TOUS les signaux de posture —
    /// directement, ou par une fonction de production qui les émet. Les ÉCRIVAINS sont dérivés des
    /// appelants de `backup_compressed` et des appelants de production (hors `#[cfg(test)]`) des écrivains
    /// intérieurs, ÉPINGLÉS par un ensemble nommé (`POSTURE_ECRIVAINS_INTERIEURS`) que le verdict tient
    /// contre le corps de `backup_compressed` (`POSTURE_NOMMES_PAR_L_ECRIVAIN`) ; les SIGNAUX sont les
    /// fonctions de production dont le nom commence par `signal_` et qu'aucune autre d'entre elles n'appelle — la RACINE conditionnelle, celle qui
    /// décide depuis la connexion seule (`signal_exercice_du` reçoit son état de son appelant : un chemin
    /// qui l'appellerait directement DICTERAIT l'état au lieu de le lire, et ne serait pas acquitté ;
    /// `emit_backup_symmetric_signal` émet sans regarder le destinataire, même raison). Pour chaque
    /// signal, les ÉMETTEURS sont le point fixe de ses appelants, et chaque écrivain doit en être.
    ///
    /// CHAQUE SOURCE EST LUE PAR UN ANALYSEUR SYNTAXIQUE (`syn`) ET L'UNITÉ EST LA FONCTION À CORPS, OÙ
    /// QU'ELLE SOIT DÉCLARÉE : à la racine d'un fichier comme dans un bloc `impl`, un trait (méthode par
    /// défaut), un module en ligne, une autre fonction, une fermeture ou un bloc de constante
    /// (`posture_unites`). Ce qui n'est le code d'aucune fonction (statique, constante… au niveau du
    /// fichier comme dans un bloc) est jugé dans une pseudo-unité par fichier ; chaque définition de macro,
    /// même écrite dans une fonction, est sa propre unité ; l'une comme l'autre, si elle écrit, est accusée
    /// de tous les signaux. Une source incluse par `include!` est lue par la même expression de chemin et
    /// jugée comme une source de production (`POSTURE_INCLUSIONS`).
    ///
    /// CE QUE CETTE LECTURE NE TIENT PAS : (1) une fonction engendrée par l'expansion d'une macro n'est pas une
    /// unité (ni un nom du corpus, ni une définition d'un nom d'émetteur), une liaison écrite dans les jetons
    /// d'une macro (un `let`, un paramètre, un statique…) n'est pas une définition d'un nom d'émetteur, et ce
    /// qu'une expansion exécute est jugé là où ses jetons sont écrits : dans le corps qui invoque la macro pour
    /// les jetons de l'appel, dans l'unité de la définition pour les jetons de la définition — le nom d'un
    /// écrivain parmi les uns ou les autres compte pour une écriture ; un `static` qu'un appel de macro déclare
    /// dans une fonction, ainsi `thread_local!`, reste le code de cette fonction, et une fonction imbriquée qui
    /// le lit n'est pas un écrivain ; un statique ou une constante que déclarent les jetons d'une macro est un
    /// nom du corpus quand le mot `static` ou `const` y précède immédiatement son nom (après `mut` ou `ref`) ;
    /// celui dont le mot et le nom ne se suivent pas dans les mêmes jetons (une macro définie hors du corpus
    /// sans ce mot dans l'invocation, ou une macro du corpus qui reçoit ce mot par une métavariable, `$k $n`)
    /// n'en est pas un et ne fait pas refuser de conclure ; un nom d'écrivain que l'expansion compose à partir
    /// de morceaux n'est écrit nulle part et n'est pas lu ; un `use … as …` écrit dans les jetons d'une macro
    /// n'est pas lu comme un import, et l'alias qu'il pose n'est pas résolu ; une macro que nomme
    /// `backup_compressed` n'est pas un nom du corpus ; (2) « appeler » se lit au NOM : une écriture par un
    /// pointeur de fonction, un objet de trait ou une méthode n'est pas un appel libre de l'écrivain (un
    /// `use … as …` lu hors des jetons d'une macro qui renomme un écrivain fait refuser de conclure ; un
    /// statique ou une constante que nomme `backup_compressed` entre dans l'ensemble nommé, sauf si un littéral
    /// l'initialise hors des jetons d'une macro) ; une mention que fait `backup_compressed` sous une forme et
    /// un chemin écrits inchangés ne change pas l'ensemble nommé quand ce qu'elle désigne change (un import, ou
    /// une définition ailleurs, qui reprend le même chemin écrit) ; un appel par le nom d'un émetteur qui
    /// exécute une fonction hors du corpus (d'une caisse externe, importée sans renommage ou écrite par son
    /// chemin) acquitte comme un appel de l'émetteur ; (3) les écrivains intérieurs sont épinglés sur un
    /// étage : l'appel direct d'une fonction qu'un écrivain intérieur appelle, et qui n'est pas épinglée, n'est
    /// pas une écriture, et une fonction de l'ensemble nommé jugée sans écriture n'est pas relue quand son
    /// corps change ; (4) `#[cfg(test)]` ne traverse pas les fichiers : un fichier que déclare ailleurs un
    /// `#[cfg(test)] mod x;`, ou qui porte `#![cfg(test)]` en tête, est jugé comme du code livré — il ne peut
    /// qu'être accusé à tort.
    ///
    /// L'INSTRUMENT EST VALIDÉ AVANT DE CONCLURE : l'analyseur lit chaque fichier de production sans le
    /// refuser (sinon la garde REFUSE de conclure plutôt que de juger un découpage approximatif), chaque
    /// site `include!` est une inclusion connue et chaque inclusion connue est atteinte, l'épingle des
    /// écrivains intérieurs est tenue (`posture_des_ecrivains_selon` : aucun `use … as …` ne renomme un
    /// écrivain, chaque écrivain intérieur épinglé est une fonction du corpus que nomme `backup_compressed`,
    /// et les mentions qu'elle fait des noms du corpus sont l'ensemble nommé, dans les deux sens ; aucun
    /// statique ni constante n'est déclaré par des jetons de macro sous le nom d'une métavariable), aucun nom
    /// d'émetteur appelé n'est porté par deux définitions du corpus (liaisons qui ne sont pas des fonctions
    /// comprises), au moins DEUX
    /// signaux dérivés (la posture symétrique de P8.25-a et l'exercice de restauration de
    /// P8.26-a — sous ce plancher, un signal a été renommé hors de la dérivation et la garde refuse de
    /// conclure plutôt que d'acquitter sur moins), au moins deux écrivains trouvés (la sous-commande et
    /// le cycle natif, les deux chemins connus), un corps synthétique qui écrit sans émettre est ACCUSÉ
    /// pour chaque signal, le même corps qui émet tous les signaux est ACQUITTÉ, et un corps qui ne
    /// nomme l'écrivain qu'en commentaire n'est pas un écrivain. Le point fixe des émetteurs est jugé
    /// contre un ENSEMBLE NOMMÉ, dans les deux sens (un nom qui entre, un nom qui sort). Les formes
    /// d'en-tête et les emplacements ont leurs témoins dans `posture_de_sauvegarde_reconnaissance.rs`.
    #[test]
    fn toute_ecriture_d_archive_en_production_emet_tous_les_signaux_de_posture() {
        const ECRIVAIN: &str = POSTURE_ECRIVAIN;
        const PREFIXE_SIGNAL: &str = POSTURE_PREFIXE_SIGNAL;
        // Les appels libres d'un fragment de source, lus par la MÊME voie que les corps des unités.
        let appels = |fragment: &str| posture_appels_libres(&fragment.parse().expect("INSTRUMENT : fragment de témoin illisible"));

        let corpus = posture_corpus_de_production();
        let verdict = posture_des_ecrivains(&corpus).unwrap_or_else(|e| panic!(
            "la garde REFUSE de conclure : {e} — juger un découpage approximatif imputerait une écriture à la mauvaise fonction, et juger sur une épingle périmée perdrait de vue un écrivain"));
        let PostureDesEcrivains { signaux, emetteurs, ecrivains, inclusions_non_atteintes } = &verdict;
        let manquants = |fragment: &str| verdict.manquants(&appels(fragment));
        eprintln!("[posture-sauvegarde] signaux dérivés : {signaux:?} ; émetteurs : {emetteurs:?} ; écrivains (signaux manquants) : {ecrivains:?}");
        eprintln!("[posture-sauvegarde] écrivains intérieurs épinglés (tenus) : {POSTURE_ECRIVAINS_INTERIEURS:?} ; inclusions non atteintes : {inclusions_non_atteintes:?}");

        // Validation de l'instrument, puis la propriété.
        assert!(signaux.len() >= 2, "l'instrument ne dérive que {} signal(aux) de posture ({signaux:?}) : un signal a été renommé hors du préfixe `{PREFIXE_SIGNAL}` ou la dérivation ne lit plus les corps (attendus : la posture symétrique et l'exercice de restauration) — la garde REFUSE de conclure sur moins", signaux.len());
        assert!(ecrivains.len() >= 2, "l'instrument ne trouve que {} écrivain(s) d'archive : il ne lit plus les corps (attendus : la sous-commande `backup` et `scheduled_backup_cycle`)", ecrivains.len());
        assert!(ecrivains.iter().any(|(_, n, _)| n == "scheduled_backup_cycle"), "la dérivation n'a pas retrouvé le cycle natif : elle est inerte");
        assert!(inclusions_non_atteintes.is_empty(),
            "ces inclusions connues ne sont plus atteintes par aucun site `include!` de production : {inclusions_non_atteintes:?} — la table ne décrit plus le corpus");
        // Les témoins sont ASSEMBLÉS : une chaîne littérale qui nommerait l'écrivain ferait passer ce test
        // pour un test qui sauvegarde aux yeux de la garde du verrou (elle ne dépouille pas les chaînes).
        let nu = format!("    let st = {ECRIVAIN}(a, b, k, r)?;\n");
        // Le témoin d'acquittement nomme les RACINES dérivées, pas une fonction de production qui les
        // regroupe : sinon une mutation de production ferait échouer l'INSTRUMENT, avec le mauvais
        // diagnostic, au lieu de la propriété.
        let garde = signaux.iter().fold(nu.clone(), |acc, s| format!("{acc}    {s}(&conn, r, now());\n"));
        let prose = format!("    // {ECRIVAIN}(a, b, k, r) — en commentaire seulement\n");
        assert!(appels(&nu).contains(ECRIVAIN) && manquants(&nu).len() == signaux.len(), "le prédicat n'ACCUSE pas un écrivain muet pour CHAQUE signal : {:?}", manquants(&nu));
        assert!(manquants(&garde).is_empty(), "le prédicat n'ACQUITTE pas un écrivain qui émet tous les signaux : il accuserait tout ({:?})", manquants(&garde));
        for s in signaux {
            let partiel = format!("{nu}    {s}(&conn, r, now());\n");
            assert_eq!(manquants(&partiel).len(), signaux.len() - 1, "un écrivain qui n'émet QUE `{s}` doit être accusé pour chacun des autres signaux");
        }
        assert!(!appels(&prose).contains(ECRIVAIN), "un commentaire qui nomme l'écrivain ne doit pas compter pour une écriture");
        assert!(!appels("    next.run(req).await").contains("run") && appels("    server::run(conf)").contains("run"),
            "un appel de MÉTHODE ne doit pas compter pour un appel de la fonction libre homonyme");
        // Le point fixe des émetteurs est un ENSEMBLE NOMMÉ, jugé dans les deux sens — pas un compte, qu'une
        // entrée et une sortie simultanées laisseraient intact. Un nom qui ENTRE a pu y venir par homonymie
        // (tout écrivain qui l'appellerait serait alors acquitté à tort) ; un nom qui SORT dit qu'un maillon
        // de la chaîne n'est plus lu. L'un comme l'autre se relit avant de changer cette liste.
        const EMETTEURS_ATTENDUS: &[&str] = &[
            // la sous-commande `backup` et la conversion de la base au repos
            "main", "produire_et_verifier_l_archive", "convertir_la_base_au_repos",
            // le cycle natif et sa chaîne de lancement, jusqu'au démarrage du serveur
            "signaler_ce_qu_implique_l_archive_publiee", "scheduled_backup_cycle", "run_scheduled_backup",
            "run_scheduled_backup_objet", "boucle_du_planificateur", "demarrer_le_planificateur",
            "spawn_backup_scheduler", "spawn_background_jobs", "run",
        ];
        for (s, em) in emetteurs {
            let entres: Vec<&String> = em.iter().filter(|e| *e != s && !EMETTEURS_ATTENDUS.contains(&e.as_str())).collect();
            let sortis: Vec<&&str> = EMETTEURS_ATTENDUS.iter().filter(|a| !em.iter().any(|e| e == **a)).collect();
            assert!(entres.is_empty() && sortis.is_empty(),
                "le point fixe des émetteurs de `{s}` a changé — entrés : {entres:?} (un nom court y entre par homonymie, et tout écrivain qui l'appellerait serait acquitté à tort) ; sortis : {sortis:?} (un maillon de la chaîne n'est plus lu) ; point fixe lu : {em:?}");
        }

        let muets = verdict.muets();
        assert!(muets.is_empty(),
            "ces chemins de production ÉCRIVENT une archive sans émettre tous les signaux de posture :\n  {}\n\
             Une archive publiée sans ces signaux est, selon le signal manquant, déchiffrable par le nœud (P8.25-a) ou \
             jamais restaurée (P8.26-a) avec, pour seul témoin, une ligne de journal — les deux trous fermés sur le cycle natif.", muets.join("\n  "));
    }

    // ============================================================================================
    // ============================================================================================
    // P9.4-a — LA PREMIÈRE ATTENTE DU PLANIFICATEUR EST DÉRIVÉE DE LA DERNIÈRE ARCHIVE.
    // --------------------------------------------------------------------------------------------
    // Un redémarrage repoussait la sauvegarde d'un intervalle ENTIER, en silence ; un processus qui
    // redémarre plus souvent que son intervalle n'en produisait jamais. La fonction ci-dessous est ce
    // qui décide du premier cycle ; elle est PURE sur un répertoire fabriqué, avec des mtimes posés.
    // ============================================================================================

    /// Une archive fabriquée dans `dir`, dont le fichier porte l'instant `mtime` (secondes epoch).
    fn archive_datee(dir: &std::path::Path, nom: &str, mtime: i64) {
        let chemin = dir.join(nom);
        let f = std::fs::File::create(&chemin).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtime as u64)).unwrap();
    }

    /// (1) AUCUNE ARCHIVE -> 0 : quand on ne sait pas, on sauvegarde. Répertoire ABSENT -> 0 aussi, et la
    /// mesure DIT que le répertoire n'était pas lisible : l'abandon est compté, jamais tu.
    #[test]
    fn p94a_sans_archive_la_premiere_sauvegarde_est_immediate() {
        let dir = crate::tmp_possede::TmpPossede::neuf("p94a-vide");
        let d = dir.to_string_lossy().into_owned();
        let m = crate::server::premiere_attente_derivee(&d, 3600, 1_800_000_000);
        assert_eq!((m.secondes, m.archives_regulieres, m.repertoire_lisible), (0, 0, true));
        let absent = crate::server::premiere_attente_derivee(&format!("{d}/inexistant"), 3600, 1_800_000_000);
        assert_eq!((absent.secondes, absent.repertoire_lisible), (0, false), "répertoire illisible -> tout de suite, ET c'est dit");
    }

    /// (2) UNE ARCHIVE FRAÎCHE -> le RESTE de l'intervalle, jamais l'intervalle entier ; une archive plus
    /// vieille que l'intervalle -> 0. Et c'est la plus RÉCENTE qui décide.
    #[test]
    fn p94a_l_attente_est_le_reste_de_l_intervalle_depuis_la_derniere_archive() {
        let dir = crate::tmp_possede::TmpPossede::neuf("p94a-reste");
        let d = dir.to_string_lossy().into_owned();
        let maintenant = 1_800_000_000i64;
        archive_datee(&dir, "plume-20260101T000000Z.db.age", maintenant - 5_000);
        archive_datee(&dir, "plume-20260102T000000Z.db.age", maintenant - 100);
        let m = crate::server::premiere_attente_derivee(&d, 3600, maintenant);
        assert_eq!(m.secondes, 3500, "la plus récente décide : 3600 - 100");
        assert_eq!((m.archives_regulieres, m.entrees_illisibles), (2, 0), "deux archives lues, rien d'illisible");
        assert_eq!(crate::server::premiere_attente_derivee(&d, 60, maintenant).secondes, 0, "archive plus vieille que l'intervalle -> tout de suite");
        assert_eq!(crate::server::premiere_attente_derivee(&d, 3600, maintenant - 200).secondes, 3600, "horloge en retard sur l'archive -> borné à l'intervalle, jamais au-delà");
    }

    /// (3) SEULES LES ARCHIVES RÉGULIÈRES COMPTENT — classées par le classificateur de production, pas par un
    /// motif recopié : un instantané pré-migration, un préschéma ou un fichier temporaire ne datent pas la cadence.
    #[test]
    fn p94a_seules_les_archives_regulieres_datent_la_cadence() {
        let dir = crate::tmp_possede::TmpPossede::neuf("p94a-classes");
        let d = dir.to_string_lossy().into_owned();
        let maintenant = 1_800_000_000i64;
        archive_datee(&dir, "premigrate-abc1234-20260102T000000Z.db.age", maintenant - 10);
        archive_datee(&dir, "plume-20260102T000000Z-preschema119.db.age", maintenant - 10);
        archive_datee(&dir, ".plume-20260102T000000Z.db.age.tmp.4242", maintenant - 10);
        archive_datee(&dir, "notes.txt", maintenant - 10);
        let m = crate::server::premiere_attente_derivee(&d, 3600, maintenant);
        assert_eq!((m.secondes, m.archives_regulieres), (0, 0), "aucune archive RÉGULIÈRE -> tout de suite");
        archive_datee(&dir, "plume-20260101T000000Z.db.age", maintenant - 1_000);
        let m = crate::server::premiere_attente_derivee(&d, 3600, maintenant);
        assert_eq!((m.secondes, m.archives_regulieres), (2600, 1), "la régulière seule fait foi, même plus ancienne que les autres");
    }

    // P9.4-b — UN CYCLE QUI NE PRODUIT RIEN LE DIT ; UN CYCLE QUI PRODUIT NE DIT RIEN.
    // --------------------------------------------------------------------------------------------
    // LE DÉFAUT, MESURÉ SUR LES SOURCES le 2026-08-25. La branche de SUCCÈS du cycle natif lève deux
    // signaux de posture NON PURGEABLES (les témoins (a) à (d) ci-dessus). Sa branche d'ÉCHEC écrivait
    // UNE ligne sur la sortie d'erreur et rendait la main. Or `backup_compressed` REFUSE dès sa
    // première instruction quand la clé de base est vide, et les deux déploiements conteneurisés
    // ARMENT ce cycle en livrant `PLUME_DB_KEY` VIDE : à intervalle régulier un cycle partait,
    // échouait, et AUCUNE archive n'était jamais écrite — sans qu'aucune surface ne le dise.
    //
    // LES DEUX TÉMOINS, ET LE SECOND EST LE CŒUR. (1) un cycle SANS CLÉ ne publie rien et le signal
    // PART, non purgeable, dédupliqué à l'heure, son étape prise dans un ensemble FERMÉ et sa cause
    // NOMMANT la clé requise ; (2) un cycle qui PUBLIE n'émet AUCUN signal de cette famille — et le
    // témoin croisé (la posture symétrique, elle, est bien écrite) prouve que ce silence est une
    // décision et non une base qu'on n'aurait pas su ouvrir. Sans (2), une version qui crierait
    // TOUJOURS passerait (1) sans rien prouver.
    //
    // PUIS UNE GARDE DÉRIVÉE DU CORPS DU CYCLE : chaque sortie « aucune archive » de
    // `scheduled_backup_cycle` émet. Rien n'est énuméré — un TROISIÈME point de sortie ajouté demain
    // est contrôlé d'office.
    // ============================================================================================

    /// Une base plume EN CLAIR (aucune clé) au contrat : EXACTEMENT ce que livrent `docker-compose.yml`
    /// et `deploy/k3s.yaml` par défaut (`PLUME_DB_KEY` vide -> `db_key()` rend `None`). C'est la base
    /// sur laquelle le cycle natif tourne dans ces deux déploiements.
    fn base_source_en_clair(dir: &crate::tmp_possede::TmpPossede) -> String {
        let src = dir.sous("source.db").as_str().to_owned();
        let c = open_db_keyed(&src, None).unwrap();
        c.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&c);
        c.execute("INSERT INTO event(ts,source,category,severity,host,message,fields) VALUES(?1,'sshd','auth',3,'h','m','{}')",
            params![now()]).unwrap();
        src
    }

    /// P9.4-b — la famille « ce cycle n'a publié AUCUNE archive », telle que l'émetteur la marque dans
    /// ses `fields`. Pas sur `dedup` : la clé STOCKÉE est cloisonnée par hôte (`dedup_scoped_by_host`),
    /// un motif ancré dessus ne trouverait jamais rien et le témoin rendrait « aucun signal » pour la
    /// mauvaise raison — la même faute que celle déjà relevée sur la famille EXERCICE.
    const FAMILLE_SANS_ARCHIVE: &str = "fields LIKE '%\"backup_cycle\":\"no_archive\"%'";
    fn signaux_sans_archive(src: &str, key: Option<&str>) -> (i64, i64) {
        signaux_cle(src, key, FAMILLE_SANS_ARCHIVE)
    }
    /// L'ÉTAPE et la CAUSE que porte le DERNIER signal « aucune archive », s'il y en a un.
    fn etape_et_cause_du_dernier_signal_sans_archive(src: &str, key: Option<&str>) -> Option<(String, String)> {
        let c = open_db_keyed(src, key).unwrap();
        c.query_row(
            &format!("SELECT json_extract(fields,'$.step'), json_extract(fields,'$.cause') FROM event \
                      WHERE {FAMILLE_SANS_ARCHIVE} ORDER BY id DESC LIMIT 1"),
            [], |r| Ok((r.get(0)?, r.get(1)?))).ok()
    }

    /// P9.4-b (1) — LE CAS DU DÉPLOIEMENT CONTENEUR/CLUSTER, JOUÉ : base EN CLAIR, cycle armé, aucune
    /// clé. La sauvegarde compressée refuse, RIEN n'est écrit dans la destination — pas même un
    /// temporaire — et le cycle l'écrit dans la base, une fois, non purgeable, avec l'étape et la cause.
    #[test]
    fn le_cycle_natif_sans_cle_ne_publie_rien_et_le_dit() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p94b-sans-cle");
        let src = base_source_en_clair(&dir);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();
        assert_eq!(signaux_sans_archive(&src, None), (0, 0), "TÉMOIN : aucun signal avant le cycle");

        let seau_avant = now() / 3600; // le seau de dédup est l'heure (cf. `emit_backup_cycle_failed_signal`)
        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 24, None, None);
        assert!(publie.is_none(), "sans clé, la sauvegarde compressée REFUSE : ce cycle ne publie rien");
        assert!(archives_publiees(&dest).is_empty(), "aucune archive ne doit exister");
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0,
            "la destination doit rester VIDE — pas même un temporaire : c'est ce que l'exploitant y trouve");
        assert_eq!(signaux_sans_archive(&src, None), (1, 0),
            "cycle sans archive -> UN signal, que la rétention n'a pas le droit d'effacer");

        let (etape, cause) = etape_et_cause_du_dernier_signal_sans_archive(&src, None).expect("le signal doit porter son étape et sa cause");
        assert!(crate::backup::CAUSES_DE_CYCLE_SANS_ARCHIVE.contains(&etape.as_str()),
            "l'étape `{etape}` sort de l'ensemble FERMÉ {:?} : la cardinalité de l'étiquette n'est plus bornée",
            crate::backup::CAUSES_DE_CYCLE_SANS_ARCHIVE);
        assert_eq!(etape, crate::backup::CYCLE_SANS_ARCHIVE_SAUVEGARDE_REFUSEE, "la sauvegarde a été REFUSÉE, pas produite-puis-perdue");
        assert!(cause.contains("PLUME_DB_KEY"),
            "la cause doit NOMMER la clé requise — sans elle, l'exploitant lit « échec » sans savoir quoi poser : {cause}");

        // DÉDUP HORAIRE : le cycle suivant, dans la même heure, n'ajoute pas de second signal — sinon un
        // `PLUME_BACKUP_INTERVAL` bas noierait l'exploitant sous le même fait. Si l'heure a tourné entre
        // les deux, un second signal est légitime : l'attente est bornée par les seaux traversés.
        std::thread::sleep(std::time::Duration::from_millis(1100)); // un nom d'archive à la seconde
        assert!(crate::server::scheduled_backup_cycle(&src, &dest, 24, None, None).is_none(), "second cycle : toujours rien");
        let n = signaux_sans_archive(&src, None).0;
        if seau_avant == now() / 3600 {
            assert_eq!(n, 1, "même heure -> toujours un seul signal (dédup)");
        } else {
            assert!((1..=2).contains(&n), "heure tournée entre les cycles -> un ou deux signaux, jamais plus : {n}");
        }
    }

    /// P9.4-b (2) — LE TÉMOIN INVERSE, ET C'EST LUI QUI REND LE PREMIER OPPOSABLE : un cycle qui PUBLIE
    /// n'émet AUCUN signal de cette famille. Le témoin CROISÉ, dans le même corps, interdit de lire ce
    /// silence comme une cécité : la posture symétrique, elle, EST écrite sur la même base par le même
    /// cycle — la porte a donc bien été ouverte, et l'absence du signal `P9.4-b` est une décision.
    #[test]
    fn un_cycle_natif_qui_publie_n_emet_aucun_signal_de_cycle_sans_archive() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p94b-publie");
        let key = "p94b-la-bonne-cle";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();

        let publie = crate::server::scheduled_backup_cycle(&src, &dest, 24, Some(key), None);
        assert!(publie.is_some(), "le cycle doit avoir publié une archive");
        assert_eq!(archives_publiees(&dest).len(), 1);
        assert_eq!(signaux_sans_archive(&src, Some(key)), (0, 0),
            "une archive A ÉTÉ publiée -> AUCUN signal « aucune archive ». Une version qui crierait à chaque cycle rougit ici");
        assert_eq!(signaux_de_posture(&src, key), (1, 0),
            "TÉMOIN CROISÉ : la posture symétrique EST écrite sur cette base par ce cycle — le silence ci-dessus n'est pas une base qu'on n'a pas su ouvrir");
    }

    /// P9.4-b (3) — LE SECOND POINT DE SORTIE SANS ARCHIVE, et il n'a pas la même étape : la sauvegarde
    /// est PRODUITE dans le temporaire mais jamais PUBLIÉE (le nom canonique est occupé par un
    /// répertoire -> le rename échoue). Rien n'est servi, rien n'est prunable ; le cycle le dit avec
    /// l'étape `publication_impossible`, distincte du refus. Une étiquette unique fondrait les deux
    /// causes, qui n'appellent pas le même geste.
    #[test]
    fn un_cycle_natif_qui_ne_publie_pas_son_temporaire_le_dit_avec_sa_propre_etape() {
        let _reglages = VERROU_ENV_PROCESSUS.read(); // `scheduled_backup_cycle` -> `backup_compressed` LIT les réglages
        let dir = crate::tmp_possede::TmpPossede::neuf("p94b-rename");
        let key = "p94b-cle-rename";
        let src = base_source_au_contrat(&dir, key);
        let dest = dir.sous("backups").as_str().to_owned();
        std::fs::create_dir_all(&dest).unwrap();

        // Le nom porte l'instant de DÉBUT du cycle (à la seconde) : on occupe la seconde courante et les
        // deux suivantes par un répertoire NON VIDE, que `rename` ne peut pas écraser.
        let t = now();
        for s in t..t + 3 {
            let occupe = format!("{dest}/plume-{}.db.age/occupe", crate::backup::fmt_backup_ts(s));
            std::fs::create_dir_all(&occupe).unwrap();
        }
        assert!(crate::server::scheduled_backup_cycle(&src, &dest, 24, Some(key), None).is_none(), "rename impossible : rien n'est publié");
        assert_eq!(signaux_sans_archive(&src, Some(key)), (1, 0), "cycle sans archive -> UN signal non purgeable");
        let (etape, cause) = etape_et_cause_du_dernier_signal_sans_archive(&src, Some(key)).expect("étape et cause dues");
        assert_eq!(etape, crate::backup::CYCLE_SANS_ARCHIVE_PUBLICATION_IMPOSSIBLE,
            "produite-mais-jamais-publiée n'est pas un refus : l'étape doit les distinguer");
        assert!(cause.contains("rename"), "la cause doit dire ce qui a échoué : {cause}");
        // Et les DEUX familles d'archive publiée restent muettes : rien n'a été publié.
        assert_eq!((signaux_de_posture(&src, key), signaux_d_exercice(&src, key)), ((0, 0), (0, 0)),
            "aucune archive publiée -> aucune posture d'archive avouée");
    }

    /// P9.4-b (4) — GARDE DÉRIVÉE DU CORPS DU CYCLE : CHAQUE sortie « aucune archive » de
    /// `scheduled_backup_cycle` émet le signal. Rien n'est énuméré — la population est faite des
    /// `return None` du corps LIVRÉ, commentaires retirés ; un TROISIÈME point de sortie ajouté demain
    /// est contrôlé sans être nommé ici.
    ///
    /// L'INSTRUMENT EST VALIDÉ AVANT DE CONCLURE : un plancher sur le nombre de sorties réellement
    /// LUES (sous lui, c'est la lecture qui est cassée et la garde REFUSE de conclure plutôt que de
    /// rendre vert en étant aveugle), un corps synthétique qui sort sans émettre est ACCUSÉ, le même
    /// corps qui émet est ACQUITTÉ, et un corps qui ne nomme l'émission qu'en COMMENTAIRE est accusé.
    #[test]
    fn toute_sortie_sans_archive_du_cycle_natif_emet_le_signal() {
        use crate::db_open::door_tests::sans_commentaire;
        const EMETTEUR: &str = "signaler_qu_aucune_archive_n_a_ete_publiee";
        const SORTIE: &str = "return None;";
        /// Sous ce nombre de sorties réellement lues, c'est l'instrument qui est cassé.
        const PLANCHER_SORTIES: usize = 2;

        /// Les sorties « aucune archive » qui n'émettent PAS : pour chaque `return None;` du corps, les
        /// lignes qui le précèdent DANS SON BLOC (jusqu'à l'accolade ouvrante la plus proche) doivent
        /// nommer l'émetteur. Rend (sorties lues, numéros de ligne fautifs).
        fn sorties_muettes(corps: &str) -> (usize, Vec<usize>) {
            let lignes: Vec<String> = corps.lines().map(|l| sans_commentaire(l).to_string()).collect();
            let (mut vues, mut muettes) = (0usize, Vec::new());
            for (i, l) in lignes.iter().enumerate() {
                if !l.contains(SORTIE) { continue; }
                vues += 1;
                // remonte jusqu'à l'ouverture du bloc qui porte cette sortie (ou le début du corps)
                // Un APPEL, pas une MENTION : `let _ = (X, signaler_qu_...)` nomme l'émetteur sans
                // l'exécuter, et acquittait à tort — mesuré en MUTANT ce module le 2026-08-25.
                let mut emet = false;
                for j in (0..i).rev() {
                    if lignes[j].contains(&format!("{EMETTEUR}(")) { emet = true; break; }
                    if lignes[j].trim_end().ends_with('{') { break; }
                }
                if !emet { muettes.push(i + 1); }
            }
            (vues, muettes)
        }

        // Témoins de la lecture, dans les DEUX sens, avant de juger le corps livré.
        let muet = "    match x {\n        Err(e) => {\n            eprintln!(\"{e}\");\n            return None;\n        }\n    }\n";
        let garde = format!("    match x {{\n        Err(e) => {{\n            eprintln!(\"{{e}}\");\n            {EMETTEUR}(db, key, ETAPE, &e);\n            return None;\n        }}\n    }}\n");
        let prose = format!("    match x {{\n        Err(e) => {{\n            // {EMETTEUR}(db, key, ETAPE, &e) — en commentaire seulement\n            return None;\n        }}\n    }}\n");
        assert_eq!(sorties_muettes(muet), (1, vec![4]), "la lecture n'ACCUSE pas une sortie muette");
        assert_eq!(sorties_muettes(&garde).1, Vec::<usize>::new(), "la lecture n'ACQUITTE pas une sortie qui émet");
        assert_eq!(sorties_muettes(&prose).1, vec![4], "une émission écrite en COMMENTAIRE ne doit pas acquitter");
        // MESURÉ le 2026-08-25 en mutant le module : la première version de cette lecture cherchait le
        // NOM de l'émetteur, et `let _ = (ETAPE, signaler_…);` l'acquittait sans rien exécuter — un
        // correctif dégénéré serait passé. Un appel se distingue d'une mention par sa parenthèse.
        let mention = format!("    match x {{\n        Err(e) => {{\n            let _ = (ETAPE, {EMETTEUR});\n            return None;\n        }}\n    }}\n");
        assert_eq!(sorties_muettes(&mention).1, vec![4], "une MENTION de l'émetteur, sans appel, ne doit pas acquitter");

        let fichier = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/server/sauvegarde_planifiee.rs");
        let source = std::fs::read_to_string(&fichier).expect("le module de l'ordonnanceur doit être lisible");
        let debut = source.find("pub(crate) fn scheduled_backup_cycle").expect("INSTRUMENT : le cycle n'est plus dans ce module");
        // BORNÉ à l'accolade fermante d'indentation 0 : sans cette borne, une fonction écrite APRÈS le
        // cycle verrait ses propres `return None` jugés par cette garde, avec le mauvais diagnostic.
        let fin = source[debut..].find("\n}\n").map(|i| debut + i).unwrap_or(source.len());
        let corps = &source[debut..fin];
        let (vues, muettes) = sorties_muettes(corps);
        eprintln!("[p94b] {vues} sortie(s) `{SORTIE}` lue(s) dans le cycle natif ; muettes : {muettes:?}");
        assert!(vues >= PLANCHER_SORTIES,
            "{vues} sortie(s) `{SORTIE}` lue(s) dans `scheduled_backup_cycle`, plancher {PLANCHER_SORTIES} : la lecture est cassée, la garde REFUSE de conclure");
        assert!(muettes.is_empty(),
            "ces sorties du cycle natif rendent la main SANS ARCHIVE et SANS SIGNAL (lignes {muettes:?} du corps lu) : \
             un cycle qui ne produit rien redeviendrait invisible, comme il l'était avant P9.4-b — l'exploitant \
             croirait disposer de la rétention annoncée à côté et n'aurait AUCUNE archive.");
    }
