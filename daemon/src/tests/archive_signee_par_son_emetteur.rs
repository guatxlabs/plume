// =====================================================================================
// UNE ARCHIVE DIT QUI L'A PRODUITE (`backup/signature_d_archive.rs` ; `backup/dump_restauration.rs` :
// `backup_compressed_avec_la_cle`, `restaurer_une_archive` ; `backup/mod.rs` : `backup_compressed_legacy`,
// `BackupStats::phrase_des_tailles` ; `backup/verification.rs` : `verifier_une_archive` ; `exercice_de_restauration.rs` :
// `attestation_avec_signature`, `signature_attestee` ; `main.rs` : `backup-signing-keygen`).
//
// LE DÉFAUT, MESURÉ SUR 47b55368 : une archive fabriquée hors du démon (dump typé écrit à la main, ou base SQLite écrite
// par rusqlite), compressée par zstd et chiffrée par la bibliothèque age pour la clé PUBLIQUE du destinataire, se
// restaurait dans les deux formats, sa ligne `forge` comprise : rien ne disait qui l'avait produite.
//
// DÉSORMAIS : la signature Ed25519 de l'émetteur voyage dans une trame ignorable zstd posée après la trame de la charge,
// dans le flux age ; la restauration condense la charge relue, juge la trame contre les clés de confiance de
// l'opérateur AVANT toute publication, et refuse sous trois causes nommées (non signée ; signataire qui n'est pas de
// confiance ; signature invalide). Le drapeau admet une archive non signée, jamais les deux autres. Les trames et les
// signatures des témoins sont construites ICI (étiquette de domaine, version et condensé écrits en toutes lettres) :
// une production qui changerait le message signé ne relirait plus ce que ces témoins signent.
//
// CE QUE CES TÉMOINS NE TIENNENT PAS : le comportement d'un binaire d'AVANT ce changement devant une archive signée est
// une mesure faite sur 47b55368 (restauration réussie dans les deux formats) ; ici n'en reste que la moitié qui se
// rejoue sans ce binaire, le décodeur zstd multi-trame qu'il employait, qui redonne la charge à l'octet.
// =====================================================================================

mod archive_signee_par_son_emetteur {
    use super::*;
    use crate::backup::{CauseNonSignee, CleDeSignature, IssueDeSignature, PolitiqueDeSignature, SignatureEcrite, SUFFIXE_RESTAURATION_EN_COURS};
    use ed25519_dalek::Signer;
    use sha2::Digest;

    const CLE: &str = "cn1-cle-de-test-de-restauration";
    const ETIQUETTE: &[u8] = b"plume-archive-signature\0";

    // Les phrases attendues, écrites ici en toutes lettres (jamais relues de la production).
    const REFUS_NON_SIGNEE: &str = "restore : signature : archive NON SIGNÉE, refusée (une archive d'avant la signature se restaure par le drapeau --allow-unsigned)";
    const REFUS_INCONNU: &str = "restore : signature : signataire qui n'est pas de confiance, archive refusée (aucun drapeau ne la fait passer)";
    const REFUS_INVALIDE: &str = "restore : signature : signature INVALIDE (charge altérée, signature tronquée ou mal formée), archive refusée (aucun drapeau ne la fait passer)";
    const ADMISE_PAR_LE_DRAPEAU: &str = "archive NON SIGNÉE, admise sans signature par le drapeau --allow-unsigned : son émetteur n'est pas prouvé";

    fn chemin(racine: &std::path::Path, nom: &str) -> String {
        racine.join(nom).to_string_lossy().into_owned()
    }

    const CN1_ENFANT: &str = "CN1_ENFANT_MAIN";

    fn cle_neuve() -> ed25519_dalek::SigningKey {
        use std::io::Read;
        let mut b = [0u8; 32];
        std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
        ed25519_dalek::SigningKey::from_bytes(&b)
    }

    fn empreinte_de(k: &ed25519_dalek::SigningKey) -> String {
        crate::hex_encode(&sha2::Sha256::digest(k.verifying_key().as_bytes()))[..16].to_string()
    }

    fn publique(k: &ed25519_dalek::SigningKey) -> String {
        format!("plume-sig-ed25519:{}", crate::hex_encode(k.verifying_key().as_bytes()))
    }

    /// La trame, construite sans la production : magic 0x184D2A5C, longueur, `PLUMESIG`, version 1, clé publique, puis la
    /// signature de `ETIQUETTE ++ [1] ++ SHA-256(charge)`.
    fn trame(k: &ed25519_dalek::SigningKey, charge: &[u8]) -> Vec<u8> {
        let mut m = ETIQUETTE.to_vec();
        m.push(1);
        m.extend_from_slice(&sha2::Sha256::digest(charge));
        trame_brute(k.verifying_key().as_bytes(), &k.sign(&m).to_bytes())
    }

    fn trame_brute(cle: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut c = b"PLUMESIG".to_vec();
        c.push(1);
        c.extend_from_slice(cle);
        c.extend_from_slice(signature);
        let mut v = 0x184D_2A5Cu32.to_le_bytes().to_vec();
        v.extend_from_slice(&(c.len() as u32).to_le_bytes());
        v.extend(c);
        v
    }

    fn wr_str(v: &mut Vec<u8>, s: &str) {
        v.extend_from_slice(&(s.len() as u32).to_le_bytes());
        v.extend_from_slice(s.as_bytes());
    }

    /// Un dump typé écrit à la main, sans aucune fonction du démon : une table `t(v)` et une ligne.
    fn dump_fabrique(valeur: &str) -> Vec<u8> {
        let mut v = b"PLUMEDUMP1\n".to_vec();
        v.extend_from_slice(&1u32.to_le_bytes());
        wr_str(&mut v, "CREATE TABLE t(v TEXT)");
        v.extend_from_slice(&1u32.to_le_bytes());
        wr_str(&mut v, "t");
        v.extend_from_slice(&2u16.to_le_bytes());
        wr_str(&mut v, "INSERT INTO \"t\" (rowid, \"v\") VALUES (?, ?)");
        v.push(1);
        v.push(1);
        v.extend_from_slice(&1i64.to_le_bytes());
        v.push(3);
        wr_str(&mut v, valeur);
        v.push(0);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.push(0xFF);
        v
    }

    /// Une base SQLite en clair (format ancien), écrite par rusqlite seul.
    fn clair_fabrique(chemin: &str, valeur: &str) -> Vec<u8> {
        {
            let c = rusqlite::Connection::open(chemin).unwrap();
            c.execute_batch("CREATE TABLE t(v TEXT);").unwrap();
            c.execute("INSERT INTO t VALUES(?1)", [valeur]).unwrap();
        }
        let o = std::fs::read(chemin).unwrap();
        std::fs::remove_file(chemin).unwrap();
        o
    }

    /// Les deux charges fabriquées, `(cas, charge)`.
    fn charges(racine: &std::path::Path, valeur: &str) -> Vec<(&'static str, Vec<u8>)> {
        vec![("dump", dump_fabrique(valeur)), ("ancien", clair_fabrique(&chemin(racine, "fabrique.db"), valeur))]
    }

    /// `age( zstd(charge) ++ suite )`, au destinataire `rcpt` ou à la passphrase `CLE` — bibliothèques seules.
    fn archive(charge: &[u8], suite: &[u8], rcpt: Option<&age::x25519::Recipient>, chemin: &str) {
        use std::io::Write;
        let mut octets = zstd::encode_all(charge, 3).unwrap();
        octets.extend_from_slice(suite);
        let out = std::fs::File::create(chemin).unwrap();
        let enc = match rcpt {
            Some(r) => age::Encryptor::with_recipients(std::iter::once(r as &dyn age::Recipient)).unwrap(),
            None => {
                let mut r = age::scrypt::Recipient::new(age::secrecy::SecretString::from(CLE.to_string()));
                r.set_work_factor(10);
                age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap()
            }
        };
        let mut w = enc.wrap_output(out).unwrap();
        w.write_all(&octets).unwrap();
        w.finish().unwrap();
    }

    /// Les octets d'une archive une fois déchiffrés (zstd(charge) ++ ce qui suit), par la bibliothèque age seule.
    fn dechiffree(archive: &str, id: Option<&age::x25519::Identity>) -> Vec<u8> {
        use std::io::Read;
        let dec = age::Decryptor::new_buffered(std::io::BufReader::new(std::fs::File::open(archive).unwrap())).unwrap();
        let scrypt = age::scrypt::Identity::new(age::secrecy::SecretString::from(CLE.to_string()));
        let mut r = match id {
            Some(i) => dec.decrypt(std::iter::once(i as &dyn age::Identity)).unwrap(),
            None => dec.decrypt(std::iter::once(&scrypt as &dyn age::Identity)).unwrap(),
        };
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        v
    }

    /// Décode la SEULE trame zstd de `octets` : rend la charge et ce qui suit la trame.
    fn apres_la_charge(octets: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use std::io::Read;
        let mut d = zstd::Decoder::with_buffer(octets).unwrap().single_frame();
        let mut charge = Vec::new();
        d.read_to_end(&mut charge).unwrap();
        let mut reste = Vec::new();
        d.finish().read_to_end(&mut reste).unwrap();
        (charge, reste)
    }

    fn restaurer(
        archive: &str,
        dest: &str,
        id: Option<&age::x25519::Identity>,
        confiance: &[&ed25519_dalek::SigningKey],
        drapeau: bool,
        ecraser: bool,
    ) -> Result<IssueDeSignature, String> {
        let politique = PolitiqueDeSignature::de_restauration(confiance.iter().map(|k| k.verifying_key()).collect(), drapeau);
        crate::backup::restaurer_une_archive(archive, dest, Some(CLE), ecraser, id, &politique)
    }

    fn valeur_restauree(dest: &str) -> String {
        open_db_keyed(dest, Some(CLE)).unwrap().query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap()
    }

    fn intacte(dest: &str) -> String {
        format!(" — la destination {dest} est INTACTE : la restauration s'écrivait dans {dest}{SUFFIXE_RESTAURATION_EN_COURS}, qui a été retiré.")
    }

    /// LE TÉMOIN DE REFUS, deux fois. (1) Destination ABSENTE : l'erreur vaut `phrase` suivie de la phrase de destination
    /// intacte, rien n'est publié, aucun temporaire ne reste. (2) Destination EXISTANTE avec un compagnon, restauration
    /// forcée : même erreur, base et compagnon identiques à l'octet.
    fn refusee(cas: &str, racine: &std::path::Path, archive: &str, id: Option<&age::x25519::Identity>, confiance: &[&ed25519_dalek::SigningKey], drapeau: bool, phrase: &str) {
        let dest = chemin(racine, &format!("{cas}-absente.db"));
        let err = restaurer(archive, &dest, id, confiance, drapeau, false).expect_err(cas);
        assert_eq!(err, format!("{phrase}{}", intacte(&dest)), "{cas} : destination absente");
        assert!(!std::path::Path::new(&dest).exists(), "{cas} : rien n'est publié");
        assert!(!std::path::Path::new(&format!("{dest}{SUFFIXE_RESTAURATION_EN_COURS}")).exists(), "{cas} : temporaire retiré");
        let dest = chemin(racine, &format!("{cas}-saine.db"));
        std::fs::write(&dest, b"base saine, octets d'avant").unwrap();
        std::fs::write(format!("{dest}-wal"), b"journal d'avant").unwrap();
        let err = restaurer(archive, &dest, id, confiance, drapeau, true).expect_err(cas);
        assert_eq!(err, format!("{phrase}{}", intacte(&dest)), "{cas} : destination saine");
        assert_eq!(std::fs::read(&dest).unwrap(), b"base saine, octets d'avant", "{cas} : base intacte à l'octet");
        assert_eq!(std::fs::read(format!("{dest}-wal")).unwrap(), b"journal d'avant", "{cas} : compagnon intact");
    }

    /// UNE BASE AU SCHÉMA COMPLET DE LA TÊTE, cinq événements. `ancien` : le filtre de champs plein texte (table virtuelle
    /// sans contenu) fait prendre le format ancien à l'écrivain ; sinon, le dump typé.
    fn base_de_la_tete(src: &str, ancien: bool) {
        let c = open_db_keyed(src, Some(CLE)).unwrap();
        c.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&c);
        if ancien {
            let mut conf = std::collections::HashMap::new();
            conf.insert("PLUME_FTS_FIELDS".to_string(), "1".to_string());
            let _ = crate::maintenance::reconcile_index_state(&c, &conf);
        }
        for i in 0..5i64 {
            c.execute(
                "INSERT INTO event(ts,source,category,severity,host,message,fields) VALUES(?1,'sshd','auth',3,'hote',?2,'{\"user\":\"bob\"}')",
                params![1_700_000_000i64 + i, format!("refus pour alice numero {i}")],
            )
            .unwrap();
        }
    }

    // ------------------------------------------------------------------------------------------------ restauration

    /// Le défaut mesuré, inversé : une archive fabriquée hors du démon, au destinataire, NON signée, est refusée dans les
    /// deux formats (avec ou sans clé de confiance fournie) ; le drapeau l'admet, et le résultat le dit.
    #[test]
    fn cn1_archive_fabriquee_au_destinataire_non_signee_refusee_et_admise_par_le_seul_drapeau() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-non-signee");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        for (cas, charge) in charges(&racine, "forge") {
            let arch = chemin(&racine, &format!("{cas}.age"));
            archive(&charge, b"", Some(&id.to_public()), &arch);
            refusee(&format!("{cas}-sans-confiance"), &racine, &arch, Some(&id), &[], false, REFUS_NON_SIGNEE);
            refusee(&format!("{cas}-avec-confiance"), &racine, &arch, Some(&id), &[&a], false, REFUS_NON_SIGNEE);
            let dest = chemin(&racine, &format!("{cas}-drapeau.db"));
            let issue = restaurer(&arch, &dest, Some(&id), &[&a], true, false).unwrap_or_else(|e| panic!("{cas} : {e}"));
            assert_eq!(issue, IssueDeSignature::NonSigneeAdmiseParLeDrapeau, "{cas}");
            assert_eq!(issue.phrase(), ADMISE_PAR_LE_DRAPEAU, "{cas}");
            assert_eq!(valeur_restauree(&dest), "forge", "{cas}");
        }
    }

    /// Une archive signée HORS DU DÉMON (trame et signature construites ici) par une clé de confiance se restaure dans
    /// les deux formats et les deux modes, parmi plusieurs clés de confiance, et le résultat nomme la clé.
    #[test]
    fn cn1_archive_signee_par_une_cle_de_confiance_se_restaure_dans_les_deux_formats_et_les_deux_modes() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-confiance");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        for (cas, charge) in charges(&racine, "signee") {
            for (mode, rcpt, ident) in [("destinataire", Some(id.to_public()), Some(&id)), ("passphrase", None, None)] {
                let arch = chemin(&racine, &format!("{cas}-{mode}.age"));
                archive(&charge, &trame(&a, &charge), rcpt.as_ref(), &arch);
                let dest = chemin(&racine, &format!("{cas}-{mode}.db"));
                let issue = restaurer(&arch, &dest, ident, &[&b, &a], false, false).unwrap_or_else(|e| panic!("{cas} {mode} : {e}"));
                assert_eq!(issue, IssueDeSignature::Verifiee { empreinte: empreinte_de(&a) }, "{cas} {mode}");
                assert_eq!(issue.phrase(), format!("signature vérifiée : signataire de confiance (clé {})", empreinte_de(&a)));
                assert_eq!(valeur_restauree(&dest), "signee", "{cas} {mode}");
            }
        }
    }

    /// Un signataire qui n'est pas de confiance est refusé, drapeau ou non ; au destinataire, aucune clé de confiance
    /// fournie ne fait pas de la clé de l'archive une clé de confiance.
    #[test]
    fn cn1_signataire_qui_n_est_pas_de_confiance_refuse_meme_sous_le_drapeau() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-inconnu");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        for (cas, charge) in charges(&racine, "intrus") {
            let arch = chemin(&racine, &format!("{cas}.age"));
            archive(&charge, &trame(&b, &charge), Some(&id.to_public()), &arch);
            for drapeau in [false, true] {
                refusee(&format!("{cas}-{drapeau}-confiance-a"), &racine, &arch, Some(&id), &[&a], drapeau, REFUS_INCONNU);
                refusee(&format!("{cas}-{drapeau}-sans-confiance"), &racine, &arch, Some(&id), &[], drapeau, REFUS_INCONNU);
            }
        }
    }

    /// Une signature invalide est refusée, drapeau ou non : charge altérée (dernier octet), signature retouchée, signature
    /// tronquée, trame mal formée, signature d'un message sans l'étiquette de domaine.
    #[test]
    fn cn1_signature_invalide_refusee_meme_sous_le_drapeau() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-invalide");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        for (cas, charge) in charges(&racine, "alteree") {
            let bonne = trame(&a, &charge);
            let mut alteree = charge.clone();
            if cas == "dump" {
                alteree.push(0); // après la sentinelle : la restauration du dump ne le lit pas, le condensé si
            } else {
                *alteree.last_mut().unwrap() ^= 0x01;
            }
            let mut retouchee = bonne.clone();
            *retouchee.last_mut().unwrap() ^= 0x01;
            let mut m = vec![1u8];
            m.extend_from_slice(&sha2::Sha256::digest(&charge));
            let sans_etiquette = trame_brute(a.verifying_key().as_bytes(), &a.sign(&m).to_bytes());
            let tronquee = trame_brute(a.verifying_key().as_bytes(), &a.sign(&[0u8]).to_bytes()[..63]);
            let mal_formee = b"pas une trame zstd ignorable".to_vec();
            let variantes: [(&str, &[u8], &[u8]); 5] = [
                ("charge-alteree", &alteree, &bonne),
                ("signature-retouchee", &charge, &retouchee),
                ("signature-tronquee", &charge, &tronquee),
                ("trame-mal-formee", &charge, &mal_formee),
                ("sans-etiquette", &charge, &sans_etiquette),
            ];
            for (quoi, c, suite) in variantes {
                let arch = chemin(&racine, &format!("{cas}-{quoi}.age"));
                archive(c, suite, Some(&id.to_public()), &arch);
                for drapeau in [false, true] {
                    refusee(&format!("{cas}-{quoi}-{drapeau}"), &racine, &arch, Some(&id), &[&a], drapeau, REFUS_INVALIDE);
                }
            }
        }
    }

    /// Mode PHRASE DE PASSE : sans clé de confiance, une archive non signée se restaure comme avant (`NonSignee`, que la
    /// sous-commande ne dit pas) et une archive signée est admise sans que son émetteur soit jugé ; avec une clé de
    /// confiance, la signature est exigée comme au destinataire.
    #[test]
    fn cn1_mode_phrase_de_passe_exige_la_signature_seulement_sous_une_cle_de_confiance() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-passphrase");
        let racine = tmp.racine().chemin().to_path_buf();
        let (a, b) = (cle_neuve(), cle_neuve());
        for (cas, charge) in charges(&racine, "maison") {
            let nue = chemin(&racine, &format!("{cas}-nue.age"));
            archive(&charge, b"", None, &nue);
            let dest = chemin(&racine, &format!("{cas}-nue.db"));
            assert_eq!(restaurer(&nue, &dest, None, &[], false, false), Ok(IssueDeSignature::NonSignee), "{cas}");
            assert_eq!(valeur_restauree(&dest), "maison");
            refusee(&format!("{cas}-nue-confiance"), &racine, &nue, None, &[&a], false, REFUS_NON_SIGNEE);
            let signee = chemin(&racine, &format!("{cas}-signee.age"));
            archive(&charge, &trame(&b, &charge), None, &signee);
            let dest = chemin(&racine, &format!("{cas}-signee.db"));
            let issue = restaurer(&signee, &dest, None, &[], false, false).unwrap();
            assert_eq!(issue, IssueDeSignature::ValideNonJugee { empreinte: empreinte_de(&b) }, "{cas}");
            refusee(&format!("{cas}-signee-confiance-a"), &racine, &signee, None, &[&a], true, REFUS_INCONNU);
        }
    }

    // ------------------------------------------------------------------------------------------------ écriture

    /// L'ÉCRIVAIN SIGNE LES DEUX FORMATS, au schéma complet de la tête : l'archive déchiffrée est `zstd(charge)` suivie
    /// EXACTEMENT de la trame que ce témoin construit pour cette charge ; le décodeur multi-trame (celui d'un binaire
    /// d'avant) et `zstd -d` redonnent la charge à l'octet ; la restauration la juge signée par la clé de confiance, et la
    /// vérification aussi, contenu compris.
    #[test]
    fn cn1_l_ecrivain_signe_les_deux_formats_et_les_outils_standard_redonnent_la_charge() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-ecrivain");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        for (cas, ancien, tete) in [("dump", false, &b"PLUMEDUMP1\n"[..]), ("ancien", true, &b"SQLite format 3\0"[..])] {
            let src = chemin(&racine, &format!("{cas}-src.db"));
            base_de_la_tete(&src, ancien);
            let arch = chemin(&racine, &format!("{cas}.age"));
            let st = crate::backup::backup_compressed_avec_la_cle(&src, &arch, Some(CLE), Some(&id.to_public().to_string()), &CleDeSignature::Lue(a.clone()))
                .unwrap_or_else(|e| panic!("{cas} : {e}"));
            assert_eq!(st.signature, SignatureEcrite::Signee { empreinte: empreinte_de(&a) }, "{cas}");
            assert!(st.phrase_des_tailles().ends_with(&format!("  signature=signée (clé {})", empreinte_de(&a))), "{cas} : {}", st.phrase_des_tailles());
            let octets = dechiffree(&arch, Some(&id));
            let (charge, reste) = apres_la_charge(&octets);
            assert!(charge.starts_with(tete), "{cas} : la fixture doit emprunter ce format");
            assert_eq!(reste, trame(&a, &charge), "{cas} : la trame zstd de la charge est suivie de la trame de signature de la charge entière, et de rien d'autre");
            assert_eq!(zstd::decode_all(&octets[..]).unwrap(), charge, "{cas} : le décodeur multi-trame redonne la charge à l'octet");
            let f = chemin(&racine, &format!("{cas}.zst"));
            std::fs::write(&f, &octets).unwrap();
            match std::process::Command::new("zstd").args(["-d", "-c", "-q", &f]).output() {
                Ok(o) => assert!(o.status.success() && o.stdout == charge, "{cas} : zstd -d ne redonne pas la charge"),
                Err(e) => crate::tests::canal_de_refus::refuser_de_conclure(
                    module_path!(),
                    "cn1_l_ecrivain_signe_les_deux_formats_et_les_outils_standard_redonnent_la_charge",
                    &format!("zstd absent : {e}"),
                ),
            }
            let dest = chemin(&racine, &format!("{cas}.db"));
            assert_eq!(restaurer(&arch, &dest, Some(&id), &[&a], false, false), Ok(IssueDeSignature::Verifiee { empreinte: empreinte_de(&a) }), "{cas}");
            let v = crate::backup::verifier_une_archive(&arch, Some(CLE), Some(&id), &PolitiqueDeSignature::de_verification(vec![a.verifying_key()]))
                .unwrap_or_else(|e| panic!("{cas} : {e}"));
            assert_eq!(v.signature, Some(IssueDeSignature::Verifiee { empreinte: empreinte_de(&a) }), "{cas}");
            assert!(v.contenu.as_ref().is_some_and(|c| c.lignes >= 5), "{cas} : contenu relu");
        }
    }

    /// SANS CLÉ LISIBLE, l'archive au destinataire est PRODUITE non signée, et la ligne de résultat le dit avec sa cause ;
    /// la restauration la refuse sans le drapeau. À la phrase de passe sans clé réglée, la ligne reste celle d'avant et la
    /// charge est la même ; une clé réglée mais illisible y est dite.
    #[test]
    fn cn1_sans_cle_lisible_l_archive_part_non_signee_et_le_dit() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-sans-cle");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, false);
        let phrases = [
            (CauseNonSignee::AucuneCleReglee, "aucune clé de signature réglée (PLUME_BACKUP_SIGNING_KEY_FILE)"),
            (CauseNonSignee::FichierIllisible, "fichier de clé de signature illisible (absent, vide ou refusé)"),
            (CauseNonSignee::FichierMalForme, "fichier de clé de signature mal formé"),
        ];
        for (cause, phrase) in phrases {
            let arch = chemin(&racine, &format!("{}.age", cause.mot()));
            let st = crate::backup::backup_compressed_avec_la_cle(&src, &arch, Some(CLE), Some(&id.to_public().to_string()), &CleDeSignature::NonLue(cause)).unwrap();
            assert_eq!(st.signature, SignatureEcrite::NonSignee { cause, dite: true });
            assert!(st.phrase_des_tailles().ends_with(&format!("  signature=NON SIGNÉE ({phrase})")), "{}", st.phrase_des_tailles());
            assert!(apres_la_charge(&dechiffree(&arch, Some(&id))).1.is_empty(), "aucune trame après la charge");
            refusee(cause.mot(), &racine, &arch, Some(&id), &[], false, REFUS_NON_SIGNEE);
        }
        // Phrase de passe : sans clé réglée, rien n'est dit ; l'archive se termine avec sa trame zstd.
        let arch = chemin(&racine, "passphrase.age");
        let st = crate::backup::backup_compressed_avec_la_cle(&src, &arch, Some(CLE), None, &CleDeSignature::NonLue(CauseNonSignee::AucuneCleReglee)).unwrap();
        assert_eq!(st.signature, SignatureEcrite::MUETTE);
        assert!(!st.phrase_des_tailles().contains("signature"), "{}", st.phrase_des_tailles());
        let (charge, reste) = apres_la_charge(&dechiffree(&arch, None));
        assert!(reste.is_empty() && charge.starts_with(b"PLUMEDUMP1\n"), "aucun octet après la trame zstd");
        let arch = chemin(&racine, "passphrase-illisible.age");
        let st = crate::backup::backup_compressed_avec_la_cle(&src, &arch, Some(CLE), None, &CleDeSignature::NonLue(CauseNonSignee::FichierIllisible)).unwrap();
        assert!(st.phrase_des_tailles().ends_with("  signature=NON SIGNÉE (fichier de clé de signature illisible (absent, vide ou refusé))"));
    }

    /// La lecture du fichier de clé suit l'idiome du secret SSO par fichier : absent, vide -> illisible ; non UTF-8,
    /// sans la ligne attendue, hexadécimal faux -> mal formé ; commentaires ignorés ; les droits ne sont pas jugés (un
    /// fichier 0644 se lit).
    #[test]
    fn cn1_lecture_du_fichier_de_cle_privee() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-fichier-de-cle");
        let racine = tmp.racine().chemin().to_path_buf();
        let a = cle_neuve();
        let cause = |c: CleDeSignature| match c {
            CleDeSignature::Lue(k) => Err(k.verifying_key()),
            CleDeSignature::NonLue(c) => Ok(c),
        };
        assert_eq!(cause(crate::backup::lire_la_cle_de_signature(&chemin(&racine, "absent"))), Ok(CauseNonSignee::FichierIllisible));
        let ecrit = |nom: &str, contenu: &[u8]| {
            let p = chemin(&racine, nom);
            std::fs::write(&p, contenu).unwrap();
            p
        };
        assert_eq!(cause(crate::backup::lire_la_cle_de_signature(&ecrit("vide", b""))), Ok(CauseNonSignee::FichierIllisible));
        assert_eq!(cause(crate::backup::lire_la_cle_de_signature(&ecrit("binaire", &[0xFF, 0xFE, 0x00]))), Ok(CauseNonSignee::FichierMalForme));
        assert_eq!(cause(crate::backup::lire_la_cle_de_signature(&ecrit("texte", b"bonjour\n"))), Ok(CauseNonSignee::FichierMalForme));
        assert_eq!(cause(crate::backup::lire_la_cle_de_signature(&ecrit("court", b"plume-sig-ed25519-privee:abcd\n"))), Ok(CauseNonSignee::FichierMalForme));
        let bonne = format!("# commentaire\n\n{}{}\n", "plume-sig-ed25519-privee:", crate::hex_encode(&a.to_bytes()));
        let p = ecrit("bonne", bonne.as_bytes());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(cause(crate::backup::lire_la_cle_de_signature(&p)), Err(a.verifying_key()));
    }

    /// La clé réglée est lue par `backup_compressed` lui-même (`PLUME_BACKUP_SIGNING_KEY_FILE`), et la liste de confiance de
    /// la restauration par `PLUME_BACKUP_TRUSTED_SIGNERS`.
    #[test]
    fn cn1_les_reglages_sont_lus_par_la_sauvegarde_et_la_restauration() {
        let _reglages = VERROU_ENV_PROCESSUS.write();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-reglages");
        let racine = tmp.racine().chemin().to_path_buf();
        let (a, b) = (cle_neuve(), cle_neuve());
        let fichier = chemin(&racine, "signature.key");
        std::fs::write(&fichier, format!("{}{}\n", "plume-sig-ed25519-privee:", crate::hex_encode(&a.to_bytes()))).unwrap();
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, false);
        std::env::set_var(crate::backup::CLE_BACKUP_SIGNING_KEY_FILE, &fichier);
        let arch = chemin(&racine, "reglee.age");
        let st = backup_compressed(&src, &arch, Some(CLE), None);
        std::env::remove_var(crate::backup::CLE_BACKUP_SIGNING_KEY_FILE);
        assert_eq!(st.map(|s| s.signature), Ok(SignatureEcrite::Signee { empreinte: empreinte_de(&a) }));
        std::env::set_var(crate::backup::CLE_BACKUP_TRUSTED_SIGNERS, format!("{} , {}", publique(&b), publique(&a)));
        let lues = crate::backup::cles_de_confiance_reglees();
        std::env::set_var(crate::backup::CLE_BACKUP_TRUSTED_SIGNERS, publique(&b));
        let refus = crate::backup::restore_compressed(&arch, &chemin(&racine, "r.db"), Some(CLE), false, None);
        std::env::remove_var(crate::backup::CLE_BACKUP_TRUSTED_SIGNERS);
        assert_eq!(lues.map(|v| v.len()), Ok(2));
        let dest = chemin(&racine, "r.db");
        assert_eq!(refus, Err(format!("{REFUS_INCONNU}{}", intacte(&dest))));
    }

    /// La liste de confiance : virgules et blancs ; une entrée qui n'est pas une clé publique refuse la liste entière.
    #[test]
    fn cn1_liste_des_cles_de_confiance() {
        let (a, b) = (cle_neuve(), cle_neuve());
        let l = crate::backup::cles_de_confiance_depuis(&format!(" {},\n{} ", publique(&a), publique(&b))).unwrap();
        assert_eq!(l, vec![a.verifying_key(), b.verifying_key()]);
        assert_eq!(crate::backup::cles_de_confiance_depuis("").unwrap(), vec![]);
        assert_eq!(
            crate::backup::cles_de_confiance_depuis(&format!("{},plume-sig-ed25519:abcd", publique(&a))).map(|v| v.len()),
            Err("PLUME_BACKUP_TRUSTED_SIGNERS : l'entrée n°2 n'est pas une clé publique de signature (plume-sig-ed25519:<64 caractères hexadécimaux>) — aucune restauration ni vérification sous une liste de confiance mal formée".to_string())
        );
    }

    /// La politique de la sous-commande `restore` lit `--allow-unsigned` dans ses arguments, et lui seul.
    #[test]
    fn cn1_la_sous_commande_restore_lit_le_drapeau() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let p = crate::backup::politique_de_la_sous_commande_restore(&args(&["plume-daemon", "restore", "a.age", "--allow-unsigned"])).unwrap();
        assert!(p.admettre_non_signee);
        let p = crate::backup::politique_de_la_sous_commande_restore(&args(&["plume-daemon", "restore", "a.age", "--force"])).unwrap();
        assert!(!p.admettre_non_signee);
    }

    // ------------------------------------------------------------------------------------------------ vérification

    /// `backup-verify` et l'exercice : charge relue -> signature jugée et dite ; structurelle -> signature NON vérifiée ;
    /// un signataire qui n'est pas de confiance fait échouer la vérification ; une archive non signée passe et le dit.
    /// L'attestation porte la signature, une attestation d'avant reste lisible.
    #[test]
    fn cn1_verification_et_attestation_disent_la_signature() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-verification");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, false);
        let rcpt = id.to_public().to_string();
        let signee = chemin(&racine, "signee.age");
        crate::backup::backup_compressed_avec_la_cle(&src, &signee, Some(CLE), Some(&rcpt), &CleDeSignature::Lue(a.clone())).unwrap();
        let nue = chemin(&racine, "nue.age");
        crate::backup::backup_compressed_avec_la_cle(&src, &nue, Some(CLE), Some(&rcpt), &CleDeSignature::NonLue(CauseNonSignee::AucuneCleReglee)).unwrap();
        let verif = |arch: &str, ident: Option<&age::x25519::Identity>, confiance: Vec<ed25519_dalek::VerifyingKey>| {
            crate::backup::verifier_une_archive(arch, Some(CLE), ident, &PolitiqueDeSignature::de_verification(confiance))
        };
        let v = verif(&signee, None, vec![a.verifying_key()]).unwrap();
        assert!(v.contenu.is_none() && v.signature.is_none(), "structurelle : rien de relu, signature non vérifiée");
        assert_eq!(crate::backup::PHRASE_SIGNATURE_NON_VERIFIEE, "signature NON VÉRIFIÉE : vérification structurelle seule, la charge n'a pas été relue");
        assert_eq!(verif(&signee, Some(&id), vec![]).unwrap().signature, Some(IssueDeSignature::ValideNonJugee { empreinte: empreinte_de(&a) }));
        let e = verif(&signee, Some(&id), vec![b.verifying_key()]).err().expect("signataire hors confiance");
        assert!(e.starts_with(REFUS_INCONNU), "{e}");
        let n = verif(&nue, Some(&id), vec![a.verifying_key()]).unwrap();
        assert_eq!(n.signature, Some(IssueDeSignature::NonSignee));
        assert_eq!(n.signature.unwrap().mot(), "non_signee");

        let ex = crate::exercice_de_restauration::Exercice {
            ts: 1_700_000_000,
            archive: "plume-20231114T221320Z.db.age".into(),
            archive_octets: 4096,
            chiffrement: crate::backup::BackupKind::Asymmetric,
            tables: 3,
            lignes: 5,
        };
        let ligne = ex.attestation_avec_signature("verifiee");
        assert!(ligne.starts_with("PLUME-EXERCICE-RESTAURATION-1 {") && ligne.contains("\"signature\":\"verifiee\""), "{ligne}");
        assert_eq!(crate::exercice_de_restauration::Exercice::depuis_texte(&ligne), Ok(ex.clone()));
        assert_eq!(crate::exercice_de_restauration::Exercice::signature_attestee(&ligne), Ok(Some("verifiee")));
        assert_eq!(crate::exercice_de_restauration::Exercice::signature_attestee(&ex.attestation()), Ok(None));
        assert!(crate::exercice_de_restauration::Exercice::signature_attestee(&ex.attestation_avec_signature("par-moi")).is_err());
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&conn);
        crate::exercice_de_restauration::enregistrer_avec_signature(&conn, &ex, Some("valide_non_jugee"), 1_700_000_100).unwrap();
        let stockee: String = conn
            .query_row("SELECT value FROM meta WHERE key=?1", [crate::exercice_de_restauration::CLE_META_EXERCICE], |r| r.get(0))
            .unwrap();
        assert_eq!(crate::exercice_de_restauration::Exercice::signature_attestee(&stockee), Ok(Some("valide_non_jugee")));
        assert_eq!(crate::exercice_de_restauration::dernier_exercice(&conn), Some(ex));
    }

    // ------------------------------------------------------------------------------------------------ santé

    /// Une archive au destinataire publiée NON signée lève un signal de santé non purgeable (dédup horaire) ; une archive
    /// signée, ou à la phrase de passe, n'en lève aucun.
    #[test]
    fn cn1_signal_de_sante_d_une_archive_au_destinataire_non_signee() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&conn);
        let compte = || -> i64 { conn.query_row("SELECT count(*) FROM event WHERE source='plume-config' AND category='health'", [], |r| r.get(0)).unwrap() };
        let t0 = 1_700_000_000i64;
        let non_signee = SignatureEcrite::NonSignee { cause: CauseNonSignee::FichierMalForme, dite: true };
        assert!(!crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &SignatureEcrite::Signee { empreinte: "x".into() }, true, t0));
        assert!(!crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &non_signee, false, t0));
        assert_eq!(compte(), 0);
        assert!(crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &non_signee, true, t0));
        let (sev, origine, champs): (i64, String, String) = conn
            .query_row("SELECT severity, origin, fields FROM event WHERE source='plume-config' AND category='health'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        assert_eq!((sev, origine.as_str()), (3, "daemon"));
        assert_eq!(serde_json::from_str::<Value>(&champs).unwrap(), json!({ "backup_signature": "unsigned", "reason": "fichier_mal_forme" }));
        assert!(!crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &non_signee, true, t0 + 60), "même heure : dédupliqué");
        assert_eq!(compte(), 1);
    }

    /// LE CYCLE NATIF dit une archive au destinataire publiée NON signée dans la santé des sauvegardes : un événement
    /// `plume-backup-unsigned-*` est écrit dans la base sauvegardée, sur la porte des autres signaux de posture.
    #[test]
    fn cn1_le_cycle_natif_leve_le_signal_d_une_archive_au_destinataire_non_signee() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-cycle");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let dest = racine.join("archives");
        std::fs::create_dir_all(&dest).unwrap();
        let non_signees = || -> i64 {
            crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).unwrap().into_connection()
                .query_row("SELECT COUNT(*) FROM event WHERE dedup LIKE '%plume-backup-unsigned-%'", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(non_signees(), 0, "contrôle : aucun signal avant le cycle");
        let rcpt = age::x25519::Identity::generate().to_public().to_string();
        let publiee = crate::server::scheduled_backup_cycle(&base, &dest.to_string_lossy(), 3, Some(CLE), Some(&rcpt));
        assert!(publiee.is_some(), "contrôle : le cycle a publié une archive");
        assert_eq!(non_signees(), 1, "archive au destinataire non signée : signal de santé écrit");
    }

    /// LES SOUS-COMMANDES, par le binaire : `backup` au destinataire sans clé dit `signature=NON SIGNÉE (…)` et lève le
    /// signal ; `restore` refuse l'archive sans le drapeau (sortie 1, cause nommée, rien de publié) et l'admet avec
    /// `--allow-unsigned` en le disant ; à la phrase de passe sans clé, la ligne de `backup` ne parle pas de signature et
    /// celle de `restore` est celle d'avant, à l'octet.
    #[test]
    fn cn1_les_sous_commandes_backup_et_restore_disent_la_signature() {
        if std::env::var_os(CN1_ENFANT).is_some() {
            crate::main();
            return;
        }
        let _reglages = VERROU_ENV_PROCESSUS.read();
        const NOM: &str = "tests::archive_signee_par_son_emetteur::cn1_les_sous_commandes_backup_et_restore_disent_la_signature";
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-sous-commandes");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let id = age::x25519::Identity::generate();
        let fichier_id = chemin(&racine, "identite.txt");
        std::fs::write(&fichier_id, age::secrecy::ExposeSecret::expose_secret(&id.to_string())).unwrap();
        let non_signees = || -> i64 {
            crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).unwrap().into_connection()
                .query_row("SELECT COUNT(*) FROM event WHERE dedup LIKE '%plume-backup-unsigned-%'", [], |r| r.get(0)).unwrap()
        };
        let lancer = |avant: &[&str], apres: &[&str], destinataire: bool| {
            let mut args: Vec<String> = avant.iter().map(|a| a.to_string()).collect();
            args.extend(["--exact", "--nocapture", "--test-threads=1", NOM, "--"].map(String::from));
            args.extend(apres.iter().map(|a| a.to_string()));
            let mut c = std::process::Command::new(std::env::current_exe().expect("binaire de test"));
            c.args(&args)
                .env(CN1_ENFANT, "1")
                .env("PLUME_DB", &base)
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .env("PLUME_DB_KEY", CLE)
                .env("PLUME_BACKUP_AGE_IDENTITY_FILE", &fichier_id)
                .env_remove("PLUME_DB_KEY_FILE")
                .env_remove("PLUME_BACKUP_REQUIRE_ASYMMETRIC")
                .env_remove("PLUME_BACKUP_SIGNING_KEY_FILE")
                .env_remove("PLUME_BACKUP_TRUSTED_SIGNERS")
                .stdin(std::process::Stdio::null());
            if destinataire {
                c.env("PLUME_BACKUP_AGE_RECIPIENT", id.to_public().to_string());
            } else {
                c.env_remove("PLUME_BACKUP_AGE_RECIPIENT");
            }
            let o = c.output().expect("ré-exécution du binaire de test");
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        // Au destinataire, sans clé de signature.
        let arch = chemin(&racine, "dest.age");
        let (code, out, err) = lancer(&["backup", &arch], &["--compress"], true);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("  signature=NON SIGNÉE (aucune clé de signature réglée (PLUME_BACKUP_SIGNING_KEY_FILE))"), "{out}");
        assert_eq!(non_signees(), 1, "la sous-commande lève le signal : {err}");
        let restauree = chemin(&racine, "restauree.db");
        let (code, out, err) = lancer(&["restore", &arch, &restauree], &[], true);
        assert_eq!(code, Some(1), "{out}\n{err}");
        assert!(err.contains(REFUS_NON_SIGNEE), "{err}");
        assert!(!std::path::Path::new(&restauree).exists(), "rien de publié");
        let (code, out, err) = lancer(&["restore", &arch, &restauree], &["--allow-unsigned"], true);
        assert_eq!(code, Some(0), "{out}\n{err}");
        let attendue = format!("restore -> {restauree}  (depuis {arch})  [SQLCipher rejouable]  {ADMISE_PAR_LE_DRAPEAU}");
        assert!(out.lines().any(|l| l.ends_with(&attendue)), "{out}");
        // À la phrase de passe, sans clé de signature : lignes d'avant.
        let arch = chemin(&racine, "phrase.age");
        let (code, out, err) = lancer(&["backup", &arch], &["--compress"], false);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("backup (compressé+chiffré) ->") && !out.contains("signature="), "{out}");
        let restauree = chemin(&racine, "restauree-phrase.db");
        let (code, out, err) = lancer(&["restore", &arch, &restauree], &[], false);
        assert_eq!(code, Some(0), "{out}\n{err}");
        let attendue = format!("restore -> {restauree}  (depuis {arch})  [SQLCipher rejouable]");
        assert!(out.lines().any(|l| l.ends_with(&attendue)), "{out}");
    }

    // ------------------------------------------------------------------------------------------------ sous-commande

    /// `backup-signing-keygen --out <f>` : le fichier est créé en 0600 et porte la clé privée ; la sortie standard est
    /// la clé PUBLIQUE correspondante et rien d'autre ; ni la sortie standard ni l'erreur ne portent la clé privée ; un
    /// second appel sur le même fichier sort en 1 et le laisse identique à l'octet.
    #[test]
    fn cn1_keygen_ecrit_la_cle_privee_en_0600_n_affiche_que_la_publique_et_n_ecrase_rien() {
        use std::os::unix::fs::PermissionsExt;
        if std::env::var_os(CN1_ENFANT).is_some() {
            crate::main();
            return;
        }
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1-keygen");
        let racine = tmp.racine().chemin().to_path_buf();
        let fichier = chemin(&racine, "signature.key");
        let lancer = || {
            std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args([
                    "backup-signing-keygen",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    "tests::archive_signee_par_son_emetteur::cn1_keygen_ecrit_la_cle_privee_en_0600_n_affiche_que_la_publique_et_n_ecrase_rien",
                    "--",
                    "--out",
                    &fichier,
                ])
                .env(CN1_ENFANT, "1")
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test")
        };
        let sortie = lancer();
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "{stdout}\n{stderr}");
        assert_eq!(std::fs::metadata(&fichier).unwrap().permissions().mode() & 0o777, 0o600);
        let cle = match crate::backup::lire_la_cle_de_signature(&fichier) {
            CleDeSignature::Lue(k) => k,
            CleDeSignature::NonLue(c) => panic!("fichier engendré illisible : {c:?}"),
        };
        // Le harnais de test écrit son nom de test sur la même ligne : on lit des mots, pas des lignes.
        let lignes: Vec<&str> = stdout.split_whitespace().filter(|l| l.starts_with("plume-sig-ed25519")).collect();
        assert_eq!(lignes, vec![publique(&cle).as_str()], "la sortie standard porte la clé publique et elle seule : {stdout}");
        let privee = crate::hex_encode(&cle.to_bytes());
        assert!(!stdout.contains(&privee) && !stderr.contains(&privee), "la clé privée ne sort jamais du fichier");
        let consigne = format!(
            "Posez PLUME_BACKUP_SIGNING_KEY_FILE={fichier} sur le nœud qui sauvegarde ; gardez la clé publique ci-dessus avec \
             l'identité de séquestre et posez-la dans PLUME_BACKUP_TRUSTED_SIGNERS là où l'on restaure."
        );
        assert!(stderr.contains(&consigne), "la consigne se lit d'un seul tenant, mots séparés par un blanc : {stderr}");
        let avant = std::fs::read(&fichier).unwrap();
        let encore = lancer();
        assert_eq!(encore.status.code(), Some(1), "un fichier existant est refusé");
        assert_eq!(std::fs::read(&fichier).unwrap(), avant, "le fichier existant reste identique à l'octet");
        assert!(String::from_utf8_lossy(&encore.stdout).split_whitespace().all(|l| !l.starts_with("plume-sig-ed25519")), "aucune clé publique sans paire");
    }

    // ------------------------------------------------------------------------------------------------ mode lu sur le déchiffreur

    /// `age( zstd(charge) )` chiffrée pour TOUS les destinataires de `rcpts` — bibliothèques seules.
    fn archive_multi(charge: &[u8], suite: &[u8], rcpts: &[age::x25519::Recipient], chemin: &str) {
        use std::io::Write;
        let mut octets = zstd::encode_all(charge, 3).unwrap();
        octets.extend_from_slice(suite);
        let enc = age::Encryptor::with_recipients(rcpts.iter().map(|r| r as &dyn age::Recipient)).unwrap();
        let mut w = enc.wrap_output(std::fs::File::create(chemin).unwrap()).unwrap();
        w.write_all(&octets).unwrap();
        w.finish().unwrap();
    }

    /// UN EN-TÊTE DE PLUS DE 64 KIB (800 destinataires X25519, celui de l'identité en dernier) : la lecture d'en-tête à
    /// 64 KiB ne le classe pas. L'archive NON signée reste jugée au destinataire : refusée sans clé de confiance ni
    /// drapeau, dans les deux formats ; sans identité, la restauration dit le séquestre au lieu de l'erreur de la
    /// bibliothèque.
    #[test]
    fn cn1c_un_en_tete_que_la_lecture_a_64_kib_ne_classe_pas_reste_au_destinataire() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-en-tete-large");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let mut rcpts: Vec<age::x25519::Recipient> = (0..799).map(|_| age::x25519::Identity::generate().to_public()).collect();
        rcpts.push(id.to_public());
        for (cas, charge) in charges(&racine, "foule") {
            let arch = chemin(&racine, &format!("{cas}-foule.age"));
            archive_multi(&charge, b"", &rcpts, &arch);
            let octets = std::fs::read(&arch).unwrap();
            let fin_d_en_tete = octets.windows(5).position(|w| w == b"\n--- ").expect("ligne MAC de l'en-tête");
            assert!(fin_d_en_tete > 64 * 1024, "contrôle : l'en-tête dépasse 64 KiB ({fin_d_en_tete} o)");
            refusee(&format!("{cas}-foule"), &racine, &arch, Some(&id), &[], false, REFUS_NON_SIGNEE);
            let err = restaurer(&arch, &chemin(&racine, &format!("{cas}-foule-sans-id.db")), None, &[], false, false).expect_err(cas);
            assert!(err.starts_with("restore : CETTE SAUVEGARDE NE PEUT PAS ÊTRE RESTAURÉE ICI"), "{cas} : {err}");
        }
    }

    /// LE MODE EST LU SUR LE FLUX QUI EST DÉCHIFFRÉ. `src` est un tube nommé : la première ouverture rend une archive à
    /// la phrase de passe (`maison`) ; refermée avant la fin du flux, une seconde ouverture rendrait une archive au
    /// destinataire et NON signée (`forge`).
    /// Une restauration qui lirait le mode sur une ouverture et déchiffrerait une autre admettrait `forge` comme une
    /// archive à la phrase de passe ; une seule ouverture restaure `maison`, et ne touche jamais à `forge`.
    #[test]
    fn cn1c_le_mode_est_lu_sur_l_ouverture_meme_qui_est_dechiffree() {
        use std::io::Write;
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-une-ouverture");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let phrase = chemin(&racine, "phrase.age");
        archive(&dump_fabrique("maison"), b"", None, &phrase);
        let dest_arch = chemin(&racine, "destinataire.age");
        archive(&dump_fabrique("forge"), b"", Some(&id.to_public()), &dest_arch);
        let tube = chemin(&racine, "tube.age");
        let c = std::ffi::CString::new(tube.as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
        let livraisons = vec![std::fs::read(&phrase).unwrap(), std::fs::read(&dest_arch).unwrap()];
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let pour_l_ecrivain = tube.clone();
        // L'écrivain livre la première archive et garde le tube ouvert. Si le lecteur le referme sans attendre la fin du
        // flux (une lecture d'en-tête seule), l'écrivain le voit (POLLERR) et livre la seconde archive à l'ouverture
        // suivante. Un lecteur qui déchiffre attend la fin du flux et ne peut pas refermer avant : au bout de 2 s,
        // l'écrivain ferme, ce qui donne cette fin, et ne livre rien d'autre.
        let ecrivain = std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            let mut livraisons = livraisons.into_iter();
            let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&pour_l_ecrivain) else { return };
            let _ = tx.send(0);
            let _ = f.write_all(&livraisons.next().unwrap());
            let mut pfd = libc::pollfd { fd: f.as_raw_fd(), events: 0, revents: 0 };
            let n = unsafe { libc::poll(&mut pfd, 1, 2000) };
            if n <= 0 || pfd.revents & libc::POLLERR == 0 {
                return;
            }
            drop(f);
            let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&pour_l_ecrivain) else { return };
            let _ = tx.send(1);
            let _ = f.write_all(&livraisons.next().unwrap());
        });
        let dest = chemin(&racine, "restauree.db");
        let issue = restaurer(&tube, &dest, Some(&id), &[], false, false);
        ecrivain.join().unwrap();
        let ouvertures: Vec<usize> = rx.try_iter().collect();
        assert_eq!(ouvertures, vec![0], "une seule ouverture de src : {issue:?}");
        assert_eq!(issue, Ok(IssueDeSignature::NonSignee));
        assert_eq!(valeur_restauree(&dest), "maison", "l'archive restaurée est celle dont le mode a été lu");
    }

    // ------------------------------------------------------------------------------------------------ réglages de production

    /// `PLUME_BACKUP_TRUSTED_SIGNERS` RÉGIT LES CHEMINS DE PRODUCTION, sans aide de test : la politique de la
    /// sous-commande `restore` et `verify_backup` (celui de `chiffrer-au-repos`). Une liste mal formée refuse l'une et
    /// l'autre ; une clé posée est celle de la politique ; une archive d'un signataire qui n'est pas dans la liste fait
    /// échouer la vérification ; des clés séparées par des blancs seuls se lisent.
    #[test]
    fn cn1c_la_liste_de_confiance_reglee_regit_la_politique_de_restore_et_verify_backup() {
        let _reglages = VERROU_ENV_PROCESSUS.write();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-liste-reglee");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, false);
        let signee = chemin(&racine, "signee.age");
        crate::backup::backup_compressed_avec_la_cle(&src, &signee, Some(CLE), Some(&id.to_public().to_string()), &CleDeSignature::Lue(a.clone())).unwrap();
        let args: Vec<String> = ["plume-daemon", "restore", "a.age"].iter().map(|s| s.to_string()).collect();
        let cle = crate::backup::CLE_BACKUP_TRUSTED_SIGNERS;
        std::env::set_var(cle, "plume-sig-ed25519:abcd");
        let politique_mal = crate::backup::politique_de_la_sous_commande_restore(&args).map(|p| p.confiance);
        let verif_mal = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        std::env::set_var(cle, publique(&a));
        let politique_a = crate::backup::politique_de_la_sous_commande_restore(&args).map(|p| p.confiance);
        std::env::set_var(cle, publique(&b));
        let verif_b = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        std::env::set_var(cle, format!("{} \t\n{}", publique(&b), publique(&a)));
        let verif_ba = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        std::env::remove_var(cle);
        let liste_mal = "PLUME_BACKUP_TRUSTED_SIGNERS : l'entrée n°1 n'est pas une clé publique de signature (plume-sig-ed25519:<64 caractères hexadécimaux>) — aucune restauration ni vérification sous une liste de confiance mal formée".to_string();
        assert_eq!(politique_mal, Err(liste_mal.clone()), "restore : liste mal formée refusée");
        assert_eq!(verif_mal, Err(liste_mal), "verify_backup : liste mal formée refusée");
        assert_eq!(politique_a, Ok(vec![a.verifying_key()]), "restore : la clé réglée est celle de la politique");
        let e = verif_b.expect_err("verify_backup : signataire hors de la liste réglée");
        assert!(e.starts_with(REFUS_INCONNU), "{e}");
        assert_eq!(verif_ba, Ok(()), "verify_backup : clés séparées par des blancs seuls");
    }

    /// La liste de confiance se découpe aussi sur les blancs seuls (espace, tabulation, saut de ligne), sans virgule.
    #[test]
    fn cn1c_liste_de_confiance_separee_par_des_blancs_seuls() {
        let (a, b, c) = (cle_neuve(), cle_neuve(), cle_neuve());
        let l = crate::backup::cles_de_confiance_depuis(&format!("{} {}\t{}\n", publique(&a), publique(&b), publique(&c)));
        assert_eq!(l, Ok(vec![a.verifying_key(), b.verifying_key(), c.verifying_key()]));
    }

    // ------------------------------------------------------------------------------------------------ format ancien

    /// FORMAT ANCIEN, archive au destinataire sans clé de signature : la ligne de résultat dit NON SIGNÉE avec sa cause,
    /// comme le dump typé.
    #[test]
    fn cn1c_format_ancien_au_destinataire_sans_cle_dit_non_signee() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-ancien-non-signee");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, true);
        let arch = chemin(&racine, "ancien.age");
        let st = crate::backup::backup_compressed_avec_la_cle(&src, &arch, Some(CLE), Some(&id.to_public().to_string()), &CleDeSignature::NonLue(CauseNonSignee::AucuneCleReglee)).unwrap();
        let (charge, reste) = apres_la_charge(&dechiffree(&arch, Some(&id)));
        assert!(charge.starts_with(b"SQLite format 3\0") && reste.is_empty(), "contrôle : format ancien, aucune trame");
        assert_eq!(st.signature, SignatureEcrite::NonSignee { cause: CauseNonSignee::AucuneCleReglee, dite: true });
        assert!(st.phrase_des_tailles().ends_with("  signature=NON SIGNÉE (aucune clé de signature réglée (PLUME_BACKUP_SIGNING_KEY_FILE))"), "{}", st.phrase_des_tailles());
    }

    /// FORMAT ANCIEN : la signature est jugée AVANT l'ouverture du clair. Une archive au destinataire NON signée dont le
    /// schéma porte une vue que la liste fermée refuse est refusée pour sa signature ; sous le drapeau, c'est la liste
    /// fermée qui la refuse (contrôle : la vue est bien de celles qui arrêtent la restauration à l'ouverture).
    #[test]
    fn cn1c_format_ancien_la_signature_est_jugee_avant_l_ouverture_du_clair() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-ancien-avant-ouverture");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let fichier = chemin(&racine, "vue.db");
        {
            let c = rusqlite::Connection::open(&fichier).unwrap();
            c.execute_batch("CREATE TABLE t(v TEXT); INSERT INTO t VALUES('vue'); CREATE VIEW vue_hors_reference AS SELECT v FROM t;").unwrap();
        }
        let charge = std::fs::read(&fichier).unwrap();
        let arch = chemin(&racine, "vue.age");
        archive(&charge, b"", Some(&id.to_public()), &arch);
        refusee("ancien-vue", &racine, &arch, Some(&id), &[], false, REFUS_NON_SIGNEE);
        let dest = chemin(&racine, "vue-drapeau.db");
        let err = restaurer(&arch, &dest, Some(&id), &[], true, false).expect_err("contrôle : la liste fermée refuse la vue");
        assert!(!err.contains("signature"), "contrôle : refus de la liste fermée, pas de la signature : {err}");
        assert!(!std::path::Path::new(&dest).exists());
    }

    // ------------------------------------------------------------------------------------------------ condensé et trame

    /// LE CONDENSÉ COUVRE LA CHARGE ENTIÈRE, partie que la restauration ne lit pas comprise : un dump typé suivi d'octets
    /// après sa sentinelle, signé sur la charge entière, est ADMIS par une clé de confiance.
    #[test]
    fn cn1c_octets_apres_la_sentinelle_signes_sur_la_charge_entiere_admis() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-au-dela");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        let mut charge = dump_fabrique("au-dela");
        charge.extend_from_slice(b"octets apres la sentinelle, que le rejeu ne lit pas");
        let arch = chemin(&racine, "au-dela.age");
        archive(&charge, &trame(&a, &charge), Some(&id.to_public()), &arch);
        let dest = chemin(&racine, "au-dela.db");
        assert_eq!(restaurer(&arch, &dest, Some(&id), &[&a], false, false), Ok(IssueDeSignature::Verifiee { empreinte: empreinte_de(&a) }));
        assert_eq!(valeur_restauree(&dest), "au-dela");
    }

    /// LES GARDES DE FORME DE LA TRAME : un octet après une trame valide, ou un octet de version autre que 1 sous une
    /// signature valide du message de la version 1, rendent la trame mal formée : signature invalide, drapeau ou non.
    #[test]
    fn cn1c_gardes_de_forme_de_la_trame() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-forme-trame");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        let charge = dump_fabrique("forme");
        let mut en_trop = trame(&a, &charge);
        en_trop.push(0);
        let mut version_2 = trame(&a, &charge);
        assert_eq!(version_2[16], 1, "contrôle : octet de version de la trame");
        version_2[16] = 2;
        for (quoi, suite) in [("octet-en-trop", en_trop), ("version-2", version_2)] {
            let arch = chemin(&racine, &format!("{quoi}.age"));
            archive(&charge, &suite, Some(&id.to_public()), &arch);
            for drapeau in [false, true] {
                refusee(&format!("{quoi}-{drapeau}"), &racine, &arch, Some(&id), &[&a], drapeau, REFUS_INVALIDE);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------ backup-verify et restore-drill par le binaire

    /// `backup-verify` ET `restore-drill record`, PAR LE BINAIRE : vérification complète -> ligne `signature : …` et
    /// attestation qui porte le champ `signature` ; structurelle -> phrase « signature NON VÉRIFIÉE » sur la sortie
    /// standard ; liste de confiance mal formée -> sortie 1, cause nommée ; l'attestation relue par `record` est
    /// enregistrée avec sa signature.
    #[test]
    fn cn1c_backup_verify_et_restore_drill_record_disent_la_signature() {
        use std::io::Write;
        if std::env::var_os(CN1_ENFANT).is_some() {
            crate::main();
            return;
        }
        let _reglages = VERROU_ENV_PROCESSUS.read();
        const NOM: &str = "tests::archive_signee_par_son_emetteur::cn1c_backup_verify_et_restore_drill_record_disent_la_signature";
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1c-verify-record");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let id = age::x25519::Identity::generate();
        let fichier_id = chemin(&racine, "identite.txt");
        std::fs::write(&fichier_id, age::secrecy::ExposeSecret::expose_secret(&id.to_string())).unwrap();
        let a = cle_neuve();
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, false);
        let arch = chemin(&racine, "signee.age");
        crate::backup::backup_compressed_avec_la_cle(&src, &arch, Some(CLE), Some(&id.to_public().to_string()), &CleDeSignature::Lue(a.clone())).unwrap();
        let lancer = |avant: &[&str], identite: bool, confiance: &str, entree: Option<&str>| {
            let mut args: Vec<String> = avant.iter().map(|s| s.to_string()).collect();
            args.extend(["--exact", "--nocapture", "--test-threads=1", NOM, "--"].map(String::from));
            let mut c = std::process::Command::new(std::env::current_exe().expect("binaire de test"));
            c.args(&args)
                .env(CN1_ENFANT, "1")
                .env("PLUME_DB", &base)
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .env("PLUME_DB_KEY", CLE)
                .env("PLUME_BACKUP_TRUSTED_SIGNERS", confiance)
                .env_remove("PLUME_DB_KEY_FILE")
                .env_remove("PLUME_BACKUP_AGE_IDENTITY")
                .env_remove("PLUME_BACKUP_AGE_RECIPIENT")
                .env_remove("PLUME_BACKUP_SIGNING_KEY_FILE")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            if identite {
                c.env("PLUME_BACKUP_AGE_IDENTITY_FILE", &fichier_id);
            } else {
                c.env_remove("PLUME_BACKUP_AGE_IDENTITY_FILE");
            }
            let mut enfant = c.spawn().expect("ré-exécution du binaire de test");
            if let Some(t) = entree {
                enfant.stdin.take().unwrap().write_all(t.as_bytes()).unwrap();
            }
            drop(enfant.stdin.take());
            let o = enfant.wait_with_output().unwrap();
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        // Vérification complète, signataire de confiance.
        let (code, out, err) = lancer(&["backup-verify", &arch], true, &publique(&a), None);
        assert_eq!(code, Some(0), "{out}\n{err}");
        let ligne = format!("signature : signature vérifiée : signataire de confiance (clé {})", empreinte_de(&a));
        assert!(out.lines().any(|l| l.ends_with(&ligne)), "ligne de signature : {out}");
        let attestation = out.lines().find_map(|l| l.find("PLUME-EXERCICE-RESTAURATION-1 ").map(|i| l[i..].to_string())).expect("attestation");
        assert_eq!(crate::exercice_de_restauration::Exercice::signature_attestee(&attestation), Ok(Some("verifiee")), "{attestation}");
        // Vérification structurelle : la phrase est sur la sortie standard.
        let (code, out, err) = lancer(&["backup-verify", &arch], false, &publique(&a), None);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.lines().any(|l| l.ends_with("signature NON VÉRIFIÉE : vérification structurelle seule, la charge n'a pas été relue")), "{out}");
        // Liste de confiance mal formée : aucune vérification.
        let (code, out, err) = lancer(&["backup-verify", &arch], true, "plume-sig-ed25519:abcd", None);
        assert_eq!(code, Some(1), "{out}\n{err}");
        assert!(err.contains("backup-verify : PLUME_BACKUP_TRUSTED_SIGNERS : l'entrée n°1 n'est pas une clé publique de signature"), "{err}");
        // `restore-drill record` enregistre l'attestation avec sa signature.
        let (code, out, err) = lancer(&["restore-drill", "record"], false, "", Some(&attestation));
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("signature=verifiee"), "{out}");
        let stockee: String = crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).unwrap().into_connection()
            .query_row("SELECT value FROM meta WHERE key=?1", [crate::exercice_de_restauration::CLE_META_EXERCICE], |r| r.get(0))
            .unwrap();
        assert_eq!(crate::exercice_de_restauration::Exercice::signature_attestee(&stockee), Ok(Some("verifiee")), "{stockee}");
    }

    // ------------------------------------------------------------------------------------------------ gardes de forme de la trame, une par une

    /// La trame d'une signature VALIDE de la charge dont un seul champ de forme est changé à `position`, longueur totale
    /// inchangée : la signature ne porte ni sur le magic, ni sur le champ de longueur, ni sur l'en-tête, si bien que
    /// seule la garde de forme de ce champ peut la refuser.
    fn trame_au_champ_change(k: &ed25519_dalek::SigningKey, charge: &[u8], position: std::ops::Range<usize>, valeur: &[u8]) -> Vec<u8> {
        let mut t = trame(k, charge);
        assert_eq!(t.len(), 113, "contrôle : longueur de la trame");
        assert_ne!(&t[position.clone()], valeur, "contrôle : le champ change");
        t[position].copy_from_slice(valeur);
        t
    }

    /// Une archive au destinataire dont la trame porte une signature valide d'une clé de confiance et un champ de forme
    /// changé : signature invalide, drapeau ou non, destination intacte. Contrôle : la même trame sans le changement est
    /// vérifiée et la charge restaurée.
    fn refusee_au_champ_change(quoi: &str, position: std::ops::Range<usize>, valeur: &[u8]) {
        let tmp = crate::tmp_possede::TmpPossede::neuf(&format!("cn1d-trame-{quoi}"));
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        let charge = dump_fabrique(quoi);
        let saine = chemin(&racine, "saine.age");
        archive(&charge, &trame(&a, &charge), Some(&id.to_public()), &saine);
        let dest = chemin(&racine, "saine.db");
        assert_eq!(restaurer(&saine, &dest, Some(&id), &[&a], false, false), Ok(IssueDeSignature::Verifiee { empreinte: empreinte_de(&a) }), "contrôle : trame saine");
        assert_eq!(valeur_restauree(&dest), quoi);
        let arch = chemin(&racine, &format!("{quoi}.age"));
        archive(&charge, &trame_au_champ_change(&a, &charge, position, valeur), Some(&id.to_public()), &arch);
        for drapeau in [false, true] {
            refusee(&format!("{quoi}-{drapeau}"), &racine, &arch, Some(&id), &[&a], drapeau, REFUS_INVALIDE);
        }
    }

    /// LE MAGIC : un autre numéro de trame ignorable zstd (0x184D2A5D) devant la trame de signature la rend mal formée.
    #[test]
    fn cn1d_trame_au_magic_change_mal_formee() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        refusee_au_champ_change("magic", 0..4, &0x184D_2A5Du32.to_le_bytes());
    }

    /// LE CHAMP DE LONGUEUR : une longueur déclarée qui n'est pas celle du contenu (106 au lieu de 105) rend la trame
    /// mal formée, même quand la longueur réelle est la bonne.
    #[test]
    fn cn1d_trame_au_champ_de_longueur_change_mal_formee() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        refusee_au_champ_change("longueur", 4..8, &106u32.to_le_bytes());
    }

    /// L'EN-TÊTE : `PLUMESIH` au lieu de `PLUMESIG` rend la trame mal formée.
    #[test]
    fn cn1d_trame_a_l_en_tete_change_mal_formee() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        refusee_au_champ_change("entete", 8..16, b"PLUMESIH");
    }

    // ------------------------------------------------------------------------------------------------ refus de restore et de record par le binaire

    /// `restore`, PAR LE BINAIRE, sous une liste de confiance MAL FORMÉE : sortie 1, cause nommée sur l'erreur, rien de
    /// publié. L'archive est à la phrase de passe et NON signée : sans liste de confiance, elle se restaure (contrôle,
    /// sortie 0, ligne d'avant, valeur relue), si bien qu'un repli sur une politique sans clé de confiance la ferait
    /// passer.
    #[test]
    fn cn1d_restore_sous_une_liste_de_confiance_mal_formee_sort_en_1_sans_repli() {
        if std::env::var_os(CN1_ENFANT).is_some() {
            crate::main();
            return;
        }
        let _reglages = VERROU_ENV_PROCESSUS.read();
        const NOM: &str = "tests::archive_signee_par_son_emetteur::cn1d_restore_sous_une_liste_de_confiance_mal_formee_sort_en_1_sans_repli";
        const REFUS_LISTE: &str = "restore : PLUME_BACKUP_TRUSTED_SIGNERS : l'entrée n°1 n'est pas une clé publique de signature (plume-sig-ed25519:<64 caractères hexadécimaux>) — aucune restauration ni vérification sous une liste de confiance mal formée";
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1d-restore-liste");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let arch = chemin(&racine, "phrase.age");
        archive(&dump_fabrique("forge"), b"", None, &arch);
        let lancer = |dest: &str, confiance: &str| {
            let args: Vec<String> = ["restore", arch.as_str(), dest, "--exact", "--nocapture", "--test-threads=1", NOM, "--"].iter().map(|s| s.to_string()).collect();
            let o = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(&args)
                .env(CN1_ENFANT, "1")
                .env("PLUME_DB", &base)
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .env("PLUME_DB_KEY", CLE)
                .env("PLUME_BACKUP_TRUSTED_SIGNERS", confiance)
                .env_remove("PLUME_DB_KEY_FILE")
                .env_remove("PLUME_BACKUP_REQUIRE_ASYMMETRIC")
                .env_remove("PLUME_BACKUP_AGE_IDENTITY")
                .env_remove("PLUME_BACKUP_AGE_IDENTITY_FILE")
                .env_remove("PLUME_BACKUP_AGE_RECIPIENT")
                .env_remove("PLUME_BACKUP_SIGNING_KEY_FILE")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        let dest_refusee = chemin(&racine, "sous-liste-mal-formee.db");
        let (code, out, err) = lancer(&dest_refusee, "plume-sig-ed25519:abcd");
        assert_eq!(code, Some(1), "{out}\n{err}");
        assert!(err.lines().any(|l| l == REFUS_LISTE), "{err}");
        assert!(!out.contains("restore ->"), "{out}");
        assert!(!std::path::Path::new(&dest_refusee).exists(), "rien de publié");
        assert!(!std::path::Path::new(&format!("{dest_refusee}{SUFFIXE_RESTAURATION_EN_COURS}")).exists(), "aucun temporaire");
        let admise = chemin(&racine, "sans-liste.db");
        let (code, out, err) = lancer(&admise, "");
        assert_eq!(code, Some(0), "contrôle : {out}\n{err}");
        let attendue = format!("restore -> {admise}  (depuis {arch})  [SQLCipher rejouable]");
        assert!(out.lines().any(|l| l.ends_with(&attendue)), "contrôle : {out}");
        assert_eq!(valeur_restauree(&admise), "forge", "contrôle : la charge est restaurée");
    }

    /// `restore-drill record`, PAR LE BINAIRE : une attestation dont le mot de signature n'est pas de
    /// `MOTS_DE_SIGNATURE` sort en 1, cause nommée, et rien n'est enregistré. Contrôle : la même attestation avec un mot
    /// connu est enregistrée.
    #[test]
    fn cn1d_record_d_une_attestation_au_mot_de_signature_inconnu_sort_en_1_sans_rien_enregistrer() {
        use std::io::Write;
        if std::env::var_os(CN1_ENFANT).is_some() {
            crate::main();
            return;
        }
        let _reglages = VERROU_ENV_PROCESSUS.read();
        const NOM: &str = "tests::archive_signee_par_son_emetteur::cn1d_record_d_une_attestation_au_mot_de_signature_inconnu_sort_en_1_sans_rien_enregistrer";
        const REFUS_MOT: &str = "restore-drill record : attestation : signature inconnue \"forgee\" (verifiee|valide_non_jugee|non_signee)";
        let tmp = crate::tmp_possede::TmpPossede::neuf("cn1d-record-mot");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let instant = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 - 60;
        let ex = crate::exercice_de_restauration::Exercice {
            ts: instant,
            archive: "exercice.age".to_string(),
            archive_octets: 4096,
            chiffrement: crate::backup::BackupKind::Asymmetric,
            tables: 3,
            lignes: 7,
        };
        let lancer = |attestation: &str| {
            let args: Vec<String> = ["restore-drill", "record", "--exact", "--nocapture", "--test-threads=1", NOM, "--"].iter().map(|s| s.to_string()).collect();
            let mut enfant = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(&args)
                .env(CN1_ENFANT, "1")
                .env("PLUME_DB", &base)
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .env("PLUME_DB_KEY", CLE)
                .env_remove("PLUME_DB_KEY_FILE")
                .env_remove("PLUME_BACKUP_AGE_RECIPIENT")
                .env_remove("PLUME_BACKUP_TRUSTED_SIGNERS")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("ré-exécution du binaire de test");
            enfant.stdin.take().unwrap().write_all(attestation.as_bytes()).unwrap();
            let o = enfant.wait_with_output().unwrap();
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        let enregistree = || -> Option<String> {
            let c = crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).unwrap().into_connection();
            rusqlite::OptionalExtension::optional(c.query_row("SELECT value FROM meta WHERE key=?1", [crate::exercice_de_restauration::CLE_META_EXERCICE], |r| r.get(0)))
                .unwrap()
        };
        let (code, out, err) = lancer(&ex.attestation_avec_signature("forgee"));
        assert_eq!(code, Some(1), "{out}\n{err}");
        assert!(err.lines().any(|l| l == REFUS_MOT), "{err}");
        assert!(!out.contains("exercice de restauration enregistré"), "{out}");
        assert_eq!(enregistree(), None, "rien n'est enregistré");
        let (code, out, err) = lancer(&ex.attestation_avec_signature("verifiee"));
        assert_eq!(code, Some(0), "contrôle : {out}\n{err}");
        let stockee = enregistree().expect("contrôle : attestation enregistrée");
        assert_eq!(crate::exercice_de_restauration::Exercice::signature_attestee(&stockee), Ok(Some("verifiee")), "contrôle : {stockee}");
    }
}
