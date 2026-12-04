// =====================================================================================
// UNE CLÉ DE SIGNATURE D'ARCHIVE SE RÉVOQUE ET SE REMPLACE (`backup/signature_d_archive.rs` : `cles_revoquees_depuis`,
// `juger_la_signature`, `empreinte_admise_par_le_levier`, `politique_de_la_sous_commande_restore`,
// `politique_de_verification_reglee`, `signature_ecrite_sous_la_revocation`, `emettre_le_signal_d_archive_non_signee`,
// `generer_une_paire_de_signature` ; `backup/dump_restauration.rs` : `backup_compressed`,
// `backup_compressed_avec_la_cle_et_la_revocation`, `restaurer_une_archive` ; `backup/verification.rs` :
// `verify_backup` ; `main.rs` : `restore`, `backup-verify`, `backup-signing-keygen`).
//
// LE DÉFAUT, MESURÉ SUR 7bdd35b8 : plusieurs clés de confiance étaient admises, mais rien ne révoquait une clé. Retirée
// de `PLUME_BACKUP_TRUSTED_SIGNERS`, une clé compromise rendait ses archives « d'un signataire qui n'est pas de
// confiance », la cause même d'une clé jamais vue ; restée dans la liste, ses archives se restauraient. L'écrivain ne
// savait rien d'une révocation, et le remplacement d'une clé n'était ni outillé ni écrit.
//
// DÉSORMAIS : `PLUME_BACKUP_REVOKED_SIGNERS` (même analyseur que la confiance) fait refuser, sous une cause nommée qui dit
// l'empreinte, toute archive dont la signature se vérifie sous une clé révoquée, de confiance ou non, quel que soit son
// âge ; seul `restore --allow-revoked-signer=<empreinte>` l'admet, pour cette clé seule, signature vérifiée, et
// l'admission est journalisée. L'écrivain dont la clé est révoquée produit l'archive et le dit (ligne de résultat,
// journal, événement de santé). Les phrases attendues sont écrites ICI en toutes lettres, jamais relues de la production.
// =====================================================================================

mod cle_de_signature_revoquee_et_remplacee {
    use super::*;
    use crate::backup::{CleDeSignature, IssueDeSignature, PolitiqueDeSignature, SignatureEcrite, SUFFIXE_RESTAURATION_EN_COURS};
    use ed25519_dalek::Signer;
    use sha2::Digest;

    const CLE: &str = "rv1-cle-de-test-de-revocation";
    const ENFANT: &str = "RV1_ENFANT_MAIN";

    const REFUS_NON_SIGNEE: &str = "restore : signature : archive NON SIGNÉE, refusée (une archive d'avant la signature se restaure par le drapeau --allow-unsigned)";
    const REFUS_INVALIDE: &str = "restore : signature : signature INVALIDE (charge altérée, signature tronquée ou mal formée), archive refusée (aucun drapeau ne la fait passer)";

    fn refus_revoque(empreinte: &str) -> String {
        format!(
            "restore : signature : signataire RÉVOQUÉ (clé {empreinte}, PLUME_BACKUP_REVOKED_SIGNERS), archive refusée quel que \
             soit son âge (seul le drapeau --allow-revoked-signer={empreinte} de restore la fait passer)"
        )
    }

    fn admise_par_le_levier(empreinte: &str) -> String {
        format!(
            "signature valide d'une clé RÉVOQUÉE (clé {empreinte}, PLUME_BACKUP_REVOKED_SIGNERS), admise par le drapeau \
             --allow-revoked-signer={empreinte} : restaurée malgré la révocation"
        )
    }

    fn segment_revoque(empreinte: &str) -> String {
        format!("  signature=signée par une clé RÉVOQUÉE (clé {empreinte}, PLUME_BACKUP_REVOKED_SIGNERS) : la restauration la refusera")
    }

    fn journal_de_l_ecrivain(empreinte: &str) -> String {
        format!(
            "[backup] ATTENTION : la clé de signature de cette sauvegarde (clé {empreinte}) figure dans \
             PLUME_BACKUP_REVOKED_SIGNERS : l'archive est produite et signée, mais toute restauration la refusera sans le \
             drapeau --allow-revoked-signer={empreinte}. Remplacez la clé de signature (paire neuve par \
             `plume-daemon backup-signing-keygen --out <fichier neuf>`, puis PLUME_BACKUP_SIGNING_KEY_FILE)."
        )
    }

    fn journal_de_l_admission(empreinte: &str, src: &str, dest: &str) -> String {
        format!(
            "[restore] ATTENTION : archive {src} signée par la clé RÉVOQUÉE {empreinte} (PLUME_BACKUP_REVOKED_SIGNERS), \
             restaurée vers {dest} par le drapeau --allow-revoked-signer={empreinte} : la signature s'est vérifiée, \
             la révocation a été levée pour cette seule clé et cette seule restauration."
        )
    }

    const LISTE_DE_REVOCATION_MAL_FORMEE: &str = "PLUME_BACKUP_REVOKED_SIGNERS : l'entrée n°2 n'est pas une clé publique de signature (plume-sig-ed25519:<64 caractères hexadécimaux>) — aucune restauration ni vérification sous une liste de révocation mal formée";

    fn chemin(racine: &std::path::Path, nom: &str) -> String {
        racine.join(nom).to_string_lossy().into_owned()
    }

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

    fn fichier_de_cle(racine: &std::path::Path, nom: &str, k: &ed25519_dalek::SigningKey) -> String {
        let p = chemin(racine, nom);
        std::fs::write(&p, format!("plume-sig-ed25519-privee:{}\n", crate::hex_encode(&k.to_bytes()))).unwrap();
        p
    }

    /// La trame de signature construite sans la production : magic, longueur, `PLUMESIG`, version 1, clé, signature de
    /// `étiquette ++ [1] ++ SHA-256(charge_signee)`.
    fn trame(k: &ed25519_dalek::SigningKey, charge_signee: &[u8]) -> Vec<u8> {
        let mut m = b"plume-archive-signature\0".to_vec();
        m.push(1);
        m.extend_from_slice(&sha2::Sha256::digest(charge_signee));
        let mut c = b"PLUMESIG".to_vec();
        c.push(1);
        c.extend_from_slice(k.verifying_key().as_bytes());
        c.extend_from_slice(&k.sign(&m).to_bytes());
        let mut v = 0x184D_2A5Cu32.to_le_bytes().to_vec();
        v.extend_from_slice(&(c.len() as u32).to_le_bytes());
        v.extend(c);
        v
    }

    fn wr_str(v: &mut Vec<u8>, s: &str) {
        v.extend_from_slice(&(s.len() as u32).to_le_bytes());
        v.extend_from_slice(s.as_bytes());
    }

    /// Un dump typé écrit à la main : une table `t(v)` et une ligne.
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

    /// Les octets d'une archive déchiffrée (zstd(charge) ++ ce qui suit), par la bibliothèque age seule.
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

    fn cles(v: &[&ed25519_dalek::SigningKey]) -> Vec<ed25519_dalek::VerifyingKey> {
        v.iter().map(|k| k.verifying_key()).collect()
    }

    /// Une politique de restauration : confiance, drapeau `--allow-unsigned`, révoquées, empreinte du levier.
    fn politique(confiance: &[&ed25519_dalek::SigningKey], drapeau: bool, revoquees: &[&ed25519_dalek::SigningKey], levier: Option<String>) -> PolitiqueDeSignature {
        PolitiqueDeSignature::de_restauration(cles(confiance), drapeau).avec_les_revoquees(cles(revoquees)).admettant_la_revoquee(levier)
    }

    fn restaurer(archive: &str, dest: &str, id: Option<&age::x25519::Identity>, p: &PolitiqueDeSignature, ecraser: bool) -> Result<IssueDeSignature, String> {
        crate::backup::restaurer_une_archive(archive, dest, Some(CLE), ecraser, id, p)
    }

    fn valeur_restauree(dest: &str) -> String {
        open_db_keyed(dest, Some(CLE)).unwrap().query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap()
    }

    fn intacte(dest: &str) -> String {
        format!(" — la destination {dest} est INTACTE : la restauration s'écrivait dans {dest}{SUFFIXE_RESTAURATION_EN_COURS}, qui a été retiré.")
    }

    /// LE TÉMOIN DE REFUS : destination absente (rien de publié, aucun temporaire) puis destination existante forcée
    /// (base et compagnon identiques à l'octet) ; l'erreur vaut `phrase` suivie de la phrase de destination intacte.
    fn refusee(cas: &str, racine: &std::path::Path, archive: &str, id: Option<&age::x25519::Identity>, p: &PolitiqueDeSignature, phrase: &str) {
        let dest = chemin(racine, &format!("{cas}-absente.db"));
        let err = restaurer(archive, &dest, id, p, false).expect_err(cas);
        assert_eq!(err, format!("{phrase}{}", intacte(&dest)), "{cas} : destination absente");
        assert!(!std::path::Path::new(&dest).exists(), "{cas} : rien n'est publié");
        assert!(!std::path::Path::new(&format!("{dest}{SUFFIXE_RESTAURATION_EN_COURS}")).exists(), "{cas} : temporaire retiré");
        let dest = chemin(racine, &format!("{cas}-saine.db"));
        std::fs::write(&dest, b"base saine, octets d'avant").unwrap();
        std::fs::write(format!("{dest}-wal"), b"journal d'avant").unwrap();
        let err = restaurer(archive, &dest, id, p, true).expect_err(cas);
        assert_eq!(err, format!("{phrase}{}", intacte(&dest)), "{cas} : destination saine");
        assert_eq!(std::fs::read(&dest).unwrap(), b"base saine, octets d'avant", "{cas} : base intacte à l'octet");
        assert_eq!(std::fs::read(format!("{dest}-wal")).unwrap(), b"journal d'avant", "{cas} : compagnon intact");
    }

    /// Une base au schéma complet de la tête, trois événements ; `ancien` fait prendre le format ancien à l'écrivain.
    fn base_de_la_tete(src: &str, ancien: bool) {
        let c = open_db_keyed(src, Some(CLE)).unwrap();
        c.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&c);
        if ancien {
            let mut conf = std::collections::HashMap::new();
            conf.insert("PLUME_FTS_FIELDS".to_string(), "1".to_string());
            let _ = crate::maintenance::reconcile_index_state(&c, &conf);
        }
        for i in 0..3i64 {
            c.execute(
                "INSERT INTO event(ts,source,category,severity,host,message,fields) VALUES(?1,'sshd','auth',3,'hote',?2,'{}')",
                params![1_700_000_000i64 + i, format!("evenement {i}")],
            )
            .unwrap();
        }
    }

    // ------------------------------------------------------------------------------------------------ restauration

    /// UNE CLÉ RÉVOQUÉE FAIT REFUSER SON ARCHIVE, dans les deux formats et les deux modes, que la clé soit encore de
    /// confiance ou non, et `--allow-unsigned` n'y change rien ; la cause est nommée et dit l'empreinte. Contrôle : la
    /// même archive, sans révocation, se restaure (la révocation est bien la cause).
    #[test]
    fn rv1_archive_d_une_cle_revoquee_refusee_meme_de_confiance_dans_les_deux_formats_et_les_deux_modes() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-revoquee");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        let phrase = refus_revoque(&empreinte_de(&a));
        for (cas, charge) in charges(&racine, "ancienne") {
            for (mode, rcpt) in [("destinataire", Some(id.to_public())), ("phrase", None)] {
                let arch = chemin(&racine, &format!("{cas}-{mode}.age"));
                archive(&charge, &trame(&a, &charge), rcpt.as_ref(), &arch);
                let ident = rcpt.as_ref().map(|_| &id);
                let c = format!("{cas}-{mode}");
                refusee(&format!("{c}-de-confiance"), &racine, &arch, ident, &politique(&[&a], false, &[&a], None), &phrase);
                refusee(&format!("{c}-sans-confiance"), &racine, &arch, ident, &politique(&[], false, &[&a], None), &phrase);
                refusee(&format!("{c}-autre-confiance"), &racine, &arch, ident, &politique(&[&b], false, &[&b, &a], None), &phrase);
                refusee(&format!("{c}-drapeau"), &racine, &arch, ident, &politique(&[&a], true, &[&a], None), &phrase);
                refusee(&format!("{c}-drapeau-sans-confiance"), &racine, &arch, ident, &politique(&[], true, &[&a], None), &phrase);
                let dest = chemin(&racine, &format!("{c}-controle.db"));
                assert_eq!(
                    restaurer(&arch, &dest, ident, &politique(&[&a], false, &[&b], None), false),
                    Ok(IssueDeSignature::Verifiee { empreinte: empreinte_de(&a) }),
                    "{c} : contrôle, une autre clé révoquée ne touche pas celle-ci"
                );
                assert_eq!(valeur_restauree(&dest), "ancienne");
            }
        }
    }

    /// LE LEVIER : `--allow-revoked-signer=<empreinte>` admet la clé révoquée qu'il nomme et elle seule ; la signature
    /// doit toujours se vérifier ; la vérification ne connaît pas de levier. Le résultat le dit.
    #[test]
    fn rv1_le_levier_n_admet_que_la_cle_qu_il_nomme_et_une_signature_qui_se_verifie() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-levier");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        let (ea, eb) = (empreinte_de(&a), empreinte_de(&b));
        for (cas, charge) in charges(&racine, "levee") {
            let arch = chemin(&racine, &format!("{cas}.age"));
            archive(&charge, &trame(&a, &charge), Some(&id.to_public()), &arch);
            // Admise : la clé nommée, de confiance ou non.
            for (quoi, confiance) in [("de-confiance", vec![&a]), ("sans-confiance", vec![])] {
                let dest = chemin(&racine, &format!("{cas}-{quoi}.db"));
                let issue = restaurer(&arch, &dest, Some(&id), &politique(&confiance, false, &[&a], Some(ea.clone())), false).expect(quoi);
                assert_eq!(issue, IssueDeSignature::RevoqueeAdmiseParLeLevier { empreinte: ea.clone() }, "{cas} {quoi}");
                assert_eq!(issue.phrase(), admise_par_le_levier(&ea));
                assert_eq!(valeur_restauree(&dest), "levee");
            }
            // Une autre empreinte n'admet pas celle-ci, même si elle nomme une autre clé révoquée.
            refusee(&format!("{cas}-autre-empreinte"), &racine, &arch, Some(&id), &politique(&[&a], false, &[&a, &b], Some(eb.clone())), &refus_revoque(&ea));
            // Archive de b, révoquée aussi, levier pour a : refusée.
            let arch_b = chemin(&racine, &format!("{cas}-b.age"));
            archive(&charge, &trame(&b, &charge), Some(&id.to_public()), &arch_b);
            refusee(&format!("{cas}-b-levier-a"), &racine, &arch_b, Some(&id), &politique(&[], false, &[&a, &b], Some(ea.clone())), &refus_revoque(&eb));
            // Signature qui ne se vérifie pas (clé a dans la trame, charge signée autre) : invalide, levier ou non.
            let fausse = chemin(&racine, &format!("{cas}-fausse.age"));
            archive(&charge, &trame(&a, b"une autre charge"), Some(&id.to_public()), &fausse);
            refusee(&format!("{cas}-fausse-levier"), &racine, &fausse, Some(&id), &politique(&[&a], true, &[&a], Some(ea.clone())), REFUS_INVALIDE);
            // La vérification n'a pas de levier, même posé dans sa politique.
            let p = PolitiqueDeSignature::de_verification(cles(&[&a])).avec_les_revoquees(cles(&[&a])).admettant_la_revoquee(Some(ea.clone()));
            let e = crate::backup::verifier_une_archive(&arch, Some(CLE), Some(&id), &p).err().expect("vérification d'une révoquée");
            assert!(e.starts_with(&refus_revoque(&ea)), "{e}");
        }
    }

    /// UNE ARCHIVE DONT ON A RETIRÉ LA TRAME DE SIGNATURE reste une archive NON signée : refusée sans `--allow-unsigned`
    /// (le levier ne l'admet pas), admise par lui seul et dite telle.
    #[test]
    fn rv1_une_archive_revoquee_privee_de_sa_trame_reste_non_signee() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-trame-retiree");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let a = cle_neuve();
        let ea = empreinte_de(&a);
        for (cas, charge) in charges(&racine, "nue") {
            let arch = chemin(&racine, &format!("{cas}.age"));
            archive(&charge, b"", Some(&id.to_public()), &arch);
            refusee(&format!("{cas}-revoquee"), &racine, &arch, Some(&id), &politique(&[&a], false, &[&a], None), REFUS_NON_SIGNEE);
            refusee(&format!("{cas}-levier"), &racine, &arch, Some(&id), &politique(&[&a], false, &[&a], Some(ea.clone())), REFUS_NON_SIGNEE);
            let dest = chemin(&racine, &format!("{cas}-drapeau.db"));
            assert_eq!(restaurer(&arch, &dest, Some(&id), &politique(&[&a], true, &[&a], None), false), Ok(IssueDeSignature::NonSigneeAdmiseParLeDrapeau), "{cas}");
            assert_eq!(valeur_restauree(&dest), "nue");
        }
    }

    // ------------------------------------------------------------------------------------------------ réglages et drapeaux

    /// La liste des clés révoquées : même analyseur que la confiance (virgules et blancs) ; une entrée mal formée refuse
    /// la liste entière et le refus nomme LA liste de révocation.
    #[test]
    fn rv1_liste_des_cles_revoquees() {
        let (a, b) = (cle_neuve(), cle_neuve());
        assert_eq!(crate::backup::cles_revoquees_depuis(&format!(" {},\n{}\t", publique(&a), publique(&b))), Ok(vec![a.verifying_key(), b.verifying_key()]));
        assert_eq!(crate::backup::cles_revoquees_depuis(""), Ok(vec![]));
        assert_eq!(
            crate::backup::cles_revoquees_depuis(&format!("{},plume-sig-ed25519:abcd", publique(&a))),
            Err(LISTE_DE_REVOCATION_MAL_FORMEE.to_string())
        );
    }

    /// Le levier se lit dans les arguments de `restore` : forme `=<empreinte>` seulement, 16 caractères hexadécimaux
    /// minuscules, une seule fois ; un autre drapeau qui commence pareil n'est pas le levier.
    #[test]
    fn rv1_le_levier_se_lit_dans_les_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let lu = |v: &[&str]| crate::backup::empreinte_admise_par_le_levier(&args(v));
        assert_eq!(lu(&["plume-daemon", "restore", "a.age", "b.db", "--force"]), Ok(None));
        assert_eq!(lu(&["plume-daemon", "restore", "a.age", "--allow-revoked-signer=0123456789abcdef"]), Ok(Some("0123456789abcdef".to_string())));
        assert_eq!(lu(&["plume-daemon", "--allow-revoked-signer=0123456789abcdef", "a.age"]), Ok(None), "avant la sous-commande : pas lu");
        assert_eq!(lu(&["plume-daemon", "restore", "a.age", "--allow-revoked-signerx"]), Ok(None), "autre drapeau");
        assert_eq!(
            lu(&["plume-daemon", "restore", "a.age", "--allow-revoked-signer", "0123456789abcdef"]),
            Err("--allow-revoked-signer prend l'empreinte de la clé révoquée à admettre : --allow-revoked-signer=<empreinte>".to_string())
        );
        let forme = Err("--allow-revoked-signer : l'empreinte doit être celle que disent la sauvegarde et la restauration (16 caractères hexadécimaux minuscules) — aucune restauration".to_string());
        assert_eq!(lu(&["p", "restore", "--allow-revoked-signer=0123456789abcde"]), forme, "15 caractères");
        assert_eq!(lu(&["p", "restore", "--allow-revoked-signer=0123456789abcdef0"]), forme, "17 caractères");
        assert_eq!(lu(&["p", "restore", "--allow-revoked-signer=0123456789ABCDEF"]), forme, "majuscules");
        assert_eq!(lu(&["p", "restore", "--allow-revoked-signer=0123456789abcdeg"]), forme, "hors hexadécimal");
        assert_eq!(lu(&["p", "restore", "--allow-revoked-signer="]), forme, "vide");
        assert_eq!(
            lu(&["p", "restore", "--allow-revoked-signer=0123456789abcdef", "--allow-revoked-signer=fedcba9876543210"]),
            Err("--allow-revoked-signer : une seule clé révoquée s'admet par restauration — aucune restauration".to_string())
        );
    }

    /// LES RÉGLAGES LUS : la politique de `restore` et celle de la vérification (`verify_backup`, celle de
    /// `chiffrer-au-repos`) lisent `PLUME_BACKUP_REVOKED_SIGNERS` ; une liste mal formée les refuse ; le levier passe dans
    /// la politique de `restore`. SANS le réglage, la vérification d'une archive signée par une clé de confiance est celle
    /// d'avant.
    #[test]
    fn rv1_les_cles_revoquees_reglees_regissent_restore_et_la_verification() {
        let _reglages = VERROU_ENV_PROCESSUS.write();
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-reglees");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        let src = chemin(&racine, "src.db");
        base_de_la_tete(&src, false);
        let signee = chemin(&racine, "signee.age");
        crate::backup::backup_compressed_avec_la_cle(&src, &signee, Some(CLE), Some(&id.to_public().to_string()), &CleDeSignature::Lue(a.clone())).unwrap();
        let ea = empreinte_de(&a);
        let args: Vec<String> = ["plume-daemon", "restore", "a.age", "d.db", &format!("--allow-revoked-signer={ea}")].iter().map(|s| s.to_string()).collect();
        let (confiance, revoquees) = (crate::backup::CLE_BACKUP_TRUSTED_SIGNERS, crate::backup::CLE_BACKUP_REVOKED_SIGNERS);
        std::env::set_var(confiance, publique(&a));
        std::env::remove_var(revoquees);
        let sans_reglage = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        let politique_sans = crate::backup::politique_de_la_sous_commande_restore(&args).map(|p| p.revoquees);
        std::env::set_var(revoquees, format!("{} {}", publique(&b), publique(&a)));
        let politique_a = crate::backup::politique_de_la_sous_commande_restore(&args).map(|p| (p.revoquees, p.revoquee_admise));
        let verif_a = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        let reglee_a = crate::backup::politique_de_verification_reglee().map(|p| p.revoquees);
        std::env::set_var(revoquees, publique(&b));
        let verif_b = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        std::env::set_var(revoquees, format!("{},plume-sig-ed25519:abcd", publique(&b)));
        let politique_mal = crate::backup::politique_de_la_sous_commande_restore(&args).map(|_| ());
        let verif_mal = crate::backup::verify_backup(&signee, Some(CLE), Some(&id)).map(|_| ());
        std::env::remove_var(revoquees);
        std::env::remove_var(confiance);
        assert_eq!(sans_reglage, Ok(()), "sans le réglage : vérification d'avant");
        assert_eq!(politique_sans, Ok(vec![]), "sans le réglage : aucune clé révoquée");
        assert_eq!(politique_a, Ok((vec![b.verifying_key(), a.verifying_key()], Some(ea.clone()))), "restore lit le réglage et le levier");
        assert_eq!(reglee_a, Ok(vec![b.verifying_key(), a.verifying_key()]), "la vérification lit le réglage");
        let e = verif_a.expect_err("verify_backup : clé de confiance mais révoquée");
        assert!(e.starts_with(&refus_revoque(&ea)), "{e}");
        assert_eq!(verif_b, Ok(()), "une autre clé révoquée ne touche pas celle-ci");
        assert_eq!(politique_mal, Err(LISTE_DE_REVOCATION_MAL_FORMEE.to_string()));
        assert_eq!(verif_mal, Err(LISTE_DE_REVOCATION_MAL_FORMEE.to_string()));
    }

    // ------------------------------------------------------------------------------------------------ écrivain

    /// L'ÉCRIVAIN DONT LA CLÉ EST RÉVOQUÉE PRODUIT L'ARCHIVE, signée, dans les deux formats et les deux modes, et le dit
    /// sur sa ligne de résultat avec l'empreinte ; l'archive porte bien la signature de cette clé. Une autre clé révoquée,
    /// ou aucune, laisse la sauvegarde celle d'avant : `Signee`, même charge, même fin de ligne, mêmes octets déchiffrés.
    #[test]
    fn rv1_l_ecrivain_produit_l_archive_d_une_cle_revoquee_et_le_dit() {
        let _reglages = VERROU_ENV_PROCESSUS.read();
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-ecrivain");
        let racine = tmp.racine().chemin().to_path_buf();
        let id = age::x25519::Identity::generate();
        let (a, b) = (cle_neuve(), cle_neuve());
        let ea = empreinte_de(&a);
        for ancien in [false, true] {
            let src = chemin(&racine, &format!("src-{ancien}.db"));
            base_de_la_tete(&src, ancien);
            for (mode, rcpt) in [("destinataire", Some(id.to_public().to_string())), ("phrase", None)] {
                let c = format!("{ancien}-{mode}");
                let ident = rcpt.as_ref().map(|_| &id);
                let arch = chemin(&racine, &format!("{c}-revoquee.age"));
                let st = crate::backup::backup_compressed_avec_la_cle_et_la_revocation(&src, &arch, Some(CLE), rcpt.as_deref(), &CleDeSignature::Lue(a.clone()), &[b.verifying_key(), a.verifying_key()]).unwrap();
                assert_eq!(st.signature, SignatureEcrite::SigneeParUneCleRevoquee { empreinte: ea.clone() }, "{c}");
                assert!(st.phrase_des_tailles().ends_with(&segment_revoque(&ea)), "{c} : {}", st.phrase_des_tailles());
                assert!(std::path::Path::new(&arch).exists(), "{c} : archive produite");
                let dest = chemin(&racine, &format!("{c}-revoquee.db"));
                assert_eq!(restaurer(&arch, &dest, ident, &politique(&[&a], false, &[], None), false), Ok(IssueDeSignature::Verifiee { empreinte: ea.clone() }), "{c} : signée par a");
                // Aucune révoquée, ou une autre : la sauvegarde d'avant.
                let sans = chemin(&racine, &format!("{c}-sans.age"));
                let st_sans = crate::backup::backup_compressed_avec_la_cle(&src, &sans, Some(CLE), rcpt.as_deref(), &CleDeSignature::Lue(a.clone())).unwrap();
                let autre = chemin(&racine, &format!("{c}-autre.age"));
                let st_autre = crate::backup::backup_compressed_avec_la_cle_et_la_revocation(&src, &autre, Some(CLE), rcpt.as_deref(), &CleDeSignature::Lue(a.clone()), &[b.verifying_key()]).unwrap();
                assert_eq!(st_sans.signature, SignatureEcrite::Signee { empreinte: ea.clone() }, "{c}");
                assert_eq!(st_autre.signature, SignatureEcrite::Signee { empreinte: ea.clone() }, "{c}");
                // La taille de l'archive varie d'une écriture à l'autre (en-tête age) : la charge et le segment de signature, non.
                assert_eq!(st_autre.charge_octets(), st_sans.charge_octets(), "{c} : même charge");
                for st in [&st_sans, &st_autre] {
                    assert!(st.phrase_des_tailles().ends_with(&format!("ratio={:.1}x  signature=signée (clé {ea})", st.charge_octets().unwrap() as f64 / st.archive_octets().unwrap() as f64)), "{c} : l'empreinte de la clé qui a signé est dite, rien d'autre : {}", st.phrase_des_tailles());
                }
                assert_eq!(dechiffree(&autre, ident), dechiffree(&sans, ident), "{c} : mêmes octets déchiffrés");
            }
        }
    }

    /// Une clé révoquée ne change rien à une archive NON signée : la clé n'est pas lue, l'état est rendu tel quel.
    #[test]
    fn rv1_une_archive_non_signee_n_est_pas_touchee_par_la_revocation() {
        let a = cle_neuve();
        let non = SignatureEcrite::NonSignee { cause: crate::backup::CauseNonSignee::FichierMalForme, dite: true };
        assert_eq!(
            crate::backup::signature_ecrite_sous_la_revocation(non.clone(), &CleDeSignature::NonLue(crate::backup::CauseNonSignee::FichierMalForme), &[a.verifying_key()]),
            non
        );
    }

    /// LE SIGNAL DE SANTÉ d'une archive signée par une clé révoquée : non purgeable, sévérité 3, empreinte dans les champs,
    /// dédup horaire propre, quel que soit le mode ; il ne prend pas la place de celui d'une archive non signée.
    #[test]
    fn rv1_signal_de_sante_d_une_archive_signee_par_une_cle_revoquee() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
        let _ = migrate(&conn);
        let t0 = 1_700_000_000i64;
        let revoquee = SignatureEcrite::SigneeParUneCleRevoquee { empreinte: "0123456789abcdef".into() };
        assert!(crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &revoquee, false, t0), "phrase de passe : émis");
        let (sev, origine, champs, dedup, message): (i64, String, String, String, String) = conn
            .query_row("SELECT severity, origin, fields, dedup, message FROM event WHERE source='plume-config' AND category='health'", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap();
        assert_eq!((sev, origine.as_str()), (3, "daemon"));
        assert_eq!(serde_json::from_str::<Value>(&champs).unwrap(), json!({ "backup_signature": "revoked_signer", "signer": "0123456789abcdef" }));
        assert!(dedup.contains(&format!("plume-backup-revoked-signer-{}", t0 / 3600)), "{dedup}");
        assert!(message.contains("clé RÉVOQUÉE (clé 0123456789abcdef, PLUME_BACKUP_REVOKED_SIGNERS)"), "{message}");
        assert!(!crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &revoquee, true, t0 + 60), "même heure : dédupliqué");
        let non = SignatureEcrite::NonSignee { cause: crate::backup::CauseNonSignee::FichierMalForme, dite: true };
        assert!(crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &non, true, t0), "l'autre famille reste émise");
        assert!(crate::backup::emettre_le_signal_d_archive_non_signee(&conn, &revoquee, true, t0 + 3600), "heure suivante : émis");
    }

    /// LE CYCLE NATIF lit la clé de signature ET les clés révoquées de la configuration : sa clé révoquée, l'archive est
    /// publiée quand même et le signal de santé est écrit dans la base sauvegardée.
    #[test]
    fn rv1_le_cycle_natif_publie_l_archive_d_une_cle_revoquee_et_leve_le_signal() {
        let _reglages = VERROU_ENV_PROCESSUS.write();
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-cycle");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let dest = racine.join("archives");
        std::fs::create_dir_all(&dest).unwrap();
        let a = cle_neuve();
        let fichier = fichier_de_cle(&racine, "signature.key", &a);
        let compte = || -> i64 {
            crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).unwrap().into_connection()
                .query_row("SELECT COUNT(*) FROM event WHERE dedup LIKE '%plume-backup-revoked-signer-%'", [], |r| r.get(0)).unwrap()
        };
        let rcpt = age::x25519::Identity::generate().to_public().to_string();
        std::env::set_var(crate::backup::CLE_BACKUP_SIGNING_KEY_FILE, &fichier);
        std::env::remove_var(crate::backup::CLE_BACKUP_REVOKED_SIGNERS);
        let sans = crate::server::scheduled_backup_cycle(&base, &dest.to_string_lossy(), 5, Some(CLE), Some(&rcpt));
        let compte_sans = compte();
        std::env::set_var(crate::backup::CLE_BACKUP_REVOKED_SIGNERS, publique(&a));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let avec = crate::server::scheduled_backup_cycle(&base, &dest.to_string_lossy(), 5, Some(CLE), Some(&rcpt));
        std::env::remove_var(crate::backup::CLE_BACKUP_REVOKED_SIGNERS);
        std::env::remove_var(crate::backup::CLE_BACKUP_SIGNING_KEY_FILE);
        assert!(sans.is_some(), "contrôle : archive publiée sans révocation");
        assert_eq!(compte_sans, 0, "sans révocation : aucun signal");
        assert!(avec.is_some(), "clé révoquée : l'archive est publiée quand même");
        assert_eq!(compte(), 1, "clé révoquée : signal de santé écrit");
    }

    // ------------------------------------------------------------------------------------------------ par le binaire

    /// LES SOUS-COMMANDES, par le binaire. `backup` : sans le réglage, ligne `signature=signée (clé …)` sans aveu ; clé
    /// révoquée -> sortie 0, ligne et journal disent la révocation avec l'empreinte, signal écrit ; liste mal formée ->
    /// sortie 0, dite au journal, archive signée ; sans clé de signature, la liste n'est pas lue. `restore` : clé révoquée
    /// -> sortie 1, cause nommée, rien de publié, `--allow-unsigned` et une autre empreinte n'y font rien ; la bonne
    /// empreinte l'admet, la ligne de résultat et le journal le disent ; levier sans valeur -> sortie 1. `backup-verify` :
    /// révoquée -> sortie 1, cause nommée ; sans le réglage -> l'empreinte de la clé qui a signé est dite.
    #[test]
    fn rv1_les_sous_commandes_disent_la_revocation_et_admettent_par_le_seul_levier() {
        if std::env::var_os(ENFANT).is_some() {
            crate::main();
            return;
        }
        let _reglages = VERROU_ENV_PROCESSUS.read();
        const NOM: &str = "tests::cle_de_signature_revoquee_et_remplacee::rv1_les_sous_commandes_disent_la_revocation_et_admettent_par_le_seul_levier";
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-sous-commandes");
        let racine = tmp.racine().chemin().to_path_buf();
        let base = chemin(&racine, "nee.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).expect("naissance par la porte"));
        let id = age::x25519::Identity::generate();
        let fichier_id = chemin(&racine, "identite.txt");
        std::fs::write(&fichier_id, age::secrecy::ExposeSecret::expose_secret(&id.to_string())).unwrap();
        let (a, b) = (cle_neuve(), cle_neuve());
        let (ea, eb) = (empreinte_de(&a), empreinte_de(&b));
        let fichier_a = fichier_de_cle(&racine, "a.key", &a);
        let revoquees_signal = || -> i64 {
            crate::db_open::PreparedDb::open_keyed(&base, Some(CLE)).unwrap().into_connection()
                .query_row("SELECT COUNT(*) FROM event WHERE dedup LIKE '%plume-backup-revoked-signer-%'", [], |r| r.get(0)).unwrap()
        };
        // `reglages` : (nom, Some(valeur)) pose, (nom, None) retire.
        let lancer = |avant: &[&str], apres: &[&str], reglages: &[(&str, Option<&str>)]| {
            let mut args: Vec<String> = avant.iter().map(|a| a.to_string()).collect();
            args.extend(["--exact", "--nocapture", "--test-threads=1", NOM, "--"].map(String::from));
            args.extend(apres.iter().map(|a| a.to_string()));
            let mut c = std::process::Command::new(std::env::current_exe().expect("binaire de test"));
            c.args(&args)
                .env(ENFANT, "1")
                .env("PLUME_DB", &base)
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .env("PLUME_DB_KEY", CLE)
                .env("PLUME_BACKUP_AGE_IDENTITY_FILE", &fichier_id)
                .env("PLUME_BACKUP_AGE_RECIPIENT", id.to_public().to_string())
                .env_remove("PLUME_DB_KEY_FILE")
                .env_remove("PLUME_BACKUP_AGE_IDENTITY")
                .env_remove("PLUME_BACKUP_REQUIRE_ASYMMETRIC")
                .env_remove("PLUME_BACKUP_SIGNING_KEY_FILE")
                .env_remove("PLUME_BACKUP_TRUSTED_SIGNERS")
                .env_remove("PLUME_BACKUP_REVOKED_SIGNERS")
                .stdin(std::process::Stdio::null());
            for (nom, valeur) in reglages {
                match valeur {
                    Some(v) => c.env(nom, v),
                    None => c.env_remove(nom),
                };
            }
            let o = c.output().expect("ré-exécution du binaire de test");
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        let pa = publique(&a);
        let pb = publique(&b);
        let signe_par_a = [("PLUME_BACKUP_SIGNING_KEY_FILE", Some(fichier_a.as_str()))];
        // backup : sans le réglage neuf, la ligne d'avant et l'empreinte de la clé qui a signé.
        let saine = chemin(&racine, "saine.age");
        let (code, out, err) = lancer(&["backup", &saine], &["--compress"], &signe_par_a);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains(&format!("  signature=signée (clé {ea})")), "{out}");
        assert!(!err.contains("RÉVOQUÉ") && !err.contains("PLUME_BACKUP_REVOKED_SIGNERS"), "aucun aveu sans le réglage : {err}");
        // backup : clé révoquée -> produite, dite, signalée.
        let arch = chemin(&racine, "revoquee.age");
        let (code, out, err) = lancer(&["backup", &arch], &["--compress"], &[signe_par_a[0], ("PLUME_BACKUP_REVOKED_SIGNERS", Some(format!("{pb},{pa}").as_str()))]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(std::path::Path::new(&arch).exists(), "archive produite");
        assert!(out.contains(&segment_revoque(&ea)), "{out}");
        assert!(err.contains(&journal_de_l_ecrivain(&ea)), "{err}");
        assert_eq!(revoquees_signal(), 1, "signal de santé : {err}");
        // backup : liste mal formée -> la sauvegarde se fait, signée, et c'est dit.
        let mal = chemin(&racine, "mal.age");
        let (code, out, err) = lancer(&["backup", &mal], &["--compress"], &[signe_par_a[0], ("PLUME_BACKUP_REVOKED_SIGNERS", Some(format!("{pb},plume-sig-ed25519:abcd").as_str()))]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains(&format!("  signature=signée (clé {ea})")), "{out}");
        assert!(
            err.contains(&format!("[backup] {LISTE_DE_REVOCATION_MAL_FORMEE} — la sauvegarde se fait quand même, mais la révocation de sa clé de signature n'est pas jugée.")),
            "{err}"
        );
        // backup : sans clé de signature, la liste n'est pas lue (rien à juger).
        let nue = chemin(&racine, "nue.age");
        let (code, out, err) = lancer(&["backup", &nue], &["--compress"], &[("PLUME_BACKUP_REVOKED_SIGNERS", Some("plume-sig-ed25519:abcd"))]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(!err.contains("PLUME_BACKUP_REVOKED_SIGNERS"), "{err}");

        // restore : refusée, quels que soient --allow-unsigned et une autre empreinte.
        let refus = refus_revoque(&ea);
        let regl = [("PLUME_BACKUP_TRUSTED_SIGNERS", Some(pa.as_str())), ("PLUME_BACKUP_REVOKED_SIGNERS", Some(pa.as_str()))];
        let restauree = chemin(&racine, "restauree.db");
        let autre = format!("--allow-revoked-signer={eb}");
        for apres in [vec![], vec!["--allow-unsigned"], vec![autre.as_str()], vec!["--allow-unsigned", autre.as_str()]] {
            let (code, out, err) = lancer(&["restore", &arch, &restauree], &apres, &regl);
            assert_eq!(code, Some(1), "{apres:?}\n{out}\n{err}");
            assert!(err.contains(&refus), "{apres:?} : {err}");
            assert!(!err.contains("[restore] ATTENTION"), "{apres:?} : aucune admission journalisée");
            assert!(!std::path::Path::new(&restauree).exists(), "{apres:?} : rien de publié");
        }
        let (code, out, err) = lancer(&["restore", &arch, &restauree], &["--allow-revoked-signer"], &regl);
        assert_eq!(code, Some(1), "{out}\n{err}");
        assert!(err.contains("restore : --allow-revoked-signer prend l'empreinte de la clé révoquée à admettre"), "{err}");
        // restore : la bonne empreinte l'admet, et c'est dit et journalisé.
        let (code, out, err) = lancer(&["restore", &arch, &restauree], &[format!("--allow-revoked-signer={ea}").as_str()], &regl);
        assert_eq!(code, Some(0), "{out}\n{err}");
        let attendue = format!("restore -> {restauree}  (depuis {arch})  [SQLCipher rejouable]  {}", admise_par_le_levier(&ea));
        assert!(out.lines().any(|l| l.ends_with(&attendue)), "{out}");
        assert!(err.contains(&journal_de_l_admission(&ea, &arch, &restauree)), "{err}");
        assert!(std::path::Path::new(&restauree).exists(), "publiée");

        // backup-verify : révoquée -> sortie 1, cause nommée ; sans le réglage -> empreinte dite.
        let (code, out, err) = lancer(&["backup-verify", &arch], &[], &regl);
        assert_eq!(code, Some(1), "{out}\n{err}");
        assert!(err.contains(&format!("backup-verify : {refus}")), "{err}");
        let (code, out, err) = lancer(&["backup-verify", &arch], &[], &[regl[0]]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.lines().any(|l| l.ends_with(&format!("signature : signature vérifiée : signataire de confiance (clé {ea})"))), "{out}");
    }

    /// `backup-signing-keygen` NE REMPLACE JAMAIS un fichier présent, et le dit : sortie 1, le fichier (ou la cible d'un
    /// lien pendant) reste tel quel, la phrase nomme le fichier et la marche d'un remplacement ; aucune clé publique.
    #[test]
    fn rv1_keygen_refuse_un_fichier_present_et_dit_comment_remplacer_une_cle() {
        if std::env::var_os(ENFANT).is_some() {
            crate::main();
            return;
        }
        let tmp = crate::tmp_possede::TmpPossede::neuf("rv1-keygen");
        let racine = tmp.racine().chemin().to_path_buf();
        let lancer = |fichier: &str| {
            std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args([
                    "backup-signing-keygen",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    "tests::cle_de_signature_revoquee_et_remplacee::rv1_keygen_refuse_un_fichier_present_et_dit_comment_remplacer_une_cle",
                    "--",
                    "--out",
                    fichier,
                ])
                .env(ENFANT, "1")
                .env("PLUME_CONFIG", racine.join("aucune.conf"))
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test")
        };
        let present = chemin(&racine, "present.key");
        std::fs::write(&present, b"ancienne cle, octets d'avant").unwrap();
        let lien = chemin(&racine, "lien.key");
        let cible = chemin(&racine, "cible-absente.key");
        std::os::unix::fs::symlink(&cible, &lien).unwrap();
        for f in [present.as_str(), lien.as_str()] {
            let o = lancer(f);
            let (out, err) = (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned());
            assert_eq!(o.status.code(), Some(1), "{f}\n{out}\n{err}");
            let phrase = format!(
                "backup-signing-keygen : {f} existe déjà : un fichier de clé n'est jamais remplacé. Pour REMPLACER la clé de \
                 signature, engendrez la paire neuve dans un AUTRE fichier, ajoutez sa clé publique à \
                 PLUME_BACKUP_TRUSTED_SIGNERS là où l'on restaure, puis basculez PLUME_BACKUP_SIGNING_KEY_FILE vers ce \
                 fichier (docs/DR-plume-restore.md) — aucune paire engendrée."
            );
            assert!(err.contains(&phrase), "{err}");
            assert!(out.split_whitespace().all(|m| !m.starts_with("plume-sig-ed25519")), "aucune clé publique : {out}");
        }
        assert_eq!(std::fs::read(&present).unwrap(), b"ancienne cle, octets d'avant", "fichier présent intact à l'octet");
        assert!(!std::path::Path::new(&cible).exists(), "la cible du lien n'est pas créée");
        // Contrôle : un fichier neuf est engendré.
        let neuf = chemin(&racine, "neuf.key");
        assert_eq!(lancer(&neuf).status.code(), Some(0));
        assert!(matches!(crate::backup::lire_la_cle_de_signature(&neuf), CleDeSignature::Lue(_)));
    }
}
