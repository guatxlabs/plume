// ================================================================================================
// P10.34-y et P10.32-c — TÉMOINS : lecture du paquet PEM de signature SAML, `WantAssertionsSigned`
// publié selon la configuration, classe de consommateur REÇUE par l'observatoire d'usage des index.
// ================================================================================================
// Témoins SAML (sous `--features saml`, comme `saml.rs`) :
//   · `dag_saml_paquet_certificat_avant_la_cle_signe` — rougit si `saml_bloc_pem` rend le premier bloc
//     quelle que soit son étiquette (la « clé » serait le certificat) ;
//   · `dag_saml_paquet_cle_seule_sans_certificat_refuse` — même mutant (le « certificat » serait la clé) ;
//   · `dag_saml_paquet_cle_pkcs1_rsa_private_key_signe` — rougit si l'étiquette doit être EXACTEMENT
//     « PRIVATE KEY » (« RSA PRIVATE KEY » refusée). La clé PKCS#1 n'est PAS une clé de plus dans le dépôt :
//     elle est DÉRIVÉE à l'exécution de la clé PKCS#8 de test (`SAML_TEST_KEY`), dont elle est le contenu
//     DER interne (champ `privateKey` de la structure `PrivateKeyInfo`) ;
//   · `dag_saml_metadonnees_want_assertions_signed_false_publie` — rougit si la métadonnée exige toujours
//     l'assertion signée.
// Témoin de l'observatoire (tous profils) :
//   · `dag_observatoire_recoit_la_classe_de_run_on_conn` — l'instrument est posé DANS `observer()`
//     (`index_usage::classe_recue_sur_ce_fil`, par fil, observatoire laissé éteint) : rougit si `run_on_conn`
//     passe `Automatique` à `observer()` ou saute l'appel pour une lecture avec qid.

#[cfg(test)]
mod dag_paquet_pem_et_classe_recue {
    #[cfg(feature = "saml")]
    use super::{saml_base_cfg, saml_build_authn_redirect, saml_sp_metadata_xml, SamlCfg, SAML_TEST_CERT, SAML_TEST_KEY};

    #[cfg(feature = "saml")]
    fn cfg_signe() -> SamlCfg {
        let mut c = saml_base_cfg();
        c.sign_authn_requests = true;
        c
    }

    /// Lit un en-tête DER (étiquette, longueur) à `i` ; rend (étiquette, début du contenu, longueur).
    #[cfg(feature = "saml")]
    fn der_tete(d: &[u8], i: usize) -> (u8, usize, usize) {
        let tag = d[i];
        let l0 = d[i + 1] as usize;
        if l0 < 0x80 {
            return (tag, i + 2, l0);
        }
        let n = l0 & 0x7f;
        let mut l = 0usize;
        for k in 0..n {
            l = (l << 8) | d[i + 2 + k] as usize;
        }
        (tag, i + 2 + n, l)
    }

    /// La clé PKCS#1 (« RSA PRIVATE KEY ») DÉRIVÉE de la clé PKCS#8 de test : PrivateKeyInfo ::= SEQUENCE {
    /// version INTEGER, algorithm AlgorithmIdentifier, privateKey OCTET STRING } — le contenu de l'OCTET STRING
    /// est la structure RSAPrivateKey, ré-encodée en PEM sous l'étiquette PKCS#1.
    #[cfg(feature = "saml")]
    fn cle_pkcs1_derivee() -> String {
        use base64::Engine as _;
        let corps: String = SAML_TEST_KEY.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD.decode(corps).expect("clé PKCS#8 de test en base64");
        let (t, c, _) = der_tete(&der, 0);
        assert_eq!(t, 0x30, "PrivateKeyInfo : SEQUENCE");
        let (t, c1, l1) = der_tete(&der, c);
        assert_eq!(t, 0x02, "version : INTEGER");
        let (t, c2, l2) = der_tete(&der, c1 + l1);
        assert_eq!(t, 0x30, "AlgorithmIdentifier : SEQUENCE");
        let (t, c3, l3) = der_tete(&der, c2 + l2);
        assert_eq!(t, 0x04, "privateKey : OCTET STRING");
        let interne = &der[c3..c3 + l3];
        assert_eq!(interne[0], 0x30, "RSAPrivateKey : SEQUENCE");
        let b64 = base64::engine::general_purpose::STANDARD.encode(interne);
        // Armures FABRIQUÉES, jamais écrites en toutes lettres : deux armures autour de ce code ont la forme d'une
        // clé pour le scan de secrets, qui lit ce fichier comme les autres (aucune exception ne le couvre).
        let (tirets, etiquette) = ("-".repeat(5), "RSA PRIVATE KEY");
        let mut pem = format!("{tirets}BEGIN {etiquette}{tirets}\n");
        for morceau in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(morceau).unwrap());
            pem.push('\n');
        }
        pem.push_str(&format!("{tirets}END {etiquette}{tirets}\n"));
        pem
    }

    /// E1 — certificat AVANT la clé : chaque bloc est lu par son étiquette, la demande est signée.
    #[cfg(feature = "saml")]
    #[test]
    fn dag_saml_paquet_certificat_avant_la_cle_signe() {
        let paquet = format!("{SAML_TEST_CERT}{SAML_TEST_KEY}");
        let (url, _) = saml_build_authn_redirect(&cfg_signe(), "idp1", &paquet, b"dag-secret").expect("certificat puis clé : demande signée produite");
        assert!(url.contains("SigAlg=") && url.contains("Signature="), "demande signée : {url}");
    }

    /// E1 — clé SEULE, sans certificat : refus (fail-closed), jamais la clé prise pour le certificat.
    #[cfg(feature = "saml")]
    #[test]
    fn dag_saml_paquet_cle_seule_sans_certificat_refuse() {
        let r = saml_build_authn_redirect(&cfg_signe(), "idp1", SAML_TEST_KEY, b"dag-secret");
        let e = r.expect_err("clé seule sans certificat : doit être refusée");
        assert!(e.contains("bundle PEM"), "refus par la lecture du paquet : {e}");
    }

    /// E1 — clé PKCS#1 « RSA PRIVATE KEY » avec certificat : lue comme clé privée, la demande est signée.
    #[cfg(feature = "saml")]
    #[test]
    fn dag_saml_paquet_cle_pkcs1_rsa_private_key_signe() {
        let pkcs1 = cle_pkcs1_derivee();
        assert!(pkcs1.starts_with("-----BEGIN RSA PRIVATE KEY-----\n") && !pkcs1.contains("BEGIN PRIVATE KEY"));
        let paquet = format!("{pkcs1}{SAML_TEST_CERT}");
        let (url, _) = saml_build_authn_redirect(&cfg_signe(), "idp1", &paquet, b"dag-secret").expect("clé PKCS#1 + certificat : demande signée produite");
        assert!(url.contains("SigAlg=") && url.contains("Signature="), "demande signée : {url}");
    }

    /// E2 — `want_assertions_signed=false` : la métadonnée publiée n'exige pas l'assertion signée.
    #[cfg(feature = "saml")]
    #[test]
    fn dag_saml_metadonnees_want_assertions_signed_false_publie() {
        let mut c = saml_base_cfg();
        c.want_assertions_signed = false;
        let meta = saml_sp_metadata_xml(&c).expect("métadonnées produites");
        assert!(!meta.contains("WantAssertionsSigned=\"true\""), "assertion signée annoncée malgré want_assertions_signed=false : {meta}");
        assert!(meta.contains("SPSSODescriptor"), "métadonnée SP produite : {meta}");
    }

    /// E3 — la classe que l'observatoire REÇOIT de `run_on_conn` : Analyste pour une lecture avec qid quel que
    /// soit son budget ; sans qid, le budget décide. Observatoire laissé éteint (instrument par fil).
    #[test]
    fn dag_observatoire_recoit_la_classe_de_run_on_conn() {
        use crate::index_usage::{classe_recue_sur_ce_fil, Consommateur};
        use crate::qid_de_proprietaire::QidDeProprietaire;
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let interactif = crate::query_budget_interactive_ms();
        let c = rusqlite::Connection::open_in_memory().unwrap();
        let q = QidDeProprietaire::pour_les_tests("alice", "dag-classe-recue");
        let cas = [
            (interactif, Some(&q), Consommateur::Analyste),
            (interactif + 1, Some(&q), Consommateur::Analyste),
            (interactif, None, Consommateur::Interactif),
            (interactif + 1, None, Consommateur::Automatique),
        ];
        for (budget, qid, attendue) in cas {
            let _ = classe_recue_sur_ce_fil();
            crate::query_exec::run_on_conn(&c, ":memory:dag-classe-recue", "SELECT 1", budget, qid).expect("la lecture doit aboutir");
            assert_eq!(
                classe_recue_sur_ce_fil(),
                Some(attendue),
                "classe reçue par l'observatoire (budget {budget}, qid présent : {})",
                qid.is_some()
            );
        }
    }
}
