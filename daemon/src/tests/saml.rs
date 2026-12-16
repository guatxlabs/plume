// Tests SAML 2.0 SP (#44). TOUS gated `#[cfg(feature = "saml")]` -> le build/test DÉFAUT reste à un compte
// INCHANGÉ (byte-identique, saml-rs non linké) ; ce compte vivant est `EXPECTED_TESTS` dans ci.yml, et il
// n'est PAS recopié ici — cette ligne disait 600, soit 162 de moins que le réel, pendant des mois.
// Sous `--features saml` : tests PURS (RelayState, mapping, garde
// d'algorithme, cache anti-rejeu, parsing config) + tests ADVERSAIRES de l'ACS (fixtures signées générées
// via le round-trip IdP de saml-rs 0.8, puis mutées : non signé, signature altérée, mauvaise audience/recipient/
// issuer, expiré, pas-encore-valide, InResponseTo divergent, rejeu, mauvais cert, SHA-1, XSW, statut != Success).
//
// Inclus dans le module `tests` (voir mod.rs) -> les items de la racine du crate (SamlCfg, saml_*,
// oidc_role_mode0, sso_test_state, now, base64…) sont en portée.

// ---- clé + cert de test (vecteurs de test publics, réutilisés hors-ligne ; JAMAIS de prod) ----
// THROWAWAY test key — vecteur de test hors-ligne, JAMAIS déployée, JAMAIS un secret de production ;
// compilée UNIQUEMENT sous #[cfg(test)] (module `tests`) + `--features saml`.
#[cfg(feature = "saml")]
const SAML_TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEwgIBADANBgkqhkiG9w0BAQEFAASCBKwwggSoAgEAAoIBAgC6Jl6iPARyB13z\nJEJ12SEuGgpJwhMmXVVxStswVrvrKD/0oWM6CJjbtjhzMvvVcrLcvnYZBdyvJeE5\neu3613wCuwNX4BNWYu38TDVVOYbmMpuwlB7e1iC6W92XqswTvK0LW+TjQsYC0HTx\n8/gdtVQs5LocSwVa3C0rEjbChWB8JTfuck4LP1JVawzFHCOY2fWXI6ct3MdnzvJT\nojIgZELPAuE3T2NWhgrfpco+X5cXaZN44MBcnlsYfMF9LU8uGL3Mbtzy3TAsxVtL\nvoLPpOkr+hMmdMEybPBnqwuWtsrdfLuB5FXuuFZ8SZj3tZeQYtRreMp+rktMB/re\nvPlmPOB5nwIDAQABAoIBAgCwsQD8n1lc3y9HPjCzafE7sE35qvTAYrFag0JAxONE\nmAT08Eeea1CkpHc6qbcu6Ntr+oFgyRarTZpWFCBWDDnS4a6Pt8rDIc5hv/iTt7Ib\nSQhM+JvAyqFwIwjYEK/7QAlFEenV6ajIPRP0Ia5ujJKktksN1gv0La/WBUjjJPTr\ngdKDgP4SgEHwhDF3rgzk/284Dbmr4pOxvi290AnHrVER+oPlxy/WS4mOEBYVU2Rq\nTbP07ej+ifYO/w9ZjJAc5l9UK2NDsv3JCUgui0PBgZ27z3dZ2TD2VbZXqSS4jahG\nUUhwCT0sOzIWVsZypv4PvTHJl/uvgS1Be01n/FAtcJGAKQKBgQ49glSkdtfJtjQm\nblqbacabkox+EM8EGkc9iveveD81E0gUYTL7AjVawowVYKQnYSZfsCdU7feLPQH2\nbwjzAgbiY+QbbFcTT9FJu5D31qM4jqk24Bu2vjecHpEy8sJKkvoqv0CdWTUKhk98\n7enh63LWo4Hjs6FVMAh8QKwsHjeMfQKBgQ0Sc4eO4ZSFuwCx8L4gG7MlvIeqVbHC\n8kwDzJY3qECxDaDD1ogbGuDVa9p8bnZNmhHE6+nyep7AGvXKzWUzWqYYz2nqxwuC\n/MAQHN6ruKFDaWzrDCfBMfwLsif4SgpcKkJj+1Y+LjPe1tgBw45cco9cWxZLPvVL\nyxEAVTbFWXFlSwKBgQu7F/ZqVYyGGpbzYc06YfS+jAc4gthG5O7y/9vyrPhE3NFw\nGHJK3RLe5Y1Ivwf7eMiH4zFDgZV/Go7XV7jjlzPco7Vx8dn5irM6Lk3KHQLwwHUd\nQ5kQ/boJ3hR3CAyOKm3zcQHlnWtYdDRfEg6tkaxUrPV/gqbQ6nTTBuPOpEXWcQKB\ngQnqSvMxr21mmleGoOK1nA0gvIXy75ksE3kREKeIg/i902Zz5U/Lr3GGsI5C/86A\nQjLkOUV0hQnRESIKuAzhDQsbmofuaxgSPQC5uAw2GI9JgLf6+XdWFUHm5TVoIVEG\nY4+EIuphs83oYvHpNJnRCZwwI28fmBubZ+X3aKtoudVHTQKBgQCKN34ZGQUgs3OY\n0VNlrlM5BMqO4uJD/kv5BgepqfbVEud2Mwmu+W1nPKv0rdWyIZunL2xVGD/9yRk0\nruC2q4dCQvFV2TsxN7Pkf+bvm9Ep9XokQE79g7EVty3mf8vYVv5KXDXEH808YxqU\ngFQYnB76DUsI08o13SQtjDCm/oLxSA==\n-----END PRIVATE KEY-----\n";
#[cfg(feature = "saml")]
const SAML_TEST_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIID0TCCArigAwIBAgIBADANBgkqhkiG9w0BAQsFADCBgTELMAkGA1UEBhMCaGsx\nEjAQBgNVBAgMCUhvbmcgS29uZzETMBEGA1UECgwKbm9kZS1zYW1sMjEXMBUGA1UE\nAwwOc2FtbGlmeS5qcy5vcmcxCzAJBgNVBAcMAkhLMSMwIQYJKoZIhvcNAQkBFhRu\nb2RlLnNhbWwyQGdtYWlsLmNvbTAeFw0yMzAxMDUyMjQ3NTBaFw0zMzAxMDIyMjQ3\nNTBaMIGBMQswCQYDVQQGEwJoazESMBAGA1UECAwJSG9uZyBLb25nMRMwEQYDVQQK\nDApub2RlLXNhbWwyMRcwFQYDVQQDDA5zYW1saWZ5LmpzLm9yZzELMAkGA1UEBwwC\nSEsxIzAhBgkqhkiG9w0BCQEWFG5vZGUuc2FtbDJAZ21haWwuY29tMIIBIzANBgkq\nhkiG9w0BAQEFAAOCARAAMIIBCwKCAQIAuiZeojwEcgdd8yRCddkhLhoKScITJl1V\ncUrbMFa76yg/9KFjOgiY27Y4czL71XKy3L52GQXcryXhOXrt+td8ArsDV+ATVmLt\n/Ew1VTmG5jKbsJQe3tYgulvdl6rME7ytC1vk40LGAtB08fP4HbVULOS6HEsFWtwt\nKxI2woVgfCU37nJOCz9SVWsMxRwjmNn1lyOnLdzHZ87yU6IyIGRCzwLhN09jVoYK\n36XKPl+XF2mTeODAXJ5bGHzBfS1PLhi9zG7c8t0wLMVbS76Cz6TpK/oTJnTBMmzw\nZ6sLlrbK3Xy7geRV7rhWfEmY97WXkGLUa3jKfq5LTAf63rz5ZjzgeZ8CAwEAAaNQ\nME4wHQYDVR0OBBYEFIW8z2CmYsUvTbX8IFHE+IdbkcsHMB8GA1UdIwQYMBaAFIW8\nz2CmYsUvTbX8IFHE+IdbkcsHMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQELBQAD\nggECAAvSnm6IQYmPPVpoUvwC3K3jh28HQ/8S5QMgRGw+RcqgJbo5wIAn0OOUJLfR\nrLtcx2UfaFPn3QKvGOrX71ekb6FF0hzEq+U3Mbv2KEWBEwbu5D+N93uvf3ryeM7o\nX4t6Qi5gKe486PrOBu2CyUtveFBqECWCGRG5yN+/4bd2zh/hug3lD28hicA7rsnA\nFOrEmnhnDhzWzoG+ih1uCzjui21gFGeKRspWkXf+4Vgc7lL+tYCI0sVfe1huRwFh\nSkTC5yT/7mYw4aLlRAKOxAEMHQjj5bFyr8NZa296YIcdBbdRm8oqGDqWcK4wcu/I\nyFtbTMIWwNL9n/lLh695eNwDmg28\n-----END CERTIFICATE-----\n";

#[cfg(feature = "saml")]
const SAML_SP_ENTITY: &str = "https://plume.example.com/saml/metadata";
#[cfg(feature = "saml")]
const SAML_IDP_ENTITY: &str = "https://idp.example.com/metadata";
#[cfg(feature = "saml")]
const SAML_ACS: &str = "https://plume.example.com/api/auth/saml/acs";
#[cfg(feature = "saml")]
const SAML_IDP_SSO: &str = "https://idp.example.com/sso";

// ================================ tests PURS (logique plume) ================================

#[cfg(feature = "saml")]
#[test]
fn saml_relaystate_roundtrip_tamper_expire_domain() {
    let secret = b"unit-test-secret";
    let blob = saml_relaystate_sign(secret, "okta", "_req-123", 300);
    assert_eq!(saml_relaystate_verify(secret, &blob), Some(("okta".into(), "_req-123".into())));
    // mauvais secret -> rejet.
    assert!(saml_relaystate_verify(b"autre", &blob).is_none());
    // altération -> rejet.
    let mut bad = blob.clone();
    bad.insert(0, 'x');
    assert!(saml_relaystate_verify(secret, &bad).is_none());
    // expiré (forgé à la main, correctement signé) -> rejet.
    let past = now() - 100;
    let payload = format!("saml|okta|_req-123|{past}");
    let p_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let expired = format!("{p_b64}.{}", hex_encode(&hmac_sha256(secret, p_b64.as_bytes())));
    assert!(saml_relaystate_verify(secret, &expired).is_none());
    // CONFUSION DE DOMAINE : un blob OIDC (préfixe provider|state|nonce|verifier) ne doit PAS passer pour un
    // RelayState SAML (préfixe de domaine `saml` exigé).
    let oidc_blob = oidc_state_sign(secret, "okta", "st", "nc", "vf", 300);
    assert!(saml_relaystate_verify(secret, &oidc_blob).is_none());
}

#[cfg(feature = "saml")]
#[test]
fn saml_groups_str_normalizes() {
    assert_eq!(saml_groups_str(&["a".into(), " b ".into(), "".into(), "c".into()]), "a|b|c");
    assert_eq!(saml_groups_str(&[]), "");
}

#[cfg(feature = "saml")]
#[test]
fn saml_group_role_mapping_reuses_sso_and_fails_closed() {
    // MÊME mapping groupe->rôle qu'OIDC/SSO header (réutilise oidc_role_mode0). Fail-closed #13.
    let st = sso_test_state("plume-admins", "plume-editors", "plume-supers");
    // un groupe editor connu -> editor.
    assert_eq!(oidc_role_mode0(&st, &saml_groups_str(&["plume-editors".into()]), true), Some("editor".into()));
    // admin l'emporte.
    assert_eq!(
        oidc_role_mode0(&st, &saml_groups_str(&["plume-editors".into(), "plume-admins".into()]), true),
        Some("admin".into())
    );
    // AUCUN groupe connu + require_group_match=true -> DENY (pas de viewer par défaut).
    assert_eq!(oidc_role_mode0(&st, &saml_groups_str(&["random".into()]), true), None);
    // groupes vides + require -> DENY.
    assert_eq!(oidc_role_mode0(&st, "", true), None);
    // require=false -> viewer par défaut.
    assert_eq!(oidc_role_mode0(&st, "random", false), Some("viewer".into()));
}

/// Construit un `<ds:Signature>` minimal bien formé portant `sig_alg`/`dig_alg` — pour tester la garde #11
/// via le VRAI parseur DOM de saml-rs (attributs char-ref-décodés), comme en production.
#[cfg(feature = "saml")]
fn sig_xml(sig_alg: &str, dig_alg: &str) -> String {
    format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:SignatureMethod Algorithm="{sig_alg}"/><ds:Reference><ds:DigestMethod Algorithm="{dig_alg}"/><ds:DigestValue>x</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>x</ds:SignatureValue></ds:Signature>"#
    )
}

#[cfg(feature = "saml")]
#[test]
fn saml_reject_weak_sig_alg_guard() {
    let rsa256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    let sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    // --- ALGOS FORTS -> ACCEPTÉS (pas de faux rejet de l'allowlist) ---
    assert!(saml_reject_weak_sig_alg(&sig_xml(rsa256, sha256)));
    assert!(saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "http://www.w3.org/2001/04/xmldsig-more#sha384")));
    assert!(saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "http://www.w3.org/2001/04/xmlenc#sha512")));
    assert!(saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", sha256)));
    assert!(saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", sha256)));
    // RSA-PSS (xmldsig-more 2007/05 ; casse d'origine `MGF1`) -> accepté (frag comparé en minuscules).
    assert!(saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1", sha256)));
    // --- ALGOS FAIBLES/INCONNUS -> REFUSÉS ---
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2000/09/xmldsig#rsa-sha1", sha256)));
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2000/09/xmldsig#dsa-sha1", sha256)));
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1", sha256)));
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2001/04/xmldsig-more#rsa-md5", sha256)));
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2000/09/xmldsig#hmac-sha1", sha256)));
    // DigestMethod faible (signature forte) -> refusé (on vérifie AUSSI les digests).
    assert!(!saml_reject_weak_sig_alg(&sig_xml(rsa256, "http://www.w3.org/2000/09/xmldsig#sha1")));
    // --- CONTOURNEMENT PAR RÉFÉRENCE DE CARACTÈRE (le cœur du fix #11) ---
    // `...#rsa-sha&#49;` / `&#x31;` ne contiennent AUCUNE sous-chaîne `#rsa-sha1` (l'ancien denylist PASSAIT)
    // mais le parseur DOM décode `&#49;`/`&#x31;` -> `1` -> frag `rsa-sha1` -> REFUSÉ.
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2000/09/xmldsig#rsa-sha&#49;", sha256)));
    assert!(!saml_reject_weak_sig_alg(&sig_xml("http://www.w3.org/2000/09/xmldsig#rsa-sha&#x31;", sha256)));
    // --- FAIL-CLOSED ---
    // aucune SignatureMethod -> refusé (une réponse signée en porte toujours une).
    assert!(!saml_reject_weak_sig_alg(r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#));
    // XML illisible -> refusé.
    assert!(!saml_reject_weak_sig_alg("<not-closed"));
    // Algorithm absent -> refusé.
    assert!(!saml_reject_weak_sig_alg(r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:SignatureMethod/></ds:SignedInfo></ds:Signature>"#));
}

#[cfg(feature = "saml")]
#[test]
fn saml_groups_str_neutralizes_embedded_separators_no_priv_esc() {
    // DURCISSEMENT #4 : une valeur de groupe UNIQUE assertée par l'IdP contenant un séparateur ('|' ou ',')
    // ne doit PAS se ré-éclater en plusieurs groupes -> pas de groupe admin synthétique.
    let st = sso_test_state("plume-admins", "plume-editors", "plume-supers");
    // '|' interne neutralisé : "x|plume-admins" -> "xplume-admins" (une seule valeur, pas admin).
    let joined = saml_groups_str(&["x|plume-admins".into()]);
    assert!(!joined.contains('|'), "séparateur '|' interne neutralisé: {joined}");
    assert_eq!(oidc_role_mode0(&st, &joined, false), Some("viewer".into()), "pas d'élévation via '|'");
    // ',' interne neutralisé de même.
    let joined2 = saml_groups_str(&["y,plume-admins".into()]);
    assert_eq!(oidc_role_mode0(&st, &joined2, false), Some("viewer".into()), "pas d'élévation via ','");
    // fail-closed : require_group_match=true -> aucun groupe connu -> DENY.
    assert_eq!(oidc_role_mode0(&st, &joined, true), None);
    // les séparateurs LÉGITIMES entre valeurs distinctes (posés par nous) restent, eux, fonctionnels.
    assert_eq!(oidc_role_mode0(&st, &saml_groups_str(&["z".into(), "plume-admins".into()]), true), Some("admin".into()));
}

#[cfg(feature = "saml")]
#[test]
fn saml_bounded_replay_store() {
    let mut s = BoundedReplayStore::new(2);
    let t = 1000i64;
    // 1er vu -> OK ; rejeu -> refusé.
    assert!(s.check_and_store("_a", t, t + 300));
    assert!(!s.check_and_store("_a", t, t + 300));
    // ID vide -> refusé (fail-closed).
    assert!(!s.check_and_store("", t, t + 300));
    // purge des expirés : à t+400, _a a expiré (t+300) -> _b réinsérable, _a aussi de nouveau.
    assert!(s.check_and_store("_b", t + 400, t + 700));
    assert!(s.check_and_store("_a", t + 400, t + 700));
    // borne dure : cap=2, on insère un 3e non-expiré -> éviction du plus proche de l'expiration, jamais un refus.
    assert!(s.check_and_store("_c", t + 400, t + 800));
}

#[cfg(feature = "saml")]
#[test]
fn saml_cfg_from_json_defaults_and_usable() {
    // défauts fail-closed : want_assertions_signed=true, sign_authn_requests=false, skew=60, require_group_match=true.
    let cfg = SamlCfg::from_json(&json!({
        "idp_sso_url": "https://idp/sso", "idp_entity_id": "https://idp", "sp_entity_id": "https://sp",
        "acs_url": "https://sp/acs", "idp_x509_cert": "PEM"
    }));
    assert!(cfg.want_assertions_signed);
    assert!(!cfg.sign_authn_requests);
    assert_eq!(cfg.allowed_clock_skew_s, 60);
    assert!(cfg.require_group_match);
    assert_eq!(cfg.attr_groups, "groups");
    assert!(cfg.is_usable());
    // skew borné [0..3600].
    let c2 = SamlCfg::from_json(&json!({"idp_sso_url":"x","idp_entity_id":"x","sp_entity_id":"x","acs_url":"x","idp_x509_cert":"x","allowed_clock_skew_s": 999999}));
    assert_eq!(c2.allowed_clock_skew_s, 3600);
    // config incomplète -> non utilisable.
    assert!(!SamlCfg::from_json(&json!({"idp_sso_url":"x"})).is_usable());
}

// ================================ harnais de fixtures signées (round-trip saml-rs) ================================

/// Génère un couple (SAMLResponse base64 signé, request_id) via le round-trip IdP saml-rs : SP émet
/// l'AuthnRequest, l'IdP le reçoit et répond avec une assertion SIGNÉE (clé/cert de test).
#[cfg(feature = "saml")]
fn saml_gen_signed_response() -> (String, String) {
    saml_gen_response_with(saml_rs::RespondSso::post(), false)
}

/// Round-trip IdP saml-rs paramétré : `respond` choisit les options de la réponse (attributs, signature de la
/// Response) ; `unsolicited` = réponse initiée par l'IdP (`initiate_sso`, AUCUN InResponseTo).
#[cfg(feature = "saml")]
fn saml_gen_response_with(respond: saml_rs::RespondSso, unsolicited: bool) -> (String, String) {
    use saml_rs::{
        AcsEndpoint, AssertionSignaturePolicy, AuthnRequest, AuthnRequestSigningPolicy,
        AuthnRequestValidationPolicy, BrowserInput, CertificatePem, Credentials, EntityId, IdpConfig,
        IdpDescriptor, IdpValidationPolicy, MetadataTrustPolicy, NameId, PrivateKeyPem, ReplayPolicy,
        Saml, SamlValidationContext, SpConfig, SpDescriptor, SpValidationPolicy, SsoEndpoint,
        StartSso, Subject,
    };
    use std::time::SystemTime;

    let creds = Credentials {
        signing_key: Some(PrivateKeyPem::new(SAML_TEST_KEY)),
        signing_certificate: Some(CertificatePem::new(SAML_TEST_CERT)),
        ..Default::default()
    };
    // SP : signe son AuthnRequest et exige l'assertion signée, pour que l'IdP qui exige des requêtes signées
    // l'accepte (`strict()` n'existe plus depuis saml-rs 0.7 : on durcit le préréglage recommandé).
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SAML_SP_ENTITY).unwrap())
            .acs_endpoint(AcsEndpoint::post(SAML_ACS).unwrap().mark_default())
            .credentials(creds.clone())
            .validation(SpValidationPolicy {
                assertions: AssertionSignaturePolicy::RequireSigned,
                authn_requests: AuthnRequestSigningPolicy::Sign,
                ..SpValidationPolicy::recommended()
            })
            .build()
            .unwrap(),
    )
    .unwrap();
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(SAML_IDP_ENTITY).unwrap())
            .sso_endpoint(SsoEndpoint::post(SAML_IDP_SSO).unwrap())
            .credentials(creds)
            .validation(IdpValidationPolicy {
                authn_requests: AuthnRequestValidationPolicy::RequireSigned,
                ..IdpValidationPolicy::recommended()
            })
            .build()
            .unwrap(),
    )
    .unwrap();
    let sp_desc = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SAML_SP_ENTITY).unwrap(),
        sp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )
    .unwrap();
    let idp_desc = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SAML_IDP_ENTITY).unwrap(),
        idp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )
    .unwrap();
    let started = sp.start_sso(&idp_desc, StartSso::post()).unwrap();
    let request_id = started.pending.snapshot().id;
    // NameID sans '@' pour rester conforme à idp_name_ok côté handler.
    let subject = Subject::new(NameId::new("alice", None), Vec::new());
    let resp = if unsolicited {
        idp.initiate_sso(&sp_desc, subject, respond).unwrap()
    } else {
        let req_input = BrowserInput::<AuthnRequest>::post(started.outbound.post_form().unwrap().fields().to_vec());
        let received = idp
            .receive_sso(&sp_desc, req_input, SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility))
            .unwrap();
        idp.respond_sso(&sp_desc, &received, subject, respond).unwrap()
    };
    let b64 = resp
        .post_form()
        .unwrap()
        .fields()
        .iter()
        .find(|f| f.name() == "SAMLResponse")
        .unwrap()
        .value()
        .to_string();
    (b64, request_id)
}

#[cfg(feature = "saml")]
fn saml_base_cfg() -> SamlCfg {
    SamlCfg {
        idp_sso_url: SAML_IDP_SSO.into(),
        idp_entity_id: SAML_IDP_ENTITY.into(),
        sp_entity_id: SAML_SP_ENTITY.into(),
        acs_url: SAML_ACS.into(),
        idp_x509_cert: SAML_TEST_CERT.into(),
        attr_username: String::new(),
        attr_groups: "groups".into(),
        want_assertions_signed: true,
        sign_authn_requests: false,
        allowed_clock_skew_s: 60,
        require_group_match: true,
    }
}

/// Décode base64 STANDARD -> XML, applique une mutation, ré-encode.
#[cfg(feature = "saml")]
fn saml_mutate(b64: &str, f: impl FnOnce(String) -> String) -> String {
    let xml = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b64.trim()).unwrap()).unwrap();
    base64::engine::general_purpose::STANDARD.encode(f(xml).as_bytes())
}

// ================================ tests ADVERSAIRES de l'ACS ================================

#[cfg(feature = "saml")]
#[test]
fn saml_acs_valid_assertion_accepted() {
    let (b64, req) = saml_gen_signed_response();
    let mut store = BoundedReplayStore::new(16);
    let r = saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now(), &mut store);
    let (user, _groups) = r.expect("une assertion valide et signée doit être acceptée");
    assert_eq!(user, "alice");
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_unsigned_assertion_rejected() {
    let (b64, req) = saml_gen_signed_response();
    // retire la Signature enveloppée -> l'assertion n'est plus signée -> RequireSigned rejette (#1).
    let stripped = saml_mutate(&b64, |xml| {
        let start = xml.find("<ds:Signature").expect("signature ds: présente");
        let end = xml.find("</ds:Signature>").expect("fin signature") + "</ds:Signature>".len();
        let mut out = xml.clone();
        out.replace_range(start..end, "");
        out
    });
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &stripped, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_tampered_signature_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let tampered = saml_mutate(&b64, |xml| {
        let s = xml.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
        let mut out = xml.clone();
        let ch = out.as_bytes()[s];
        let repl = if ch == b'A' { b'B' } else { b'A' };
        unsafe { out.as_bytes_mut()[s] = repl; }
        out
    });
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &tampered, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_wrong_audience_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut cfg = saml_base_cfg();
    cfg.sp_entity_id = "https://attacker.example.com/metadata".into(); // Audience != sp_entity_id (#5)
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &b64, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_wrong_recipient_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut cfg = saml_base_cfg();
    cfg.acs_url = "https://attacker.example.com/acs".into(); // Recipient/Destination != acs_url (#6)
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &b64, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_wrong_issuer_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut cfg = saml_base_cfg();
    cfg.idp_entity_id = "https://evil-idp.example.com/metadata".into(); // Issuer != idp_entity_id (#9)
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &b64, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_expired_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut store = BoundedReplayStore::new(16);
    // horloge 1h dans le FUTUR -> NotOnOrAfter dépassé (#7).
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now() + 3600, &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_not_yet_valid_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut store = BoundedReplayStore::new(16);
    // horloge 1h dans le PASSÉ -> NotBefore pas atteint (#7).
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now() - 3600, &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_inresponseto_mismatch_rejected() {
    let (b64, _req) = saml_gen_signed_response();
    let mut store = BoundedReplayStore::new(16);
    // request_id attendu != InResponseTo de la réponse (#8a).
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, "_unexpected-request-id", now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_replayed_assertion_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut store = BoundedReplayStore::new(16);
    // 1er passage OK, 2e (MÊME assertion) -> rejeu détecté (#8b).
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now(), &mut store).is_ok());
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_wrong_certificate_rejected() {
    let (b64, req) = saml_gen_signed_response();
    let mut cfg = saml_base_cfg();
    // cert IdP ne correspondant PAS à la clé de signature (#1) : self-signed d'un autre émetteur.
    cfg.idp_x509_cert = SAML_OTHER_CERT.into();
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &b64, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_sha1_algorithm_rejected() {
    // Une réponse annonçant RSA-SHA1 est refusée AVANT toute vérif crypto (#11).
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/></ds:SignedInfo></ds:Signature></samlp:Response>"#
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(xml.as_bytes());
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&saml_base_cfg(), &b64, "_r", now(), &mut store).unwrap_err();
    assert!(e.contains("SHA-1") || e.to_lowercase().contains("faible"), "erreur d'algorithme attendue: {e}");
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_charref_obfuscated_sha1_rejected() {
    // RÉGRESSION PERMANENTE (#11) : une garde par SOUS-CHAÎNES est ÉVADABLE via
    // références de caractères XML. On réécrit la SignatureMethod d'une VRAIE réponse valide en la forme
    // obfusquée `...#rsa-sha&#49;` / `&#x31;` : aucune sous-chaîne `#rsa-sha1` dans le texte brut (l'ancien
    // denylist PASSAIT), mais bergshamra décode `&#49;`/`&#x31;` -> `1` au moment de la vérif -> SHA-1 validé.
    // La garde par ALLOWLIST sur DOM décodé (MÊME parseur que le vérifieur) l'attrape AVANT toute vérif crypto.
    for obf in ["rsa-sha&#49;", "rsa-sha&#x31;"] {
        let (b64, req) = saml_gen_signed_response();
        // Seule la SignatureMethod porte `rsa-sha256` (le digest est `#sha256`) -> réécriture ciblée.
        let evil = saml_mutate(&b64, |xml| xml.replace("rsa-sha256", obf));
        let mut store = BoundedReplayStore::new(16);
        let e = saml_verify_and_extract(&saml_base_cfg(), &evil, &req, now(), &mut store)
            .expect_err("SHA-1 obfusqué par char-ref DOIT être rejeté par la garde #11");
        assert!(
            e.to_lowercase().contains("faible") || e.contains("SHA-1") || e.contains("allowlist"),
            "rejet attendu par la garde d'algorithme (obf={obf}): {e}"
        );
    }
    // NON-RÉGRESSION : une réponse rsa-sha256 LÉGITIME (non mutée) reste ACCEPTÉE (l'allowlist ne faux-rejette
    // pas les algos forts).
    let (b64, req) = saml_gen_signed_response();
    let mut store = BoundedReplayStore::new(16);
    assert!(
        saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now(), &mut store).is_ok(),
        "un algorithme fort (rsa-sha256) ne doit JAMAIS être faux-rejeté par la garde #11"
    );
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_xsw_duplicate_assertion_rejected() {
    let (b64, req) = saml_gen_signed_response();
    // XSW : duplique l'assertion signée (MÊME ID) -> duplicate_saml_id / PotentialWrappingAttack (#2).
    let attacked = saml_mutate(&b64, |xml| {
        let a = xml.find("<saml:Assertion").expect("assertion");
        let end = xml.find("</saml:Assertion>").expect("fin assertion") + "</saml:Assertion>".len();
        let assertion = xml[a..end].to_string();
        xml.replacen("</samlp:Response>", &format!("{assertion}</samlp:Response>"), 1)
    });
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &attacked, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_xsw_second_forged_assertion_rejected() {
    let (b64, req) = saml_gen_signed_response();
    // XSW : injecte une 2e assertion FORGÉE (ID différent, non signée) avant la vraie -> assertions.len()>1
    // -> PotentialWrappingAttack (#2).
    let forged = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_forged-evil" Version="2.0" IssueInstant="2099-01-01T00:00:00Z"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><saml:Subject><saml:NameID>attacker</saml:NameID></saml:Subject></saml:Assertion>"#;
    let attacked = saml_mutate(&b64, |xml| xml.replacen("<saml:Assertion", &format!("{forged}<saml:Assertion"), 1));
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &attacked, &req, now(), &mut store).is_err());
}

#[cfg(feature = "saml")]
#[test]
fn saml_acs_status_not_success_rejected() {
    let (b64, req) = saml_gen_signed_response();
    // StatusCode Success -> Requester (le statut vit sur la Response, hors assertion signée) (#10).
    let attacked = saml_mutate(&b64, |xml| {
        xml.replace("urn:oasis:names:tc:SAML:2.0:status:Success", "urn:oasis:names:tc:SAML:2.0:status:Requester")
    });
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &attacked, &req, now(), &mut store).is_err());
}

// cert self-signé d'un AUTRE émetteur (clé RSA différente, VALIDE) — pour le test « mauvais certificat ».
#[cfg(feature = "saml")]
const SAML_OTHER_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIDCTCCAfGgAwIBAgIUSkHkPVvhe/bBDRG45ixa8r+g9IswDQYJKoZIhvcNAQEL\nBQAwFDESMBAGA1UEAwwJb3RoZXItaWRwMB4XDTI2MDcxNzE2MDI0OFoXDTM2MDcx\nNDE2MDI0OFowFDESMBAGA1UEAwwJb3RoZXItaWRwMIIBIjANBgkqhkiG9w0BAQEF\nAAOCAQ8AMIIBCgKCAQEA5rdA1HQD8sKgoLXkWG3Nkf7my+i5fmZIZo9i9QapoqYx\n0YqEfgn4nWoNI5klI8Bsxx2PbXFb9LO2BO+NLfxb+3j8stiiDzgFaRQyrFp3CMvw\n8GrM+m7TqzrcP00dWeilZPHZB/j7FNe4H3Le5RIV5r1crBSBNiRylVmc8V7oUh9n\nEktB3Y0dV9wUpqmO88kRW7lfAUx6iAbaORYB2vsot0SWCWaxJAPECjsHRhmkBWVL\nCGKBACH6coTMWW4bvcT7MKL+bczr9HXu2Af2BzPddyp1731TpXtVKmcanZa4UIOM\nSZbTwEzQ4kvt3F4PfdbKeO0M/XJiFi2K0ZOKfYjr9wIDAQABo1MwUTAdBgNVHQ4E\nFgQU5mGxat+q1bDaiTL/kOnVxFWfGXQwHwYDVR0jBBgwFoAU5mGxat+q1bDaiTL/\nkOnVxFWfGXQwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAtVcE\nH5uLPxQWOfLN/ApVqhcIyYmfhSGrcrYEBj5o8oOASy1NFsFJMG2P6KxfMH96+XHe\nXQHZCRGZ1E6qMzevhKaGJQKkc6jPAEjCiJcdT4HyxhGIjt/+Cj+GHEmoZ8uOdhAz\nCK8h89f2Ebk88YIuzQJSsN9wN6rGIMqj428xnM1IZ8K1neE/IdxF2Xt+yNdlVmMO\nId8MKVR2a9xB8xpWvf3Cfz/28bWkntx4zViKg7E9S5Xxwe44TTri7vU33FxudMeN\n0N33qVT/K6KUr2wb4qsz80t63nS3wPlBUkwFafUHBv7JQlvEaUh7B2VGQtkG2n4O\nhK0oCxMy/kKMe28ztQ==\n-----END CERTIFICATE-----\n";

// ================================ P10.34-y : passage à saml-rs 0.8 (témoins `dsm_`) ================================
//
// `samlify`/`saml-rs` 0.3 ont été retirées de crates.io le 2026-12-15 (toutes les versions < 0.8.0), le jour où
// l'amont a publié dix avis corrigés en 0.8.1. Ces témoins rejouent, sur le chemin employé par plume (SP,
// réponse en HTTP-POST, demande en HTTP-Redirect, sans chiffrement, sans déconnexion, sans métadonnée
// distante), les entrées hostiles qui touchent ce chemin. Les fixtures sont SIGNÉES par la caisse elle-même
// (round-trip IdP, ou `construct_saml_signature` pour re-signer un XML modifié) : aucune vérification maison.

/// Décode la SAMLResponse base64 en XML.
#[cfg(feature = "saml")]
fn dsm_saml_xml(b64: &str) -> String {
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b64.trim()).unwrap()).unwrap()
}

/// Retire toutes les signatures enveloppées puis RE-SIGNE avec la clé de test : `message` = la Response
/// entière, sinon l'assertion seule. Sert à construire une réponse signée dont le contenu a été modifié.
#[cfg(feature = "saml")]
fn dsm_saml_resigner(xml: &str, message: bool) -> String {
    dsm_saml_resigner_avec(xml, message, &[])
}

/// Comme `dsm_saml_resigner`, avec une liste de transformations de référence imposée (vide = celle de la caisse).
#[cfg(feature = "saml")]
fn dsm_saml_resigner_avec(xml: &str, message: bool, transforms: &[String]) -> String {
    use saml_rs::constants::signature_algorithm::RSA_SHA256;
    use saml_rs::crypto::{construct_saml_signature, keys::load_private_key};
    let mut reste = xml;
    let mut nu = String::new();
    while let Some(a) = reste.find("<ds:Signature") {
        nu.push_str(&reste[..a]);
        let apres = &reste[a..];
        let b = apres.find("</ds:Signature>").expect("signature terminée");
        reste = &apres[b + "</ds:Signature>".len()..];
    }
    nu.push_str(reste);
    let cle = load_private_key(SAML_TEST_KEY, None).unwrap();
    let signe = construct_saml_signature(&nu, message, &cle, SAML_TEST_CERT, RSA_SHA256, transforms, None).unwrap();
    base64::engine::general_purpose::STANDARD.encode(signe.as_bytes())
}

/// Réponse signée portant trois attributs : `uid` (identité), `autre` (placé AVANT `groups`) et `groups`.
#[cfg(feature = "saml")]
fn dsm_saml_reponse_avec_attributs(respond: saml_rs::RespondSso) -> (String, String) {
    use saml_rs::{Attribute, AttributeValue, Attributes};
    let attrs = Attributes::new(vec![
        Attribute::new("uid", None, vec![AttributeValue::new("alice")]),
        Attribute::new("autre", None, vec![AttributeValue::new("plume-admins")]),
        Attribute::new("groups", None, vec![AttributeValue::new("plume-viewers")]),
    ]);
    saml_gen_response_with(respond.attributes(attrs), false)
}

#[cfg(feature = "saml")]
fn dsm_saml_cfg_attributs() -> SamlCfg {
    let mut cfg = saml_base_cfg();
    cfg.attr_username = "uid".into();
    cfg.attr_groups = "groups".into();
    cfg
}

// E4 — mode initié par l'IdP désactivé : une réponse SANS InResponseTo (produite par `initiate_sso`, signée
// et valide en tout le reste) est refusée, que le request_id attendu soit réel ou vide ; un InResponseTo VIDE
// posé sur une réponse sollicitée est refusé aussi.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_reponse_sans_inresponseto_refusee() {
    let (b64, _req) = saml_gen_response_with(saml_rs::RespondSso::post(), true);
    assert!(!dsm_saml_xml(&b64).contains("InResponseTo"), "la fixture initiée par l'IdP ne porte aucun InResponseTo");
    let mut store = BoundedReplayStore::new(16);
    assert!(
        saml_verify_and_extract(&saml_base_cfg(), &b64, "_une-requete-attendue", now(), &mut store).is_err(),
        "réponse sans InResponseTo acceptée alors qu'une requête est attendue"
    );
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&saml_base_cfg(), &b64, "", now(), &mut store)
        .expect_err("réponse sans InResponseTo acceptée avec un request_id attendu vide (IdP-initié rouvert)");
    assert!(e.contains("InResponseTo"), "refus attendu au titre de la corrélation : {e}");
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, "   ", now(), &mut store).is_err());
    // InResponseTo VIDE sur la Response (hors assertion signée) d'une réponse sollicitée.
    let (b64, req) = saml_gen_signed_response();
    let vide = saml_mutate(&b64, |xml| {
        let a = xml.find("InResponseTo=\"").expect("InResponseTo présent") + "InResponseTo=\"".len();
        let b = a + xml[a..].find('"').unwrap();
        let mut out = xml.clone();
        out.replace_range(a..b, "");
        out
    });
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &vide, &req, now(), &mut store).is_err());
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &vide, "", now(), &mut store).is_err());
}

// E5 — assertion correctement signée MAIS signature de message (Response) qui ne vérifie pas : refusée.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_signature_de_message_invalide_refusee() {
    let (b64, req) = saml_gen_response_with(saml_rs::RespondSso::post().sign_response(), false);
    let xml = dsm_saml_xml(&b64);
    assert_eq!(xml.matches("<ds:SignatureValue>").count(), 2, "Response ET assertion signées");
    let sig_reponse = xml.find("<ds:Signature").unwrap();
    assert!(sig_reponse < xml.find("<saml:Assertion").unwrap(), "la 1re signature est celle de la Response");
    // Témoin positif : la même réponse, intacte, est acceptée.
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, now(), &mut store).is_ok(), "réponse doublement signée intacte refusée");
    // Altère la SignatureValue de la Response seule (la 1re) ; celle de l'assertion reste valide.
    let altere = saml_mutate(&b64, |xml| {
        let s = xml.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
        let mut out = xml.clone();
        let repl = if out.as_bytes()[s] == b'A' { "B" } else { "A" };
        out.replace_range(s..s + 1, repl);
        out
    });
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&saml_base_cfg(), &altere, &req, now(), &mut store)
        .expect_err("signature de message invalide ignorée parce que l'assertion est signée");
    assert!(e.starts_with("assertion SAML rejetée"), "refus venu de la vérification de signature, pas d'une garde amont : {e}");
    // La signature de Response DÉPLACÉE en dernier enfant de la Response, après l'assertion signée. Intacte,
    // elle vérifie toujours (enveloped, référence par ID) : la réponse est acceptée, la position seule ne
    // fait pas refuser. Altérée, elle ne vérifie plus : refusée, même si elle n'est plus la première
    // signature rencontrée et que celle de l'assertion vérifie (un profil qui s'arrête à la première
    // signature valide l'accepterait).
    let deplacee = |alterer: bool| {
        saml_mutate(&b64, |xml| {
            let a = xml.find("<ds:Signature ").or_else(|| xml.find("<ds:Signature>")).expect("signature de Response");
            assert!(a < xml.find("<saml:Assertion").unwrap(), "la 1re signature est celle de la Response");
            let b = a + xml[a..].find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
            let mut sig = xml[a..b].to_string();
            if alterer {
                let s = sig.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
                let repl = if sig.as_bytes()[s] == b'A' { "B" } else { "A" };
                sig.replace_range(s..s + 1, repl);
            }
            let mut out = xml.clone();
            out.replace_range(a..b, "");
            let fin = out.rfind("</samlp:Response>").expect("fin de la Response");
            assert!(fin > out.find("</saml:Assertion>").unwrap(), "la signature est posée après l'assertion");
            out.insert_str(fin, &sig);
            out
        })
    };
    let mut store = BoundedReplayStore::new(16);
    assert_eq!(
        saml_verify_and_extract(&saml_base_cfg(), &deplacee(false), &req, now(), &mut store),
        Ok(("alice".to_string(), Vec::new())),
        "témoin positif : signature de Response intacte déplacée après l'assertion"
    );
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&saml_base_cfg(), &deplacee(true), &req, now(), &mut store)
        .expect_err("signature de message invalide, placée après l'assertion signée, ignorée");
    assert!(e.starts_with("assertion SAML rejetée"), "refus venu de la vérification de signature : {e}");
    // Cas symétrique, sous `want_assertions_signed=false` : Response valide, signature d'assertion altérée
    // (la 2e) -> refusée aussi : aucune signature présente qui ne vérifie pas n'est ignorée.
    let (b64, req) = saml_gen_response_with(saml_rs::RespondSso::post().sign_response(), false);
    let altere_assertion = saml_mutate(&b64, |xml| {
        let premiere = xml.find("<ds:SignatureValue>").unwrap() + 1;
        let s = premiere + xml[premiere..].find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
        assert!(xml.as_bytes()[s].is_ascii_alphanumeric() || b"+/".contains(&xml.as_bytes()[s]), "1er caractère base64 de la valeur");
        let mut out = xml.clone();
        let repl = if out.as_bytes()[s] == b'A' { "B" } else { "A" };
        out.replace_range(s..s + 1, repl);
        out
    });
    let mut cfg = saml_base_cfg();
    cfg.want_assertions_signed = false;
    // Témoin positif : sous want=false, la même réponse intacte est acceptée.
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &b64, &req, now(), &mut store).is_ok(), "want=false : réponse doublement signée intacte refusée");
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&cfg, &altere_assertion, &req, now(), &mut store)
        .expect_err("signature d'assertion invalide ignorée parce que la Response est signée");
    assert!(e.starts_with("assertion SAML rejetée"), "refus venu de la vérification de signature, pas de la garde #11 : {e}");
}

// E6 — déclaration d'espace de noms ajoutée HORS du contenu signé (la canonisation exclusive ne la couvre
// pas) : `xmlns:Name="groups"` placée avant `Name="autre"` ferait lire `autre` (porteur de plume-admins) comme
// `groups` à un lecteur qui confond déclaration et attribut ; `xmlns:NotOnOrAfter` placée avant la vraie
// borne prolongerait la validité. Refusée, ou lue EXACTEMENT comme l'original — jamais une autre identité ni
// d'autres groupes.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_declaration_d_espace_de_noms_hors_signature() {
    let (b64, req) = dsm_saml_reponse_avec_attributs(saml_rs::RespondSso::post());
    let cfg = dsm_saml_cfg_attributs();
    let mut store = BoundedReplayStore::new(16);
    let original = saml_verify_and_extract(&cfg, &b64, &req, now(), &mut store).expect("réponse d'origine acceptée");
    assert_eq!(original, ("alice".to_string(), vec!["plume-viewers".to_string()]));
    // (a) nom d'attribut.
    let attaque = saml_mutate(&b64, |xml| {
        assert!(xml.contains(" Name=\"autre\""), "attribut `autre` présent");
        xml.replacen(" Name=\"autre\"", " xmlns:Name=\"groups\" Name=\"autre\"", 1)
    });
    let mut store = BoundedReplayStore::new(16);
    match saml_verify_and_extract(&cfg, &attaque, &req, now(), &mut store) {
        Err(_) => {}
        Ok(lu) => assert_eq!(lu, original, "déclaration xmlns hors signature : identité ou groupes lus autrement"),
    }
    // (b) condition de validité : la vraie borne est dépassée (+1 h), une borne injectée la repousserait.
    let attaque_t = saml_mutate(&b64, |xml| {
        let n = xml.matches(" NotOnOrAfter=\"").count();
        assert!(n >= 2, "Conditions et SubjectConfirmationData portent NotOnOrAfter");
        xml.replace(" NotOnOrAfter=\"", " xmlns:NotOnOrAfter=\"2099-01-01T00:00:00Z\" NotOnOrAfter=\"")
    });
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &b64, &req, now() + 3600, &mut store).is_err(), "l'original est expiré à +1 h");
    let mut store = BoundedReplayStore::new(16);
    assert!(
        saml_verify_and_extract(&cfg, &attaque_t, &req, now() + 3600, &mut store).is_err(),
        "déclaration xmlns hors signature : validité prolongée"
    );
}

// GHSA-fq76-5c6m-vcf5 — valeur d'attribut structurée ou nulle : son texte direct (`as_str`) ne l'identifie
// pas. Une valeur d'identité qui porte un élément (ici un NameID d'un AUTRE compte à côté du texte `alice`) ou
// `xsi:nil` est REFUSÉE ; une valeur de groupe structurée n'est jamais lue comme groupe.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_valeur_d_attribut_non_textuelle_refusee() {
    let cfg = dsm_saml_cfg_attributs();
    let xsi = "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"";
    let remplace_valeur = |xml: &str, attr: &str, nouvelle: &str| -> String {
        let a = xml.find(&format!(" Name=\"{attr}\"")).expect("attribut présent");
        let v = a + xml[a..].find("AttributeValue").unwrap();
        let debut = xml[..v].rfind('<').unwrap();
        let fin = v + xml[v..].find("</").unwrap();
        let fin = fin + xml[fin..].find('>').unwrap() + 1;
        let mut out = xml.to_string();
        out.replace_range(debut..fin, nouvelle);
        out
    };
    // Identité structurée : texte direct `alice` + NameID de bob.
    let (b64, req) = dsm_saml_reponse_avec_attributs(saml_rs::RespondSso::post());
    let structuree = dsm_saml_resigner(
        &remplace_valeur(&dsm_saml_xml(&b64), "uid", "<saml:AttributeValue>alice<saml:NameID>bob</saml:NameID></saml:AttributeValue>"),
        false,
    );
    let mut store = BoundedReplayStore::new(16);
    assert!(
        saml_verify_and_extract(&cfg, &structuree, &req, now(), &mut store).is_err(),
        "valeur d'identité structurée lue par son seul texte direct"
    );
    // Identité nulle (`xsi:nil`) portant un texte.
    let (b64, req) = dsm_saml_reponse_avec_attributs(saml_rs::RespondSso::post());
    let nulle = dsm_saml_resigner(
        &remplace_valeur(&dsm_saml_xml(&b64), "uid", &format!("<saml:AttributeValue {xsi} xsi:nil=\"true\">alice</saml:AttributeValue>")),
        false,
    );
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &nulle, &req, now(), &mut store).is_err(), "valeur d'identité nulle acceptée");
    // Groupe structuré : texte direct `plume-admins` + élément -> jamais lu comme groupe.
    let (b64, req) = dsm_saml_reponse_avec_attributs(saml_rs::RespondSso::post());
    let groupe = dsm_saml_resigner(
        &remplace_valeur(&dsm_saml_xml(&b64), "groups", "<saml:AttributeValue>plume-admins<saml:NameID>x</saml:NameID></saml:AttributeValue>"),
        false,
    );
    let mut store = BoundedReplayStore::new(16);
    let (user, groups) = saml_verify_and_extract(&cfg, &groupe, &req, now(), &mut store).expect("re-signée, valide");
    assert_eq!(user, "alice");
    assert!(groups.is_empty(), "valeur de groupe structurée lue comme groupe : {groups:?}");
    // Témoin positif du re-signeur : sans modification de contenu, la réponse re-signée est acceptée.
    let (b64, req) = dsm_saml_reponse_avec_attributs(saml_rs::RespondSso::post());
    let resignee = dsm_saml_resigner(&dsm_saml_xml(&b64), false);
    let mut store = BoundedReplayStore::new(16);
    assert_eq!(
        saml_verify_and_extract(&cfg, &resignee, &req, now(), &mut store).unwrap(),
        ("alice".to_string(), vec!["plume-viewers".to_string()])
    );
}

// E8 — `want_assertions_signed=false` garde son sens : assertion NON signée admise (Response signée), avec un
// avertissement à chaque usage ; `want_assertions_signed=true` (défaut) la refuse.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_assertion_non_signee_admise_seulement_si_want_false() {
    let (b64, req) = saml_gen_signed_response();
    let seule_reponse = dsm_saml_resigner(&dsm_saml_xml(&b64), true);
    let xml = dsm_saml_xml(&seule_reponse);
    assert_eq!(xml.matches("<ds:Signature ").count() + xml.matches("<ds:Signature>").count(), 1, "une seule signature");
    assert!(xml.find("<ds:Signature").unwrap() < xml.find("<saml:Assertion").unwrap(), "signature portée par la Response");
    let mut cfg = saml_base_cfg();
    assert!(SamlCfg::from_json(&json!({})).want_assertions_signed, "défaut : assertion signée exigée");
    assert!(saml_avertissement_assertion_non_signee(&cfg).is_none());
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &seule_reponse, &req, now(), &mut store).is_err(), "want=true : assertion non signée refusée");
    cfg.want_assertions_signed = false;
    let avert = saml_avertissement_assertion_non_signee(&cfg).expect("avertissement à chaque usage de want=false");
    assert!(avert.contains("want_assertions_signed=false") && avert.contains(SAML_SP_ENTITY));
    let mut store = BoundedReplayStore::new(16);
    let (user, _) = saml_verify_and_extract(&cfg, &seule_reponse, &req, now(), &mut store)
        .expect("want=false : assertion non signée sous Response signée admise");
    assert_eq!(user, "alice");
}

// E8 — l'avertissement `want_assertions_signed=false` est ÉCRIT sur la sortie d'erreur à CHAQUE usage, pas
// seulement calculé. Le harnais de `cargo test` capture `eprintln!` hors du descripteur 2 : le test se relance
// donc en enfant avec `--nocapture` et compte, dans la sortie d'erreur réelle de l'enfant, les lignes égales à
// l'avertissement. L'enfant joue want=false, want=true, want=false : deux lignes exactement.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_avertissement_ecrit_a_chaque_usage() {
    const ENFANT: &str = "PLUME_TEST_DSM_SAML_AVERTISSEMENT_ENFANT";
    const FIN: &str = "DSM-SAML-AVERTISSEMENT-FIN:";
    let mut cfg_faible = saml_base_cfg();
    cfg_faible.want_assertions_signed = false;
    let avert = saml_avertissement_assertion_non_signee(&cfg_faible).expect("avertissement de want=false");
    if std::env::var(ENFANT).as_deref() == Ok("1") {
        let (b64, req) = saml_gen_signed_response();
        let seule_reponse = dsm_saml_resigner(&dsm_saml_xml(&b64), true);
        let mut issues = Vec::new();
        for want in [false, true, false] {
            let mut cfg = saml_base_cfg();
            cfg.want_assertions_signed = want;
            let mut store = BoundedReplayStore::new(16);
            issues.push(saml_verify_and_extract(&cfg, &seule_reponse, &req, now(), &mut store).is_ok());
        }
        println!("{FIN}{issues:?}");
        return;
    }
    let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
        .args(["--exact", "--nocapture", "--test-threads=1", "tests::dsm_saml_avertissement_ecrit_a_chaque_usage"])
        .env(ENFANT, "1")
        .output()
        .expect("ré-exécution du binaire de test");
    let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
    assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
    let issues = stdout.split_once(FIN).unwrap_or_else(|| panic!("contrôle : l'enfant a joué le test visé : {stdout}")).1;
    assert_eq!(
        issues.lines().next(),
        Some("[true, false, true]"),
        "contrôle : want=false admet l'assertion non signée, want=true la refuse"
    );
    let lignes = stderr.lines().filter(|l| *l == avert).count();
    assert_eq!(lignes, 2, "avertissement écrit une fois par usage de want=false, jamais sous want=true : {stderr}");
}

// E8 — demande d'authentification (Redirect, SAMLRequest + RelayState signé), signature sortante selon
// `sign_authn_requests`, et métadonnées SP (entityID + ACS).
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_demande_d_authentification_et_metadonnees_produites() {
    let secret = b"dsm-session-secret";
    let cfg = saml_base_cfg();
    let (url, blob) = saml_build_authn_redirect(&cfg, "idp1", "", secret).expect("redirection produite");
    assert!(url.starts_with(SAML_IDP_SSO), "redirection vers l'IdP : {url}");
    assert!(url.contains("SAMLRequest="), "SAMLRequest porté : {url}");
    assert!(url.contains("RelayState="));
    assert!(!url.contains("Signature="), "sign_authn_requests=false : demande non signée");
    let (fournisseur, request_id) = saml_relaystate_verify(secret, &blob).expect("RelayState signé");
    assert_eq!(fournisseur, "idp1");
    assert!(!request_id.is_empty());
    // sign_authn_requests=true : signée avec le secret SP (clé + cert PEM) ; sans secret -> refus.
    let mut signe = saml_base_cfg();
    signe.sign_authn_requests = true;
    assert!(saml_build_authn_redirect(&signe, "idp1", "", secret).is_err(), "signature demandée sans secret");
    assert!(saml_build_authn_redirect(&signe, "idp1", SAML_TEST_CERT, secret).is_err(), "secret sans clé privée");
    let bundle = format!("{SAML_TEST_KEY}{SAML_TEST_CERT}");
    let (url_s, _) = saml_build_authn_redirect(&signe, "idp1", &bundle, secret).expect("demande signée produite");
    assert!(url_s.contains("SAMLRequest=") && url_s.contains("SigAlg=") && url_s.contains("Signature="), "demande signée : {url_s}");
    // Métadonnées SP.
    let meta = saml_sp_metadata_xml(&cfg).expect("métadonnées produites");
    assert!(meta.contains(&format!("entityID=\"{SAML_SP_ENTITY}\"")), "entityID : {meta}");
    assert!(meta.contains(SAML_ACS), "URL de l'ACS : {meta}");
    assert!(meta.contains("WantAssertionsSigned=\"true\""), "assertion signée annoncée : {meta}");
}

/// Insère `contenu` dans un `<samlp:Extensions>` placé juste après l'Issuer de la Response (hors assertion).
#[cfg(feature = "saml")]
fn dsm_saml_avec_extensions(b64: &str, contenu: &str) -> String {
    saml_mutate(b64, |xml| {
        let a = xml.find("</saml:Issuer>").expect("Issuer de la Response") + "</saml:Issuer>".len();
        let mut out = xml.clone();
        out.insert_str(a, &format!("<samlp:Extensions>{contenu}</samlp:Extensions>"));
        out
    })
}

// GHSA-4gqj-fgvc-cgf4 — plus de 16 signatures dans un message : refusé AVANT toute vérification (borne de
// travail). Les 17 copies de la signature d'assertion portent des algorithmes forts : la garde #11 les laisse
// passer, c'est la caisse qui refuse.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_trop_de_signatures_refusee() {
    let (b64, req) = saml_gen_signed_response();
    let xml = dsm_saml_xml(&b64);
    let a = xml.find("<ds:Signature").unwrap();
    let b = xml.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let sig = xml[a..b].to_string();
    let attaque = dsm_saml_avec_extensions(&b64, &sig.repeat(17));
    assert!(saml_reject_weak_sig_alg(&dsm_saml_xml(&attaque)), "algorithmes forts : la garde #11 n'est pas ce qui refuse");
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&saml_base_cfg(), &attaque, &req, now(), &mut store)
        .expect_err("18 signatures acceptées");
    assert!(e.contains("ERR_XML_LIMIT_EXCEEDED"), "refus attendu par la borne de signatures : {e}");
}

// GHSA-ppw3-jjrh-9wwr — déclarations d'espace de noms répétées le long d'un chemin d'ancêtres (20 × 1 000
// octets, chacune sous la borne par valeur) : le parseur de la caisse — celui de la garde #11 ET du
// vérifieur — refuse au-delà de 16 Kio cumulés, avant toute signature.
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_declarations_d_espace_de_noms_demesurees_refusees() {
    let (b64, req) = saml_gen_signed_response();
    let long = "a".repeat(1000);
    let mut imbrique = String::new();
    for k in 0..20 {
        imbrique.push_str(&format!("<n xmlns:p{k}=\"urn:{long}\">"));
    }
    imbrique.push_str(&"</n>".repeat(20));
    let attaque = dsm_saml_avec_extensions(&b64, &imbrique);
    let e = saml_rs::xml::dom::parse_roots(&dsm_saml_xml(&attaque)).expect_err("déclarations cumulées non bornées");
    assert!(e.to_string().contains("ERR_XML_LIMIT_EXCEEDED"), "borne cumulée attendue : {e}");
    let mut store = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&saml_base_cfg(), &attaque, &req, now(), &mut store).is_err());
}

// GHSA-g3hm-pg9m-m86q — une référence signée dont les transformations sortent du profil (ici deux
// canonisations après enveloped-signature), signée VALABLEMENT par la clé de l'IdP : refusée avant la
// vérification (seuls enveloped-signature puis au plus UNE canonisation sont admis).
#[cfg(feature = "saml")]
#[test]
fn dsm_saml_transformations_hors_profil_refusees() {
    let (b64, req) = saml_gen_signed_response();
    let transforms = [
        "http://www.w3.org/2000/09/xmldsig#enveloped-signature".to_string(),
        "http://www.w3.org/2001/10/xml-exc-c14n#".to_string(),
        "http://www.w3.org/2001/10/xml-exc-c14n#".to_string(),
    ];
    let attaque = dsm_saml_resigner_avec(&dsm_saml_xml(&b64), false, &transforms);
    assert_eq!(dsm_saml_xml(&attaque).matches("<ds:Transform ").count(), 3, "enveloped + deux canonisations dans la référence");
    let mut store = BoundedReplayStore::new(16);
    let e = saml_verify_and_extract(&saml_base_cfg(), &attaque, &req, now(), &mut store)
        .expect_err("transformations hors profil acceptées");
    assert!(!e.contains("allowlist"), "refus attendu de la caisse, pas de la garde #11 : {e}");
}

// GHSA-jr6q-7w73-wf82 — le vérifieur de signature et la lecture des valeurs doivent normaliser les blancs de
// la même façon. Le parseur XML ramène CRLF et CR à LF dans un texte, une section CDATA à son texte, et une
// tabulation ou un LF à une espace dans la valeur d'un attribut XML : une réponse signée dont le texte brut est
// réécrit APRÈS la signature sous l'une de ces formes garde une signature valable. Un lecteur qui ne normalise
// pas comme le vérifieur lit alors une autre identité ou d'autres groupes que ceux que l'IdP a signés.

/// Un cas du témoin GHSA-jr6q : une réponse (base64) lue soit sous les noms d'attribut `uid`/`groups`, soit
/// sous les noms à espace `nom x`/`grp x`.
#[cfg(feature = "saml")]
struct DsmJr6qCas {
    nom: String,
    noms_a_espace: bool,
    b64: String,
}

#[cfg(feature = "saml")]
fn dsm_saml_jr6q_cfg(noms_a_espace: bool) -> SamlCfg {
    let mut cfg = saml_base_cfg();
    let (identite, groupes) = if noms_a_espace { ("nom x", "grp x") } else { ("uid", "groups") };
    cfg.attr_username = identite.into();
    cfg.attr_groups = groupes.into();
    cfg
}

/// Ce que l'IdP a signé : l'identité et les groupes de la réponse d'origine.
#[cfg(feature = "saml")]
fn dsm_saml_jr6q_attendu(noms_a_espace: bool) -> (String, Vec<String>) {
    if noms_a_espace {
        ("carol".to_string(), vec!["plume-admins".to_string()])
    } else {
        ("ali\nce".to_string(), vec!["plume\nviewers".to_string()])
    }
}

/// Réponse signée par le round-trip IdP (un LF dans l'identité `uid` et dans le groupe `groups`, deux attributs
/// aux noms à espace), puis ses réécritures APRÈS signature. Rend les cas (les deux lectures de l'original en
/// tête) et le request_id. Chaque réécriture est contrôlée : texte d'origine présent une fois en clair, texte
/// brut changé, et marque attendue (CR, CDATA, tabulation, LF dans un nom) ajoutée.
#[cfg(feature = "saml")]
fn dsm_saml_jr6q_cas() -> (Vec<DsmJr6qCas>, String) {
    use saml_rs::{Attribute, AttributeValue, Attributes};
    let attrs = Attributes::new(vec![
        Attribute::new("uid", None, vec![AttributeValue::new("ali\nce")]),
        Attribute::new("groups", None, vec![AttributeValue::new("plume\nviewers")]),
        Attribute::new("nom x", None, vec![AttributeValue::new("carol")]),
        Attribute::new("grp x", None, vec![AttributeValue::new("plume-admins")]),
    ]);
    let (b64, req) = saml_gen_response_with(saml_rs::RespondSso::post().attributes(attrs), false);
    let xml = dsm_saml_xml(&b64);
    let mut cas = vec![
        DsmJr6qCas { nom: "original".into(), noms_a_espace: false, b64: b64.clone() },
        DsmJr6qCas { nom: "original, noms à espace".into(), noms_a_espace: true, b64 },
    ];
    // (nom du cas, texte d'origine, réécriture, marques ajoutées, noms à espace)
    let mut reecritures: Vec<(String, String, String, Vec<&str>, bool)> = Vec::new();
    for (porteur, avant, apres) in [("identité", "ali", "ce"), ("groupe", "plume", "viewers")] {
        let origine = format!("{avant}\n{apres}");
        for (forme, reecrit, marques) in [
            ("LF -> CRLF", format!("{avant}\r\n{apres}"), vec!["\r\n"]),
            ("LF -> CR", format!("{avant}\r{apres}"), vec!["\r"]),
            ("CDATA CRLF", format!("<![CDATA[{avant}\r\n{apres}]]>"), vec!["<![CDATA[", "\r\n"]),
            ("CDATA CR", format!("<![CDATA[{avant}\r{apres}]]>"), vec!["<![CDATA[", "\r"]),
        ] {
            reecritures.push((format!("{porteur}, {forme}"), origine.clone(), reecrit, marques, false));
        }
    }
    for (porteur, nom) in [("identité", "nom"), ("groupe", "grp")] {
        let origine = format!(" Name=\"{nom} x\"");
        reecritures.push((format!("{porteur}, nom d'attribut espace -> tabulation"), origine.clone(), format!(" Name=\"{nom}\tx\""), vec!["\t"], true));
        reecritures.push((format!("{porteur}, nom d'attribut espace -> LF"), origine, format!(" Name=\"{nom}\nx\""), vec!["\n"], true));
    }
    for (nom, origine, reecrit, marques, noms_a_espace) in reecritures {
        assert_eq!(xml.matches(&origine).count(), 1, "contrôle ({nom}) : {origine:?} figure une fois, en clair, dans la réponse signée");
        let attaque = xml.replacen(&origine, &reecrit, 1);
        assert_ne!(attaque, xml, "contrôle ({nom}) : la réécriture change le texte brut");
        for marque in marques {
            assert!(
                attaque.matches(marque).count() > xml.matches(marque).count(),
                "contrôle ({nom}) : la réécriture ajoute {marque:?} au texte brut"
            );
        }
        cas.push(DsmJr6qCas { nom, noms_a_espace, b64: base64::engine::general_purpose::STANDARD.encode(attaque.as_bytes()) });
    }
    (cas, req)
}

/// Joue chaque cas par `saml_verify_and_extract` et rend les écarts : refus, CR ou tabulation lus, ou valeurs
/// différentes de celles que l'IdP a signées.
#[cfg(feature = "saml")]
fn dsm_saml_jr6q_ecarts(cas: &[DsmJr6qCas], req: &str, t: i64) -> Vec<String> {
    let mut ecarts = Vec::new();
    for c in cas {
        let attendu = dsm_saml_jr6q_attendu(c.noms_a_espace);
        let mut store = BoundedReplayStore::new(16);
        match saml_verify_and_extract(&dsm_saml_jr6q_cfg(c.noms_a_espace), &c.b64, req, t, &mut store) {
            Err(e) => ecarts.push(format!("{} : refusée ({e})", c.nom)),
            Ok(lu) if std::iter::once(&lu.0).chain(&lu.1).any(|v| v.contains(['\r', '\t'])) => {
                ecarts.push(format!("{} : CR ou tabulation lus : {lu:?}", c.nom))
            }
            Ok(lu) if lu != attendu => ecarts.push(format!("{} : lu {lu:?}, signé {attendu:?}", c.nom)),
            Ok(_) => {}
        }
    }
    ecarts
}

#[cfg(feature = "saml")]
#[test]
fn dsm_saml_blancs_reecrits_apres_signature_lus_comme_l_original() {
    let (cas, req) = dsm_saml_jr6q_cas();
    assert_eq!(cas.len(), 14, "deux lectures de l'original, huit réécritures de texte, quatre de nom d'attribut");
    let (originaux, reecrits) = cas.split_at(2);
    let t = now();
    let ecarts = dsm_saml_jr6q_ecarts(originaux, &req, t);
    assert!(ecarts.is_empty(), "contrôle : la réponse d'origine est lue telle que signée :\n{}", ecarts.join("\n"));
    let ecarts = dsm_saml_jr6q_ecarts(reecrits, &req, t);
    assert!(
        ecarts.is_empty(),
        "GHSA-jr6q : blancs réécrits après signature, lus autrement que l'original :\n{}",
        ecarts.join("\n")
    );
}

// E2 — sans la feature `saml`, les trois points d'entrée rendent toujours « non compilé ».
#[cfg(not(feature = "saml"))]
#[test]
fn dsm_saml_sans_feature_non_compile() {
    let cfg = SamlCfg::default();
    let mut store = BoundedReplayStore::new(4);
    let e1 = saml_verify_and_extract(&cfg, "", "_r", now(), &mut store).unwrap_err();
    let e2 = saml_build_authn_redirect(&cfg, "p", "", b"s").unwrap_err();
    let e3 = saml_sp_metadata_xml(&cfg).unwrap_err();
    for e in [e1, e2, e3] {
        assert!(e.contains("non compilé"), "{e}");
    }
}

// P10.34-y — cache de rejeu transactionnel par connexion (saml-rs 0.8.4) : témoins `dse_`, fichier dédié.
include!("saml_rejeu_par_connexion.rs");
