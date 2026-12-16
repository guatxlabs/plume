// P10.34-y — saml-rs 0.8.4 (GHSA-4pv5-x2qj-rcrc) : le cache de rejeu de plume mémorise les clés d'une connexion
// (identifiant de réponse + identifiants d'assertion) EN UNE FOIS. Une connexion refusée ne laisse aucune clé,
// n'évince aucune entrée et ne purge rien ; une connexion neuve fait place à toutes ses clés ou n'entre pas.
//
// Inclus depuis `saml.rs` (lui-même inclus dans le module `tests`). Les témoins du cache seul sont compilés dans
// les DEUX builds (le cache existe sans la feature) ; ceux qui passent par `saml_verify_and_extract` sont gated
// `#[cfg(feature = "saml")]` et rejouent des réponses signées par la caisse (fixtures de `saml.rs`).

/// Cache borné pré-rempli : une entrée déjà expirée à `t + 20` (`_expiree`) et une vivante (`_vivante`).
fn dse_saml_cache_pre_rempli(cap: usize, t: i64) -> BoundedReplayStore {
    let mut s = BoundedReplayStore::new(cap);
    assert!(s.check_and_store_sso(&[("_expiree".to_string(), t + 10)], t));
    assert!(s.check_and_store_sso(&[("_vivante".to_string(), t + 900)], t));
    s
}

fn dse_saml_cles(ids: &[&str], exp: i64) -> Vec<(String, i64)> {
    ids.iter().map(|i| (i.to_string(), exp)).collect()
}

// E2 — une seule clé déjà vue : connexion refusée, cache EXACTEMENT comme avant (la clé neuve placée devant
// n'est pas écrite, l'entrée expirée n'est pas purgée, rien n'est évincé).
#[test]
fn dse_saml_rejeu_lot_avec_une_cle_deja_vue_laisse_le_cache_intact() {
    let t = 1000i64;
    let mut s = dse_saml_cache_pre_rempli(4, t);
    let avant = s.instantane();
    assert_eq!(avant.len(), 2);
    for lot in [&["_neuve", "_vivante"][..], &["_vivante", "_neuve"][..], &["_neuve", "_autre", "_vivante"][..]] {
        assert!(!s.check_and_store_sso(&dse_saml_cles(lot, t + 900), t + 20), "lot {lot:?} accepté alors qu'une clé est déjà vue");
        assert_eq!(s.instantane(), avant, "lot {lot:?} refusé mais le cache a bougé");
    }
    // Cache plein de clés vivantes : le refus n'évince rien non plus.
    let mut plein = BoundedReplayStore::new(2);
    assert!(plein.check_and_store_sso(&dse_saml_cles(&["_a", "_b"], t + 900), t));
    let avant = plein.instantane();
    assert!(!plein.check_and_store_sso(&dse_saml_cles(&["_c", "_a"], t + 900), t + 1));
    assert_eq!(plein.instantane(), avant);
    // Témoin positif : le même lot sans la clé vue est accepté, toutes ses clés entrent, l'expirée est purgée.
    assert!(s.check_and_store_sso(&dse_saml_cles(&["_neuve", "_autre"], t + 900), t + 20));
    let apres = s.instantane();
    assert_eq!(apres.keys().cloned().collect::<Vec<_>>(), vec!["_autre".to_string(), "_neuve".to_string(), "_vivante".to_string()]);
}

// E2 — une clé vide : connexion refusée, cache EXACTEMENT comme avant.
#[test]
fn dse_saml_rejeu_lot_avec_une_cle_vide_laisse_le_cache_intact() {
    let t = 1000i64;
    let mut s = dse_saml_cache_pre_rempli(4, t);
    let avant = s.instantane();
    for lot in [&["_neuve", ""][..], &["", "_neuve"][..], &[""][..]] {
        assert!(!s.check_and_store_sso(&dse_saml_cles(lot, t + 900), t + 20), "lot {lot:?} avec une clé vide accepté");
        assert_eq!(s.instantane(), avant, "lot {lot:?} refusé mais le cache a bougé");
    }
    // La voie à clé isolée garde le même refus.
    assert!(!s.check_and_store("", t + 20, t + 900));
    assert_eq!(s.instantane(), avant);
}

// Branches de refus ajoutées avec la transaction : lot vide, même clé deux fois dans un lot, lot plus grand que
// la capacité. Chacune refuse sans toucher au cache.
#[test]
fn dse_saml_rejeu_lot_vide_double_ou_plus_grand_que_le_cache_refuse_sans_rien_toucher() {
    let t = 1000i64;
    let mut s = dse_saml_cache_pre_rempli(3, t);
    let avant = s.instantane();
    assert!(!s.check_and_store_sso(&[], t + 20), "lot vide accepté");
    assert_eq!(s.instantane(), avant, "lot vide : cache modifié");
    assert!(!s.check_and_store_sso(&dse_saml_cles(&["_x", "_x"], t + 900), t + 20), "même clé deux fois acceptée");
    assert_eq!(s.instantane(), avant, "lot double : cache modifié");
    assert!(!s.check_and_store_sso(&dse_saml_cles(&["_p", "_q", "_r", "_s"], t + 900), t + 20), "lot de 4 clés accepté dans un cache de 3");
    assert_eq!(s.instantane(), avant, "lot trop grand : cache modifié");
    // Témoin positif : un lot de la taille exacte du cache entre (évince l'expirée et la vivante).
    assert!(s.check_and_store_sso(&dse_saml_cles(&["_p", "_q", "_r"], t + 900), t + 20));
    assert_eq!(s.instantane().len(), 3);
}

// E4 (cache seul) — rejeu refusé ; une connexion neuve est acceptée quand le cache est plein d'entrées
// EXPIRÉES ; la capacité reste bornée, y compris sous un flot de connexions neuves vivantes.
#[test]
fn dse_saml_rejeu_cache_plein_d_expirees_accepte_une_connexion_neuve_et_reste_borne() {
    let t = 1000i64;
    let mut s = BoundedReplayStore::new(4);
    assert!(s.check_and_store_sso(&dse_saml_cles(&["_e1", "_e2"], t + 10), t));
    assert!(s.check_and_store_sso(&dse_saml_cles(&["_e3", "_e4"], t + 10), t));
    assert_eq!(s.instantane().len(), 4, "cache plein");
    // À t+20, les quatre entrées sont expirées : la connexion neuve entre.
    assert!(s.check_and_store_sso(&dse_saml_cles(&["_r1", "_a1"], t + 900), t + 20), "connexion neuve refusée, cache plein d'expirées");
    assert_eq!(s.instantane().keys().cloned().collect::<Vec<_>>(), vec!["_a1".to_string(), "_r1".to_string()]);
    // Rejeu de l'assertion acceptée, seule ou derrière une réponse neuve : refusé.
    assert!(!s.check_and_store("_a1", t + 21, t + 900));
    assert!(!s.check_and_store_sso(&dse_saml_cles(&["_r2", "_a1"], t + 900), t + 21));
    // Flot de connexions neuves vivantes : chacune acceptée, le cache ne dépasse jamais 4.
    for i in 0..100 {
        assert!(s.check_and_store_sso(&dse_saml_cles(&[&format!("_rf{i}"), &format!("_af{i}")], t + 900 + i), t + 30));
        assert!(s.instantane().len() <= 4, "capacité dépassée au tour {i}");
    }
    assert_eq!(s.instantane().len(), 4);
}

// ---- par `saml_verify_and_extract` (feature `saml`) ----

/// Remplace l'attribut `ID` de la `samlp:Response` (hors de l'assertion signée) : même assertion, réponse neuve.
#[cfg(feature = "saml")]
fn dse_saml_reponse_renommee(b64: &str, i: usize) -> String {
    saml_mutate(b64, |xml| {
        let r = xml.find("<samlp:Response").expect("Response");
        let fin_tag = r + xml[r..].find('>').unwrap();
        let a = r + xml[r..fin_tag].find(" ID=\"").expect("ID de la Response") + " ID=\"".len();
        let b = a + xml[a..].find('"').unwrap();
        assert!(a < xml.find("<saml:Assertion").unwrap(), "l'ID modifié est celui de la Response");
        let mut out = xml.clone();
        out.replace_range(a..b, &format!("_dse-reponse-{i}"));
        out
    })
}

/// Réponse signée (assertion seule) dont l'identité `uid` vaut `uid`.
#[cfg(feature = "saml")]
fn dse_saml_reponse_de(uid: &str) -> (String, String) {
    use saml_rs::{Attribute, AttributeValue, Attributes};
    let attrs = Attributes::new(vec![
        Attribute::new("uid", None, vec![AttributeValue::new(uid)]),
        Attribute::new("groups", None, vec![AttributeValue::new("plume-viewers")]),
    ]);
    saml_gen_response_with(saml_rs::RespondSso::post().attributes(attrs), false)
}

// E3 — connexion refusée APRÈS le contrôle de rejeu (identité structurée, refusée par plume une fois la
// caisse passée), puis présentée 100 fois avec un identifiant de réponse différent : rien n'entre, rien n'est
// évincé, et le rejeu de l'assertion de l'AUTRE compte (bob) reste refusé. Cache de capacité 4.
#[cfg(feature = "saml")]
#[test]
fn dse_saml_rejeu_connexion_refusee_apres_le_controle_ne_remplit_pas_le_cache() {
    let cfg = dsm_saml_cfg_attributs();
    let mut store = BoundedReplayStore::new(4);
    let (bob, req_bob) = dse_saml_reponse_de("bob");
    assert_eq!(
        saml_verify_and_extract(&cfg, &bob, &req_bob, now(), &mut store),
        Ok(("bob".to_string(), vec!["plume-viewers".to_string()]))
    );
    assert_eq!(store.instantane().len(), 2, "réponse + assertion de bob");
    let (b64, req) = dse_saml_reponse_de("alice");
    let xml = dsm_saml_xml(&b64);
    let a = xml.find(" Name=\"uid\"").unwrap();
    let v = a + xml[a..].find("AttributeValue").unwrap();
    let debut = xml[..v].rfind('<').unwrap();
    let fin = v + xml[v..].find("</").unwrap();
    let fin = fin + xml[fin..].find('>').unwrap() + 1;
    let mut structuree = xml.clone();
    structuree.replace_range(debut..fin, "<saml:AttributeValue>alice<saml:NameID>carol</saml:NameID></saml:AttributeValue>");
    let hostile = dsm_saml_resigner(&structuree, false);
    let e = saml_verify_and_extract(&cfg, &hostile, &req, now(), &mut store).expect_err("identité structurée acceptée");
    assert!(e.contains("non textuel"), "refus attendu APRÈS la caisse (identité non textuelle) : {e}");
    let apres_premier = store.instantane();
    assert_eq!(apres_premier.len(), 4, "la 1re présentation a passé le contrôle de rejeu : ses deux clés sont gardées");
    for i in 0..100 {
        let r = saml_verify_and_extract(&cfg, &dse_saml_reponse_renommee(&hostile, i), &req, now(), &mut store);
        assert!(r.is_err(), "présentation {i} acceptée");
        assert_eq!(store.instantane(), apres_premier, "présentation {i} refusée mais le cache a bougé");
    }
    assert!(saml_verify_and_extract(&cfg, &bob, &req_bob, now(), &mut store).is_err(), "rejeu de bob accepté : son assertion a été évincée");
    assert!(
        saml_verify_and_extract(&cfg, &dse_saml_reponse_renommee(&bob, 1000), &req_bob, now(), &mut store).is_err(),
        "rejeu de l'assertion de bob sous une réponse neuve accepté"
    );
}

// E3 — connexion refusée COMME REJEU : l'assertion d'alice, acceptée une fois, est représentée 100 fois sous
// un identifiant de réponse différent. Aucune réponse neuve n'entre, rien n'est évincé ; le rejeu de bob reste
// refusé. Cache de capacité 4.
#[cfg(feature = "saml")]
#[test]
fn dse_saml_rejeu_assertion_representee_sous_reponses_neuves_n_evince_aucun_compte() {
    let cfg = dsm_saml_cfg_attributs();
    let mut store = BoundedReplayStore::new(4);
    let (bob, req_bob) = dse_saml_reponse_de("bob");
    assert!(saml_verify_and_extract(&cfg, &bob, &req_bob, now(), &mut store).is_ok());
    let (alice, req) = dse_saml_reponse_de("alice");
    assert!(saml_verify_and_extract(&cfg, &alice, &req, now(), &mut store).is_ok());
    let plein = store.instantane();
    assert_eq!(plein.len(), 4, "cache plein : deux connexions de deux clés");
    for i in 0..100 {
        let e = saml_verify_and_extract(&cfg, &dse_saml_reponse_renommee(&alice, i), &req, now(), &mut store)
            .expect_err("assertion rejouée sous une réponse neuve acceptée");
        assert!(e.contains("assertion SAML rejetée"), "refus venu de la caisse : {e}");
        assert_eq!(store.instantane(), plein, "rejeu {i} refusé mais le cache a bougé");
    }
    assert!(saml_verify_and_extract(&cfg, &bob, &req_bob, now(), &mut store).is_err(), "rejeu de bob accepté : son assertion a été évincée");
}

// E4 — par la vérification complète : cache de capacité 2 plein d'entrées expirées, une connexion valide neuve
// est acceptée et le cache reste à 2 ; son rejeu, à l'identique ou sous une réponse neuve, est refusé.
#[cfg(feature = "saml")]
#[test]
fn dse_saml_rejeu_connexion_neuve_acceptee_sur_cache_expire_et_rejeu_refuse() {
    let t = now();
    let mut store = BoundedReplayStore::new(2);
    assert!(store.check_and_store_sso(&dse_saml_cles(&["_vieille-reponse", "_vieille-assertion"], t - 10), t - 100));
    assert_eq!(store.instantane().len(), 2, "cache plein d'entrées expirées");
    let (b64, req) = saml_gen_signed_response();
    assert_eq!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, t, &mut store), Ok(("alice".to_string(), Vec::new())));
    let cles = store.instantane();
    assert_eq!(cles.len(), 2, "capacité dépassée ou connexion non mémorisée : {cles:?}");
    assert!(!cles.contains_key("_vieille-assertion"));
    assert!(saml_verify_and_extract(&saml_base_cfg(), &b64, &req, t, &mut store).is_err(), "rejeu à l'identique accepté");
    assert!(
        saml_verify_and_extract(&saml_base_cfg(), &dse_saml_reponse_renommee(&b64, 7), &req, t, &mut store).is_err(),
        "rejeu sous une réponse neuve accepté"
    );
    assert_eq!(store.instantane(), cles);
}

// E3 (cache seul) — l'éviction ne touche JAMAIS une clé d'assertion vivante : une connexion qui sera peut-être
// refusée ensuite (par plume ou par le handler, ce que le cache ignore) ne pousse pas dehors l'assertion d'un
// autre compte. Les clés de réponse restent évinçables ; sans place, la connexion est refusée (motif « invalide »,
// pas « rejeu ») et le cache reste EXACTEMENT comme avant. Déterministe : l'assertion de bob expire AVANT sa
// réponse, l'ancienne politique (plus proche de l'expiration d'abord) l'évinçait la première.
#[test]
fn dse_saml_rejeu_eviction_garde_l_assertion_vivante_d_un_autre_compte() {
    let t = 1000i64;
    let cle = |k: &str, exp: i64| (k.to_string(), exp);
    let mut s = BoundedReplayStore::new(3);
    assert!(s.check_and_store_sso(&[cle("assertion_id:_bob", t + 100), cle("response_id:_rbob", t + 900)], t));
    // Une place libre, une à faire : la réponse de bob part, son assertion reste.
    assert!(s.check_and_store_sso(&[cle("assertion_id:_alice", t + 900), cle("response_id:_ralice", t + 900)], t + 1));
    assert_eq!(
        s.instantane().keys().cloned().collect::<Vec<_>>(),
        vec!["assertion_id:_alice".to_string(), "assertion_id:_bob".to_string(), "response_id:_ralice".to_string()],
        "l'éviction a touché l'assertion vivante de bob"
    );
    // Rejeu de l'assertion de bob sous une réponse neuve : refusé comme rejeu, sur la clé vue.
    assert_eq!(
        s.enregistrer_la_connexion(&[cle("assertion_id:_bob", t + 100), cle("response_id:_rbob2", t + 900)], t + 2),
        Err(RefusDeRejeu::Rejeu("assertion_id:_bob".to_string()))
    );
    // Deux places à faire, une seule clé évinçable (la réponse d'alice) : refus « invalide », rien ne bouge.
    let avant = s.instantane();
    let carol = [cle("assertion_id:_carol", t + 900), cle("response_id:_rcarol", t + 900)];
    match s.enregistrer_la_connexion(&carol, t + 2) {
        Err(RefusDeRejeu::Invalide(motif)) => assert!(motif.contains("plein"), "{motif}"),
        autre => panic!("cache plein d'assertions vivantes : refus invalide attendu, rendu {autre:?}"),
    }
    assert_eq!(s.instantane(), avant, "refus faute de place mais le cache a bougé");
    // L'assertion de bob expirée, la même connexion entre et la capacité tient.
    assert!(s.check_and_store_sso(&carol, t + 101));
    assert_eq!(
        s.instantane().keys().cloned().collect::<Vec<_>>(),
        vec!["assertion_id:_alice".to_string(), "assertion_id:_carol".to_string(), "response_id:_rcarol".to_string()]
    );
}

/// Valeur de l'attribut `ID` de la première balise ouvrante `balise` (plage dans `xml`).
#[cfg(feature = "saml")]
fn dse_saml_plage_id(xml: &str, balise: &str) -> (usize, usize) {
    let r = xml.find(balise).expect(balise);
    let fin_tag = r + xml[r..].find('>').unwrap();
    let a = r + xml[r..fin_tag].find(" ID=\"").expect("ID") + " ID=\"".len();
    let b = a + xml[a..].find('"').unwrap();
    (a, b)
}

/// Réponse signée d'`uid` dont l'identité est rendue structurée puis re-signée : la caisse l'accepte (contrôle
/// de rejeu passé, clés enregistrées), plume la refuse ensuite (identité non textuelle).
#[cfg(feature = "saml")]
fn dse_saml_refusee_apres_le_controle(uid: &str) -> (String, String) {
    let (b64, req) = dse_saml_reponse_de(uid);
    let xml = dsm_saml_xml(&b64);
    let a = xml.find(" Name=\"uid\"").unwrap();
    let v = a + xml[a..].find("AttributeValue").unwrap();
    let debut = xml[..v].rfind('<').unwrap();
    let fin = v + xml[v..].find("</").unwrap();
    let fin = fin + xml[fin..].find('>').unwrap() + 1;
    let mut structuree = xml.clone();
    structuree.replace_range(debut..fin, &format!("<saml:AttributeValue>{uid}<saml:NameID>carol</saml:NameID></saml:AttributeValue>"));
    (dsm_saml_resigner(&structuree, false), req)
}

// E3 — par la vérification complète, cache de 3 : bob connecté (2 places), puis une connexion refusée APRÈS le
// contrôle de rejeu, présentée une première fois (elle passe la caisse et entre : une place à faire) puis 20 fois
// sous des réponses neuves. L'assertion de bob n'est jamais évincée : son rejeu sous une réponse neuve reste
// refusé comme rejeu. Douze caches neufs : sous l'ancienne politique (réponse et assertion de bob à la même
// expiration, départage au hasard), l'assertion de bob partait dans la moitié des cas.
#[cfg(feature = "saml")]
#[test]
fn dse_saml_rejeu_refusee_apres_le_controle_cache_de_3_n_evince_pas_bob() {
    let cfg = dsm_saml_cfg_attributs();
    for tour in 0..12 {
        let mut store = BoundedReplayStore::new(3);
        let (bob, req_bob) = dse_saml_reponse_de("bob");
        assert!(saml_verify_and_extract(&cfg, &bob, &req_bob, now(), &mut store).is_ok());
        let (hostile, req) = dse_saml_refusee_apres_le_controle("alice");
        let e = saml_verify_and_extract(&cfg, &hostile, &req, now(), &mut store).expect_err("identité structurée acceptée");
        assert!(e.contains("non textuel"), "tour {tour} : refus attendu APRÈS la caisse : {e}");
        let apres_premier = store.instantane();
        assert_eq!(apres_premier.len(), 3, "tour {tour} : capacité dépassée ou connexion non enregistrée");
        assert_eq!(
            apres_premier.keys().filter(|k| k.starts_with("assertion_id:")).count(),
            2,
            "tour {tour} : l'assertion de bob a été évincée par la première présentation : {apres_premier:?}"
        );
        for i in 0..20 {
            let r = saml_verify_and_extract(&cfg, &dse_saml_reponse_renommee(&hostile, 2000 + i), &req, now(), &mut store);
            assert!(r.is_err(), "tour {tour} : présentation {i} acceptée");
            assert_eq!(store.instantane(), apres_premier, "tour {tour} : présentation {i} refusée mais le cache a bougé");
        }
        let e = saml_verify_and_extract(&cfg, &dse_saml_reponse_renommee(&bob, 3000 + tour), &req_bob, now(), &mut store)
            .expect_err("rejeu de l'assertion de bob accepté : elle a été évincée");
        assert!(e.contains("replayed SAML message or assertion: assertion_id:"), "tour {tour} : refus attendu comme rejeu : {e}");
    }
}

// E4 / E2 (plusieurs assertions) — une réponse porte DEUX assertions signées (A1 puis A2) : la connexion est
// acceptée et TOUTES ses clés d'assertion sont enregistrées ; A2 présentée seule ensuite, dans sa propre réponse
// signée sous un identifiant neuf, est un rejeu refusé. Contrôle : sur un cache vierge, la même A2 seule passe.
#[cfg(feature = "saml")]
#[test]
fn dse_saml_rejeu_deuxieme_assertion_de_la_connexion_rejouee_seule_refusee() {
    let cfg = dsm_saml_cfg_attributs();
    let mut store = BoundedReplayStore::new(16);
    let (b64, req) = dse_saml_reponse_de("alice");
    let xml = dsm_saml_xml(&b64);
    // A2 : même assertion, ID neuf, re-signée dans sa propre réponse.
    let (a, b) = dse_saml_plage_id(&xml, "<saml:Assertion");
    let mut xml2 = xml.clone();
    xml2.replace_range(a..b, "_dse-a2");
    let b64_2 = dsm_saml_resigner(&xml2, false);
    let xml2s = dsm_saml_xml(&b64_2);
    let d = xml2s.find("<saml:Assertion").unwrap();
    let f = xml2s.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let a2 = xml2s[d..f].to_string();
    assert!(a2.contains("ID=\"_dse-a2\"") && a2.contains("<ds:Signature"), "A2 signée");
    // Réponse combinée : A1 (signée d'origine) puis A2 (signée).
    let fin_a1 = xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let mut combinee = xml.clone();
    combinee.insert_str(fin_a1, &a2);
    let combinee_b64 = base64::engine::general_purpose::STANDARD.encode(combinee.as_bytes());
    assert_eq!(
        saml_verify_and_extract(&cfg, &combinee_b64, &req, now(), &mut store),
        Ok(("alice".to_string(), vec!["plume-viewers".to_string()])),
        "précondition : la réponse à deux assertions signées est acceptée"
    );
    assert!(store.instantane().contains_key("assertion_id:_dse-a2"), "A2 non enregistrée avec la connexion : {:?}", store.instantane());
    // A2 seule, réponse neuve : rejeu.
    let seule = dse_saml_reponse_renommee(&b64_2, 4000);
    let e = saml_verify_and_extract(&cfg, &seule, &req, now(), &mut store).expect_err("A2, acceptée dans la connexion, rejouée seule et acceptée");
    assert!(e.contains("replayed SAML message or assertion: assertion_id:_dse-a2"), "{e}");
    // Contrôle : le refus tient au cache, pas à un autre défaut de la réponse.
    let mut vierge = BoundedReplayStore::new(16);
    assert!(saml_verify_and_extract(&cfg, &seule, &req, now(), &mut vierge).is_ok(), "contrôle : A2 seule acceptée sur cache vierge");
}

// E4 (bord) — une connexion de plus de clés que la capacité entière (cache de 1, entrée expirée) est refusée,
// cache intact, avec un motif qui dit la capacité : jamais « replayed » pour une clé jamais vue.
#[cfg(feature = "saml")]
#[test]
fn dse_saml_rejeu_connexion_plus_grande_que_le_cache_refusee_sans_se_dire_rejeu() {
    let cfg = dsm_saml_cfg_attributs();
    let t = now();
    let mut store = BoundedReplayStore::new(1);
    assert!(store.check_and_store("_dse-vieille", t - 100, t - 10));
    let avant = store.instantane();
    let (alice, req) = dse_saml_reponse_de("alice");
    let e = saml_verify_and_extract(&cfg, &alice, &req, t, &mut store).expect_err("connexion de 2 clés acceptée dans un cache de 1");
    assert!(!e.contains("replayed"), "clé jamais vue présentée comme un rejeu : {e}");
    assert!(e.contains("capacité du cache (1)"), "motif de capacité attendu : {e}");
    assert_eq!(store.instantane(), avant, "refus de capacité mais le cache a bougé");
}
