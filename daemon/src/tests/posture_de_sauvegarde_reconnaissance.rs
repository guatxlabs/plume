    // ============================================================================================
    // P8.26-a — LA GARDE DE POSTURE DES SAUVEGARDES LIT CHAQUE SOURCE PAR UN ANALYSEUR SYNTAXIQUE.
    // --------------------------------------------------------------------------------------------
    // Témoins de l'instrument de `toute_ecriture_d_archive_en_production_emet_tous_les_signaux_de_posture`
    // (`posture_de_sauvegarde_native.rs`), joués sur des SOURCES D'ESSAI — du texte, jamais du code
    // compilé — par la voie même du verdict (`posture_des_ecrivains_selon`, avec des tables d'essai : les
    // inclusions de production, et les écrivains intérieurs épinglés et l'ensemble nommé que chaque témoin
    // écrit, vides par défaut). L'unité est la fonction à corps,
    // où qu'elle soit déclarée (racine d'un fichier, bloc `impl`, trait, module en ligne, autre
    // fonction, fermeture, bloc de constante) et quelle que soit la forme de son en-tête : une source
    // qui écrit une archive sans les signaux est ACCUSÉE sous SON nom, et la même qui les émet est
    // ACQUITTÉE. Ce qui n'est le code d'aucune fonction est jugé dans la pseudo-unité du fichier, et
    // chaque définition de macro est sa propre unité ; l'une comme l'autre, si elle écrit, est accusée de
    // tous les signaux. Ce que l'analyseur refuse, ou rend tel quel sans le structurer, fait REFUSER DE
    // CONCLURE. Les écrivains intérieurs sont ÉPINGLÉS : témoins de l'épingle tenue, de l'ensemble nommé
    // des mentions que fait l'écrivain des noms du corpus (dans les deux sens, sous leur forme, alias résolus,
    // statiques compris), du nom d'un écrivain dans une invocation ou une définition de macro et dans un
    // attribut, du `use … as …` qui le renomme, et d'un nom d'émetteur que portent deux définitions (liaisons comprises).
    //
    // Chaque attendu est un TEXTE écrit en dur : « accusé sous <nom> » (les deux signaux manquent),
    // « acquitté sous <nom> », « aucun écrivain », ou « refus de conclure : <motif> ».
    // ============================================================================================

    /// L'écrivain, ASSEMBLÉ ici : ni la constante de la garde (un témoin ne lit pas ce qu'il juge), ni un
    /// littéral d'appel que la garde du verrou prendrait pour une sauvegarde.
    const TEMOIN_POSTURE_ECRIVAIN: &str = concat!("backup", "_compressed");

    /// Les deux racines de signal du corpus d'essai, dans leur propre fichier.
    const TEMOIN_POSTURE_SIGNAUX: &str = "pub(crate) fn signal_posture_essai(c: &C) -> bool {\n    true\n}\n\
        pub(crate) fn signal_exercice_essai(c: &C) -> bool {\n    true\n}\n";

    /// Les appels des deux signaux, sur une ligne.
    const TEMOIN_POSTURE_SIG: &str = "signal_posture_essai(&c); signal_exercice_essai(&c);";

    /// Les formes d'en-tête jugées : toute visibilité, tout qualificatif, leurs combinaisons, et des
    /// attributs posés devant.
    const TEMOIN_POSTURE_FORMES: &[&str] = &[
        "fn", "pub fn", "pub(crate) fn", "pub(super) fn", "pub(self) fn", "pub(in crate::cold_store) fn",
        "pub(in crate::a::b) fn", "async fn", "pub async fn", "pub(crate) async fn", "pub(super) async fn",
        "const fn", "pub const fn", "pub(crate) const fn", "pub(super) const fn", "unsafe fn", "pub unsafe fn",
        "pub(super) unsafe fn", "async unsafe fn", "const unsafe fn", "extern \"C\" fn", "extern fn",
        "pub extern \"C\" fn", "unsafe extern \"C\" fn", "pub(crate) unsafe extern \"system\" fn",
        "pub(crate) const unsafe extern \"C\" fn", "#[inline] fn", "#[cfg(unix)] #[must_use] pub(crate) fn",
        "#[doc = \"]\"] pub(super) async fn",
    ];

    /// `let _ = <écrivain>(a, b, None, None);`
    fn temoin_posture_w() -> String {
        format!("let _ = {TEMOIN_POSTURE_ECRIVAIN}(a, b, None, None);")
    }

    /// Le verdict de la garde sur un corpus d'essai, avec les inclusions de production, les écrivains
    /// intérieurs épinglés `interieurs` et l'ensemble nommé `nommes` de ce que nomme l'écrivain.
    fn temoin_posture_des_ecrivains_selon(corpus: &[(String, String)], interieurs: &[&str], nommes: &[&str]) -> Result<PostureDesEcrivains, String> {
        posture_des_ecrivains_selon(corpus, &PostureTables { inclusions: POSTURE_INCLUSIONS, ecrivains_interieurs: interieurs, nommes_par_l_ecrivain: nommes })
    }
    /// Le même, sans écrivain intérieur épinglé ni nom attendu.
    fn temoin_posture_des_ecrivains(corpus: &[(String, String)]) -> Result<PostureDesEcrivains, String> {
        temoin_posture_des_ecrivains_selon(corpus, &[], &[])
    }

    /// Le VERDICT de la garde sur `source`, jugée à côté des deux signaux d'essai, rendu en texte. L'accusation
    /// est lue dans `muets()`, la DERNIÈRE étape du verdict, celle que la garde de production affirme vide :
    /// un écrivain que `muets()` ne nomme pas est acquitté, un écrivain qu'il nomme est accusé des signaux
    /// qu'il dit manquer.
    fn temoin_posture_verdict(source: &str) -> String {
        temoin_posture_verdict_selon(source, &[], &[])
    }
    /// Le même, avec les écrivains intérieurs épinglés `interieurs` et l'ensemble nommé `nommes`.
    fn temoin_posture_verdict_selon(source: &str, interieurs: &[&str], nommes: &[&str]) -> String {
        let corpus = vec![("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string()), ("essai.rs".to_string(), source.to_string())];
        let v = match temoin_posture_des_ecrivains_selon(&corpus, interieurs, nommes) {
            Ok(v) => v,
            Err(e) => return format!("refus de conclure : {e}"),
        };
        assert_eq!(v.signaux, vec!["signal_posture_essai".to_string(), "signal_exercice_essai".to_string()],
            "les deux racines d'essai doivent être dérivées, sinon le témoin ne juge rien");
        if v.ecrivains.is_empty() { return "aucun écrivain".to_string(); }
        let muets = v.muets();
        v.ecrivains.iter().map(|(f, n, _)| {
            let accusation = format!("{f}::{n} n'atteint pas : ");
            match muets.iter().find_map(|l| l.strip_prefix(accusation.as_str())) {
                None => format!("acquitté sous {n}"),
                Some("signal_posture_essai, signal_exercice_essai") => format!("accusé sous {n}"),
                Some(manque) => format!("accusé sous {n} sans {manque}"),
            }
        }).collect::<Vec<_>>().join(" ; ")
    }

    /// Juge `source` et compare au texte attendu.
    fn temoin_posture_juge(etiquette: &str, source: &str, attendu: &str) {
        assert_eq!(temoin_posture_verdict(source), attendu, "{etiquette} : verdict inattendu sur la source :\n{source}");
    }

    /// Juge chaque ligne d'une table (étiquette, source, attendu) et nomme TOUS les écarts à la fois.
    fn temoin_posture_table(cas: &[(&str, String, &str)]) {
        temoin_posture_table_selon(cas, &[], &[]);
    }
    /// Le même, avec les écrivains intérieurs épinglés `interieurs` et l'ensemble nommé `nommes`.
    fn temoin_posture_table_selon(cas: &[(&str, String, &str)], interieurs: &[&str], nommes: &[&str]) {
        let ecarts: Vec<String> = cas.iter().filter_map(|(etiquette, source, attendu)| {
            let lu = temoin_posture_verdict_selon(source, interieurs, nommes);
            (lu != *attendu).then(|| format!("{etiquette} :\n    attendu : {attendu}\n    lu      : {lu}\n    source  : {source:?}"))
        }).collect();
        assert!(ecarts.is_empty(), "{} verdict(s) inattendu(s) :\n{}", ecarts.len(), ecarts.join("\n"));
    }

    /// Le corps d'un écrivain au retrait `r` : un bloc intérieur PUIS l'écriture.
    fn temoin_posture_ecrit(r: &str) -> String {
        format!("{r}if a.is_empty() {{\n{r}    return;\n{r}}}\n{r}{}\n", temoin_posture_w())
    }
    /// Les appels des deux signaux, au retrait `r`.
    fn temoin_posture_emet(r: &str) -> String {
        format!("{r}{TEMOIN_POSTURE_SIG}\n")
    }
    /// Une fonction de racine qui émet les deux signaux et n'écrit rien : celle à qui une lecture
    /// fautive imputerait l'écriture de l'écrivain, et qui l'acquitterait.
    fn temoin_posture_emet_tout() -> String {
        format!("fn emet_tout() {{\n{}}}\n\n", temoin_posture_emet("    "))
    }

    /// Les emplacements d'une fonction : (lieu, gabarit). Dans le gabarit, `@EN_TETE@` est la forme
    /// suivie du nom et des arguments, `@CORPS@` le corps (retrait 12) ; une fonction voisine émet les
    /// signaux, pour qu'une imputation fautive acquitte et se voie.
    fn temoin_posture_emplacements() -> Vec<(&'static str, String)> {
        let emet_tout = temoin_posture_emet_tout();
        let emet4 = temoin_posture_emet("    ");
        vec![
            ("la racine", format!("{emet_tout}@EN_TETE@(a: &str) {{\n@CORPS@}}\n")),
            ("un bloc `impl`", format!("{emet_tout}impl Essai {{\n    @EN_TETE@(&self, a: &str) {{\n@CORPS@    }}\n}}\n")),
            ("un bloc `impl` de trait", format!("{emet_tout}impl Drop for Essai<'_> {{\n    @EN_TETE@(&self, a: &str) {{\n@CORPS@    }}\n}}\n")),
            ("un module en ligne", format!("{emet_tout}mod interne {{\n    @EN_TETE@(a: &str) {{\n@CORPS@    }}\n}}\n")),
            ("un bloc `impl` dans un module en ligne", format!("{emet_tout}mod interne {{\n    impl Essai {{\n        @EN_TETE@(&self, a: &str) {{\n@CORPS@        }}\n    }}\n}}\n")),
            ("un module dans un module en ligne", format!("{emet_tout}mod a {{\n    mod b {{\n        @EN_TETE@(a: &str) {{\n@CORPS@        }}\n    }}\n}}\n")),
            ("une fonction", format!("fn emet_tout() {{\n    @EN_TETE@(a: &str) {{\n@CORPS@    }}\n{emet4}}}\n")),
            ("une fermeture", format!("fn emet_tout() {{\n    let f = |x: u8| {{\n        @EN_TETE@(a: &str) {{\n@CORPS@        }}\n        x\n    }};\n{emet4}}}\n")),
            ("un bloc de constante", format!("fn emet_tout() {{\n    const _: () = {{\n        @EN_TETE@(a: &str) {{\n@CORPS@        }}\n    }};\n{emet4}}}\n")),
            ("un bloc de constante à la racine", format!("const _: () = {{\n    @EN_TETE@(a: &str) {{\n@CORPS@    }}\n}};\n{emet_tout}")),
        ]
    }

    /// (A) Toute forme d'en-tête, à chaque emplacement, est jugée sous SON nom : accusée sans les
    /// signaux, acquittée avec. Un module en ligne est descendu à toute profondeur : un `impl` ou un
    /// module qu'il contient est parcouru, sans quoi ses fonctions tomberaient dans la pseudo-unité.
    #[test]
    fn posture_toute_forme_d_en_tete_a_chaque_emplacement_est_jugee_sous_son_nom() {
        assert!(TEMOIN_POSTURE_FORMES.len() >= 29, "la table des formes a perdu sa matière : {}", TEMOIN_POSTURE_FORMES.len());
        let emplacements = temoin_posture_emplacements();
        assert_eq!(emplacements.len(), 10, "la table des emplacements a perdu sa matière");
        let (ecrit, emet) = (temoin_posture_ecrit("            "), temoin_posture_emet("            "));
        let mut etiquettes = Vec::new();
        let mut sources = Vec::new();
        for forme in TEMOIN_POSTURE_FORMES {
            for (lieu, gabarit) in &emplacements {
                let en_tete = format!("{forme} ecrit_essai");
                etiquettes.push((format!("forme `{forme}` dans {lieu}, sans les signaux"), "accusé sous ecrit_essai"));
                sources.push(gabarit.replace("@EN_TETE@", &en_tete).replace("@CORPS@", &ecrit));
                etiquettes.push((format!("forme `{forme}` dans {lieu}, avec les signaux"), "acquitté sous ecrit_essai"));
                sources.push(gabarit.replace("@EN_TETE@", &en_tete).replace("@CORPS@", &format!("{ecrit}{emet}")));
            }
        }
        let table: Vec<(&str, String, &str)> = etiquettes.iter().zip(sources).map(|((e, a), s)| (e.as_str(), s, *a)).collect();
        assert_eq!(table.len(), 2 * 10 * TEMOIN_POSTURE_FORMES.len());
        temoin_posture_table(&table);
    }

    /// (A, trait) La méthode PAR DÉFAUT d'un trait est une unité (une méthode de trait n'a pas de
    /// visibilité : les formes qui en portent une n'y sont pas du Rust). Une méthode sans corps n'en
    /// est pas une.
    #[test]
    fn posture_la_methode_par_defaut_d_un_trait_est_jugee_sous_son_nom() {
        let formes: Vec<&&str> = TEMOIN_POSTURE_FORMES.iter().filter(|f| !f.contains("pub")).collect();
        assert!(formes.len() >= 10, "la table des formes sans visibilité a perdu sa matière : {}", formes.len());
        let (ecrit, emet, emet_tout) = (temoin_posture_ecrit("        "), temoin_posture_emet("        "), temoin_posture_emet_tout());
        let etiquettes: Vec<(String, String)> = formes.iter().map(|f| (format!("forme `{f}` dans un trait, sans les signaux"), format!("forme `{f}` dans un trait, avec les signaux"))).collect();
        let mut table: Vec<(&str, String, &str)> = Vec::new();
        for (forme, (sans, avec)) in formes.iter().zip(&etiquettes) {
            table.push((sans, format!("{emet_tout}trait Essai {{\n    fn sans_corps(&self);\n    {forme} ecrit_essai(&self, a: &str) {{\n{ecrit}    }}\n}}\n"), "accusé sous ecrit_essai"));
            table.push((avec, format!("{emet_tout}trait Essai {{\n    fn sans_corps(&self);\n    {forme} ecrit_essai(&self, a: &str) {{\n{ecrit}{emet}    }}\n}}\n"), "acquitté sous ecrit_essai"));
        }
        temoin_posture_table(&table);
        let noms: Vec<String> = posture_unites("trait T {\n    fn a(&self, x: [u8; 4]);\n    fn b(&self) {\n    }\n}\n")
            .expect("trait lisible").unites.into_iter().map(|u| u.nom).collect();
        assert_eq!(noms, vec!["(hors fonction)".to_string(), "b".to_string()], "une méthode de trait sans corps a ouvert une unité");
    }

    /// (B) Le corps d'une unité EXCLUT les fonctions déclarées en elle : une fonction imbriquée est jugée
    /// SEULE, dans les deux sens — l'englobante qui émet ne l'acquitte pas, et l'englobante qui écrit
    /// n'est pas acquittée par les signaux d'une fonction imbriquée qu'elle n'appelle pas.
    #[test]
    fn posture_une_fonction_imbriquee_est_jugee_seule() {
        let w = temoin_posture_w();
        temoin_posture_juge("l'englobante émet, l'imbriquée écrit",
            &format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) {{\n        {w}\n    }}\n    {TEMOIN_POSTURE_SIG}\n}}\n"),
            "accusé sous ecrit_essai");
        temoin_posture_juge("l'englobante écrit, l'imbriquée émet sans être appelée",
            &format!("fn englobante(a: &str) {{\n    fn aide() {{\n        {TEMOIN_POSTURE_SIG}\n    }}\n    {w}\n}}\n"),
            "accusé sous englobante");
        temoin_posture_juge("l'englobante écrit et appelle l'imbriquée qui émet",
            &format!("fn englobante(a: &str) {{\n    fn aide() {{\n        {TEMOIN_POSTURE_SIG}\n    }}\n    {w}\n    aide();\n}}\n"),
            "acquitté sous englobante");
        temoin_posture_juge("trois niveaux : la plus profonde écrit",
            &format!("fn emet_tout() {{\n    fn milieu() {{\n        fn ecrit_essai(a: &str) {{ {w} }}\n        {TEMOIN_POSTURE_SIG}\n    }}\n    {TEMOIN_POSTURE_SIG}\n}}\n"),
            "accusé sous ecrit_essai");
        temoin_posture_juge("méthode d'un `impl` déclaré dans une fonction",
            &format!("fn emet_tout() {{\n    struct S;\n    impl S {{\n        fn ecrit_essai(&self, a: &str) {{ {w} }}\n    }}\n    {TEMOIN_POSTURE_SIG}\n}}\n"),
            "accusé sous ecrit_essai");
    }

    /// (B, sondes) Les formes qu'un découpage de texte lisait mal, chacune avec son attendu exact.
    #[test]
    fn posture_les_sondes_d_imputation_sont_jugees_sous_le_nom_juste() {
        let (w, s) = (temoin_posture_w(), TEMOIN_POSTURE_SIG);
        let cas: Vec<(&str, String)> = vec![
            ("a01", format!("fn emet_tout() {{ fn ecrit_essai(a: &str) {{ {w} }} {s} }}\n")),
            ("a02", format!("fn emet_tout() {{\n    let x = 1; fn ecrit_essai(a: &str) {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a03", format!("fn emet_tout() {{\n    if x {{}} fn ecrit_essai(a: &str) {{ {w} }}\n    {s}\n}}\n")),
            ("a04", format!("fn emet_tout() {{\n    let y = 2; #[inline] #[cfg(unix)] fn ecrit_essai(a: &str) {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a05a", format!("fn ecrit_essai(a: &str) {{ {w} }} fn emet_x() {{ {s} }}\n")),
            ("a05b", format!("fn emet_x() {{ {s} }} fn ecrit_essai(a: &str) {{ {w} }}\n")),
            ("a06a", format!("fn emet_tout() {{\n    let f = || {{ fn ecrit_essai(a: &str) {{ {w} }} }};\n    {s}\n}}\n")),
            ("a06b", format!("fn emet_tout() {{\n    let f = |x: u8| {{\n        fn ecrit_essai(a: &str) {{\n            {w}\n        }}\n        x\n    }};\n    {s}\n}}\n")),
            ("a07a", format!("fn emet_tout() {{\n    const _: () = {{ fn ecrit_essai(a: &str) {{ {w} }} }};\n    {s}\n}}\n")),
            ("a07b", format!("const _: () = {{\n    fn ecrit_essai(a: &str) {{\n        {w}\n    }}\n}};\nfn emet_tout() {{ {s} }}\n")),
            ("a08", format!("fn emet_tout() {{\n    struct S; impl S {{ fn aide(&self) {{}} fn ecrit_essai(&self, a: &str) {{ {w} }} }}\n    {s}\n}}\n")),
            ("a09", format!("fn emet_tout() {{\n    fn ecrit_essai<T>(a: T)\n    where\n        T: Copy,\n    {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a10", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) -> Foo<{{ 4 }}> {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a11", format!("fn emet_tout() {{\n    fn ecrit_essai<T>(a: T)\n    where\n        T: Tr<{{ 4 }}>,\n    {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a12", format!("fn emet_tout() {{\n    fn ecrit_essai<T: Tr<{{ 4 }}>>(a: T) {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a13", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) -> [u8; {{ 4 }}] {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a14", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) {{ {w}\n    }} {s}\n}}\n")),
            ("a15", format!("fn emet_tout() {{\n    fn ecrit_essai(a: impl Fn() -> Foo<{{ 4 }}>) {{\n        {w}\n    }}\n    {s}\n}}\n")),
            ("a16", format!("fn emet_tout() {{\n    impl S {{\n        fn ecrit_essai(&self) -> Foo<{{ 4 }}> {{\n            {w}\n        }}\n    }}\n    {s}\n}}\n")),
            ("a17", format!("fn ecrit_essai(a: &str) -> Foo<{{ 4 }}> {{\n    {w}\n}}\nfn emet_tout() {{ {s} }}\n")),
            // La SIGNATURE est parcourue et fait partie du corps : une fonction déclarée dans un bloc
            // constant du type rendu ou d'un attribut est extraite (ses signaux ne sont pas imputés à
            // l'écrivain), et une écriture dans les arguments, le type rendu, les paramètres génériques
            // ou la clause `where` est une écriture de l'unité.
            ("a18 : fonction dans le type rendu", format!("fn ecrit_essai(a: &str) -> [u8; {{ fn aide() {{ {s} }} 4 }}] {{\n    {w}\n    [0; 4]\n}}\n")),
            ("a19 : fonction dans un attribut", format!("#[doc = {{ fn aide() {{ {s} }} \"x\" }}]\nfn ecrit_essai(a: &str) {{\n    {w}\n}}\n")),
            // ... et jugée sous SON nom quand c'est elle qui écrit, la fonction qui porte l'attribut émettant.
            ("a27 : écrivain déclaré dans l'attribut d'une fonction qui émet", format!("#[doc = {{ fn ecrit_essai(a: &str) {{ {w} }} \"x\" }}]\nfn emet_tout() {{\n    {s}\n}}\n")),
            ("a20 : écriture dans les arguments", format!("fn ecrit_essai(a: [u8; {{ {w} 4 }}]) {{\n}}\n")),
            ("a21 : écriture dans le type rendu", format!("fn ecrit_essai(a: &str) -> [u8; {{ {w} 4 }}] {{\n    [0; 4]\n}}\n")),
            ("a22 : écriture dans les paramètres génériques", format!("fn ecrit_essai<T: Tr<{{ {w} 4 }}>>(a: T) {{\n}}\n")),
            ("a23 : écriture dans la clause where", format!("fn ecrit_essai<T>(a: T)\nwhere\n    T: Tr<{{ {w} 4 }}>,\n{{\n}}\n")),
            ("s01", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) {{\n        let p = r\"x\"; fn aide() {{}} let t = \"//\"; {w}\n    }}\n    {s}\n}}\n")),
            // Une fonction déclarée dans l'initialiseur d'un statique, d'une constante d'`impl` ou d'une constante
            // par défaut d'un trait est extraite comme une autre (pas laissée à la pseudo-unité hors fonction).
            ("a24 : fonction dans l'initialiseur d'un statique",
                format!("fn emet_tout() {{ {s} }}\nstatic S: LazyLock<()> = LazyLock::new(|| {{\n    fn ecrit_essai(a: &str) {{\n        {w}\n    }}\n}});\n")),
            ("a25 : fonction dans l'initialiseur d'une constante d'`impl`",
                format!("fn emet_tout() {{ {s} }}\nimpl K {{\n    const C: () = {{\n        fn ecrit_essai(a: &str) {{\n            {w}\n        }}\n    }};\n}}\n")),
            ("a26 : fonction dans la constante par défaut d'un trait",
                format!("fn emet_tout() {{ {s} }}\ntrait T {{\n    const C: () = {{\n        fn ecrit_essai(a: &str) {{\n            {w}\n        }}\n    }};\n}}\n")),
        ];
        assert_eq!(cas.len(), 31, "la table des sondes a perdu sa matière");
        let table: Vec<(&str, String, &str)> = cas.into_iter().map(|(etiquette, source)| (etiquette, source, "accusé sous ecrit_essai")).collect();
        temoin_posture_table(&table);
    }

    /// (B, faux en-têtes) Un identifiant brut `r#fn`, une macro qui porte `fn`, une étiquette, une durée
    /// de vie, un littéral d'octet ou de caractère n'ouvrent aucune unité et ne volent aucune écriture.
    #[test]
    fn posture_ce_qui_n_est_pas_une_fonction_n_ouvre_aucune_unite() {
        let (w, s, e) = (temoin_posture_w(), TEMOIN_POSTURE_SIG, TEMOIN_POSTURE_ECRIVAIN);
        let cas: Vec<(&str, String, &str)> = vec![
            ("b01", format!("fn ecrit_essai(a: &str) {{\n    m!(fn {e});\n    {w}\n    let _ = Some(1).map(|_| {{ 0 }});\n}}\n"), "accusé sous ecrit_essai"),
            ("b02", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) {{\n        m!(fn aide);\n        {w}\n    }}\n    {s}\n    let _ = f({{ {{ 0 }} }});\n}}\n"), "accusé sous ecrit_essai"),
            ("b03", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) {{\n        let r#fn = 1u64; g(r#fn as u8);\n        {w}\n    }}\n    {s}\n    let _ = f({{ {{ 0 }} }});\n}}\n"), "accusé sous ecrit_essai"),
            ("b04", format!("fn emet_tout() {{ {s} }}\nfn ecrit_essai(a: &str) {{\n    impl Ma_fn for Essai {{}}\n    let myfn = 1; let _ = ecrit_fn(myfn); let _ = r#fnx;\n    {w}\n}}\n"), "accusé sous ecrit_essai"),
            ("b05", format!("fn emet_tout() {{\n    fn ecrit_essai(f: Box<dyn Fn(u8) -> u8>, g: fn(u8), h: unsafe extern \"C\" fn(u8), i: &dyn FnMut()) {{\n        let k: fn (u8) = aide; let l: for<'x> fn(&'x u8) = aide; {w}\n    }}\n    {s}\n}}\n"), "accusé sous ecrit_essai"),
            ("b06", format!("fn emet_tout() {{\n    fn ecrit_essai<'a, T>(a: &'a T) -> &'a T where T: 'a {{\n        let o = b'{{'; let p = b'\\''; let q = '\"'; let r = b\"{{\";\n        'externe: {{ if p == 0 {{ break 'externe; }} }}\n        {w}\n        a\n    }}\n    {s}\n}}\n"), "accusé sous ecrit_essai"),
            ("b07", format!("fn ecrit_essai(v: &[u8]) {{\n    {s}\n    for r#fn in v {{ {w} }}\n}}\n"), "acquitté sous ecrit_essai"),
            ("b08", format!("fn emet_tout() {{\n    m!(fn aide); fn ecrit_essai(a: &str) {{ {w} }}\n    {s}\n}}\n"), "accusé sous ecrit_essai"),
            ("b09", format!("fn ecrit_essai(a: &str) {{\n    m! {{ fn {e} }}\n    {w}\n    if a.is_empty() {{ if a.len() == 0 {{ }} }}\n}}\n"), "accusé sous ecrit_essai"),
            ("c01", format!("fn ecrit_essai(a: &str) {{\n    m!(fn aide);\n    {w}\n}}\n"), "accusé sous ecrit_essai"),
            ("c05", format!("fn ecrit_essai(a: &str) {{\n    let r#fn = 1u64; g(r#fn as u8);\n    {w}\n}}\n"), "accusé sous ecrit_essai"),
            ("commentaires et chaînes", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    // pub(super) fn fantome_ligne() {{\n    /* fn fantome_bloc() {{ */\n    let t = \"fn fantome_chaine() {{\";\n    let u = r#\"fn fantome_brut() {{\"#;\n    let o = '{{'; let p = '\\u{{7b}}'; let q = '\\\"';\n}}\n"), "accusé sous ecrit_essai"),
        ];
        assert_eq!(cas.len(), 12, "la table des faux en-têtes a perdu sa matière");
        temoin_posture_table(&cas);
        // Les noms des unités : un nom qui contient ou finit par `fn` est lu entier, et rien d'autre ne s'ouvre.
        let noms: Vec<String> = posture_unites(&cas[3].1).expect("source d'essai lisible").unites.into_iter().map(|u| u.nom).collect();
        assert_eq!(noms, vec!["(hors fonction)".to_string(), "emet_tout".to_string(), "ecrit_essai".to_string()], "b04 : une unité fantôme s'est ouverte");
    }

    /// (C) CE QUE LA LECTURE NE TIENT PAS, tenu par un témoin : une fonction engendrée par l'expansion
    /// d'une macro n'est pas une unité — ses jetons sont jugés là où la macro est écrite, attribut compris.
    #[test]
    fn posture_une_fonction_ecrite_dans_une_macro_est_jugee_la_ou_la_macro_est_ecrite() {
        let w = temoin_posture_w();
        temoin_posture_juge("macro dans une fonction qui émet",
            &format!("fn emet_tout() {{\n    m!(fn ecrit_essai(a: &str) {{ {w} }});\n    {TEMOIN_POSTURE_SIG}\n}}\n"),
            "acquitté sous emet_tout");
        temoin_posture_juge("macro dans une fonction muette",
            &format!("fn muette() {{\n    m! {{ fn ecrit_essai(a: &str) {{ {w} }} }}\n}}\n"),
            "accusé sous muette");
        // Un attribut est une macro écrite SUR la fonction : ses jetons sont jugés dans cette fonction.
        temoin_posture_juge("attribut porté par une fonction",
            &format!("{}#[m({TEMOIN_POSTURE_ECRIVAIN}(a, b, None, None))]\nfn ecrit_essai(a: &str) {{}}\n", temoin_posture_emet_tout()),
            "accusé sous ecrit_essai");
        // ... à chaque emplacement où une fonction porte des attributs : méthode d'`impl`, méthode par défaut de trait.
        let attribut = format!("#[m({TEMOIN_POSTURE_ECRIVAIN}(a, b, None, None))]");
        temoin_posture_juge("attribut porté par une méthode d'`impl`",
            &format!("{}impl S {{\n    {attribut}\n    fn ecrit_essai(&self) {{}}\n}}\n", temoin_posture_emet_tout()),
            "accusé sous ecrit_essai");
        temoin_posture_juge("attribut porté par une méthode par défaut de trait",
            &format!("{}trait T {{\n    {attribut}\n    fn ecrit_essai(&self) {{}}\n}}\n", temoin_posture_emet_tout()),
            "accusé sous ecrit_essai");
        // Les jetons d'un APPEL de macro restent dans le corps de qui l'écrit, même quand la macro est définie
        // par une fonction voisine (sa définition, elle, est sa propre unité).
        temoin_posture_juge("écriture dans les jetons de l'appel d'une macro que définit l'englobante qui émet",
            &format!("fn emet_tout() {{\n    macro_rules! w {{ ($x:expr) => {{ $x }} }}\n    fn ecrit_essai() {{ w!({TEMOIN_POSTURE_ECRIVAIN}(a, b, None, None)); }}\n    {TEMOIN_POSTURE_SIG}\n}}\n"),
            "accusé sous ecrit_essai");
    }

    /// Une écriture HORS de toute fonction n'est pas perdue : définition de macro (au niveau des éléments
    /// comme dans une fonction, dont elle n'est pas le code) accusée sous SON unité ; appel de macro au
    /// niveau des éléments, statique, constante accusés sous la pseudo-unité du fichier ; et ces unités,
    /// que personne ne peut appeler, n'entrent jamais dans les émetteurs.
    #[test]
    fn posture_une_ecriture_hors_de_toute_fonction_est_accusee() {
        let (w, e, s, emet_tout) = (temoin_posture_w(), TEMOIN_POSTURE_ECRIVAIN, TEMOIN_POSTURE_SIG, temoin_posture_emet_tout());
        let table: Vec<(&str, String, &str)> = vec![
            ("définition de macro", format!("{emet_tout}macro_rules! archiver {{\n    () => {{ {w} }};\n}}\n"), "accusé sous macro_rules! archiver, ligne 5"),
            ("définition de macro dans une fonction qui émet, invoquée par une fonction imbriquée",
                format!("fn emet_tout() {{\n    macro_rules! w {{ () => {{ {e}(a, b, None, None) }} }}\n    fn ecrit_essai() {{ w!(); }}\n    {s}\n}}\n"),
                "accusé sous macro_rules! w, ligne 2"),
            ("définition de macro dans un module en ligne d'une fonction qui émet",
                format!("fn emet_tout() {{\n    mod m {{\n        macro_rules! w {{ () => {{ {e}(a, b, None, None) }} }}\n    }}\n    {s}\n}}\n"),
                "accusé sous macro_rules! w, ligne 3"),
            ("appel de macro au niveau des éléments", format!("{emet_tout}thread_local! {{\n    static A: () = {e}(\"a\", \"b\", None, None);\n}}\n"), "accusé sous (hors fonction)"),
            ("statique", format!("{emet_tout}static ARCHIVE: LazyLock<()> = LazyLock::new(|| {{\n    {w}\n}});\n"), "accusé sous (hors fonction)"),
            ("constante", format!("{emet_tout}const ARCHIVE: () = {{ {e}(\"a\", \"b\", None, None); }};\n"), "accusé sous (hors fonction)"),
        ];
        temoin_posture_table(&table);
        let qui_emet = format!("static SIGNAL: LazyLock<bool> = LazyLock::new(|| signal_posture_essai(&c));\n{emet_tout}");
        let corpus = vec![("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string()), ("essai.rs".to_string(), qui_emet)];
        let v = temoin_posture_des_ecrivains(&corpus).expect("source d'essai lisible");
        let em = &v.emetteurs.iter().find(|(s, _)| s == "signal_posture_essai").expect("signal d'essai dérivé").1;
        assert_eq!(em, &vec!["signal_posture_essai".to_string(), "emet_tout".to_string()],
            "la pseudo-unité hors fonction est entrée dans les émetteurs : tout ce qui porte son nom serait acquitté");
    }

    /// « Écrit une archive » et « émet un signal » sont un APPEL LIBRE lu dans les jetons, épinglé dans
    /// les deux sens et des deux côtés : un appel par un chemin, dans les arguments d'un autre appel ou
    /// dans les jetons d'une macro compte ; un appel de méthode, une simple mention, une chaîne, un
    /// commentaire ou la déclaration `fn nom(…)` d'une fonction sans corps ne comptent pas. Un appel dans les
    /// arguments d'un attribut (extérieur, intérieur, d'une instruction) n'émet pas ; le nom d'un écrivain y
    /// reste une écriture ; un tableau n'est pas un attribut.
    #[test]
    fn posture_ecrire_et_emettre_sont_des_appels_libres() {
        let (w, e) = (temoin_posture_w(), TEMOIN_POSTURE_ECRIVAIN);
        let cas: Vec<(&str, String, &str)> = vec![
            // écrire
            ("écriture par un chemin", format!("fn ecrit_essai(a: &str) {{\n    let _ = crate::backup::{e}(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai"),
            ("écriture dans une macro", format!("fn ecrit_essai(a: &str) {{\n    assert!({e}(a, b, None, None).is_ok());\n}}\n"), "accusé sous ecrit_essai"),
            ("écriture en argument", format!("fn ecrit_essai(a: &str) {{\n    drop(Some({e}(a, b, None, None)));\n}}\n"), "accusé sous ecrit_essai"),
            ("écriture par un identifiant brut", format!("fn ecrit_essai(a: &str) {{\n    let _ = r#{e}(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai"),
            ("appel de méthode homonyme", format!("fn f(a: &str) {{\n    let _ = client.{e}(a, b);\n}}\n"), "aucun écrivain"),
            ("simple mention", format!("fn f(a: &str) {{\n    let g = {e};\n    let h = Some({e});\n}}\n"), "aucun écrivain"),
            ("chaîne et commentaires", format!("fn f(a: &str) {{\n    let t = \"{e}(a)\";\n    // {e}(a)\n    /* {e}(a) */\n}}\n"), "aucun écrivain"),
            ("déclaration sans corps dans un trait", format!("trait Sauvegarde {{\n    fn {e}(&self, a: &str);\n}}\n"), "aucun écrivain"),
            // émettre
            ("émission par un chemin", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    crate::x::signal_posture_essai(&c); self::signal_exercice_essai(&c);\n}}\n"), "acquitté sous ecrit_essai"),
            ("émission dans une macro et en argument", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    assert!(signal_posture_essai(&c)); drop(Some(signal_exercice_essai(&c)));\n}}\n"), "acquitté sous ecrit_essai"),
            ("émission par une fonction qui émet", format!("fn relais() {{ signal_posture_essai(&c); signal_exercice_essai(&c); }}\nfn ecrit_essai(a: &str) {{\n    {w}\n    relais();\n}}\n"), "acquitté sous ecrit_essai"),
            ("émission par une fonction au nom brut", format!("fn r#relais() {{ signal_posture_essai(&c); signal_exercice_essai(&c); }}\nfn ecrit_essai(a: &str) {{\n    {w}\n    relais();\n}}\n"), "acquitté sous ecrit_essai"),
            ("appels de méthode homonymes", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    c.signal_posture_essai(); c.signal_exercice_essai();\n}}\n"), "accusé sous ecrit_essai"),
            ("simples mentions", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    let g = signal_posture_essai; let h = Some(signal_exercice_essai);\n}}\n"), "accusé sous ecrit_essai"),
            ("chaînes et commentaires", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    let t = \"signal_posture_essai(&c)\";\n    // signal_exercice_essai(&c);\n    /* signal_posture_essai(&c); */\n}}\n"), "accusé sous ecrit_essai"),
            ("déclarations dans une macro", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    m!(fn signal_posture_essai(c: &C); fn signal_exercice_essai(c: &C););\n}}\n"), "accusé sous ecrit_essai"),
            ("une seule émission", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    signal_exercice_essai(&c);\n}}\n"), "accusé sous ecrit_essai sans signal_posture_essai"),
            // les arguments d'un attribut : un appel n'y émet pas, le nom d'un écrivain y écrit
            ("signaux appelés dans un attribut", format!("#[m(signal_posture_essai(&c), signal_exercice_essai(&c))]\nfn ecrit_essai(a: &str) {{\n    {w}\n}}\n"), "accusé sous ecrit_essai"),
            ("signaux appelés dans un attribut intérieur", format!("fn ecrit_essai(a: &str) {{\n    #![m(signal_posture_essai(&c), signal_exercice_essai(&c))]\n    {w}\n}}\n"), "accusé sous ecrit_essai"),
            ("signaux appelés dans l'attribut d'une instruction", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    #[m(signal_posture_essai(&c), signal_exercice_essai(&c))]\n    let x = 1;\n}}\n"), "accusé sous ecrit_essai"),
            ("émission dans un tableau, qui n'est pas un attribut", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    let _ = [signal_posture_essai(&c), signal_exercice_essai(&c)];\n}}\n"), "acquitté sous ecrit_essai"),
            ("émission dans `vec![…]`, qui n'est pas un attribut", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    let _ = vec![signal_posture_essai(&c), signal_exercice_essai(&c)];\n}}\n"), "acquitté sous ecrit_essai"),
            ("émission dans le `#(…)` d'une invocation, qui n'est pas un attribut", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    q! {{ #(signal_posture_essai(&c); signal_exercice_essai(&c);) }}\n}}\n"), "acquitté sous ecrit_essai"),
            ("écriture appelée dans un attribut", format!("fn ecrit_essai(a: &str) {{\n    {TEMOIN_POSTURE_SIG}\n}}\n#[m({e}(a, b, None, None))]\nfn ecrit_attribut(a: &str) {{}}\n"), "accusé sous ecrit_attribut"),
        ];
        assert_eq!(cas.len(), 24, "la table des appels a perdu sa matière");
        temoin_posture_table(&cas);
    }

    /// Une source que l'analyseur REFUSE, ou dont il rend une construction telle quelle sans la
    /// structurer, fait REFUSER DE CONCLURE en nommant le fichier, la ligne, la colonne et l'erreur —
    /// jamais un fichier sauté, jamais un découpage approximatif. Les HUIT genres de construction que
    /// l'analyseur peut rendre telle quelle ont chacun leur ligne (élément, élément d'`impl`, élément de
    /// trait, élément `extern`, expression, type, motif, borne) : les cinq derniers ne s'écrivent qu'en
    /// syntaxe instable, que le compilateur stable refuse, mais une fonction qu'ils cacheraient ne doit
    /// pas plus être imputée à son voisin.
    #[test]
    fn posture_une_source_que_l_analyseur_ne_structure_pas_refuse_de_conclure() {
        let (w, e, s) = (temoin_posture_w(), TEMOIN_POSTURE_ECRIVAIN, TEMOIN_POSTURE_SIG);
        let verbatim_trait = format!("refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; \
            la première : ligne 2, colonne 5 : élément de trait `pub fn ecrit_essai (& self , a : & str) {{ let _ = {e} (a , b , None , None) ; }}`");
        let verbatim_extern = format!("refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; \
            la première : ligne 6, colonne 5 : élément `extern` `fn f () {{ let _ = {e} (a , b , None , None) ; }}`");
        let cas: Vec<(&str, String, &str)> = vec![
            ("c02 : fonction imbriquée jamais refermée", format!("fn emet_tout() {{\n    fn ecrit_essai(a: &str) {{\n        {w}\n}}\n"),
                "refus de conclure : essai.rs : ligne 1, colonne 16 : l'analyseur syntaxique refuse la source : cannot parse string into token stream"),
            ("c03 : chaîne brute mal refermée", "fn a() {\n    let s = r##\"x\"#;\n}\n".to_string(),
                "refus de conclure : essai.rs : ligne 2, colonne 13 : l'analyseur syntaxique refuse la source : cannot parse string into token stream"),
            ("c04 : accolade fermante en trop", "fn a() { } }\n".to_string(),
                "refus de conclure : essai.rs : ligne 1, colonne 12 : l'analyseur syntaxique refuse la source : cannot parse string into token stream"),
            ("commentaire jamais refermé", "fn a() {\n    /* ouvert\n}\n".to_string(),
                "refus de conclure : essai.rs : ligne 2, colonne 5 : l'analyseur syntaxique refuse la source : cannot parse string into token stream"),
            ("chaîne jamais refermée", "fn a() {\n    let s = \"ouverte\n}\n".to_string(),
                "refus de conclure : essai.rs : ligne 2, colonne 13 : l'analyseur syntaxique refuse la source : cannot parse string into token stream"),
            ("en-tête jamais ouvert", format!("fn a(\n    x: u8,\nfn ecrit_essai() {{\n    {w}\n}}\n"),
                "refus de conclure : essai.rs : ligne 1, colonne 5 : l'analyseur syntaxique refuse la source : cannot parse string into token stream"),
            ("motif absent", "fn a() {\n    let = 1;\n}\n".to_string(),
                "refus de conclure : essai.rs : ligne 2, colonne 9 : l'analyseur syntaxique refuse la source : expected one of: identifier, `::`, `<`, `_`, literal, `const`, `ref`, `mut`, `&`, parentheses, square brackets, `..`, `const`"),
            ("type rendu absent", "fn a() -> {\n}\n".to_string(),
                "refus de conclure : essai.rs : ligne 1, colonne 11 : l'analyseur syntaxique refuse la source : expected one of: `for`, parentheses, `fn`, `unsafe`, `extern`, identifier, `::`, `<`, `dyn`, square brackets, `*`, `&`, `!`, `impl`, `_`, lifetime"),
            ("fonction sans corps à la racine", format!("fn sans_corps();\nfn ecrit_essai(a: &str) {{\n    {w}\n}}\n"),
                "refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; la première : ligne 1, colonne 1 : élément `fn sans_corps () ;`"),
            ("méthode avec corps dans un trait, portant une visibilité", format!("trait T {{\n    pub fn ecrit_essai(&self, a: &str) {{ {w} }}\n}}\n"),
                verbatim_trait.as_str()),
            ("méthode sans corps dans un `impl`", "impl S {\n    fn sans_corps(&self);\n}\n".to_string(),
                "refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; la première : ligne 2, colonne 5 : élément d'`impl` `fn sans_corps (& self) ;`"),
            ("élément `extern` à corps", format!("{}extern \"C\" {{\n    fn f() {{ {w} }}\n}}\n", temoin_posture_emet_tout()), verbatim_extern.as_str()),
            ("expression `become` qui cache une fonction", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    become {{ fn aide() {{ {s} }} 0 }};\n}}\n"), "refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; la première : ligne 3, colonne 5 : expression `become { fn aide () { signal_posture_essai (& c) ; signal_exercice_essai (& c) ; } 0 }`"),
            ("type `dyn*`", format!("fn ecrit_essai(a: &dyn* Tr) {{\n    {w}\n}}\n"), "refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; la première : ligne 1, colonne 20 : type `dyn * Tr`"),
            ("motif `box`", format!("fn ecrit_essai(a: &str) {{\n    let box x = a;\n    {w}\n}}\n"), "refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; la première : ligne 2, colonne 9 : motif `box x`"),
            ("borne `const`", format!("fn ecrit_essai<T: const Tr>(a: T) {{\n    {w}\n}}\n"), "refus de conclure : essai.rs : l'analyseur rend 1 construction(s) telle(s) quelle(s), sans la structurer ; la première : ligne 1, colonne 19 : borne `const Tr`"),
        ];
        assert_eq!(cas.len(), 16, "la table des refus a perdu sa matière");
        temoin_posture_table(&cas);
    }

    /// Le corpus de production nomme chaque fichier par son CHEMIN sous `src/` : plusieurs modules
    /// s'appellent `mod.rs`, et un refus ou une accusation qui ne dirait que « mod.rs » ne désignerait
    /// aucun fichier.
    #[test]
    fn posture_le_corpus_de_production_nomme_chaque_fichier_par_son_chemin() {
        let noms: Vec<String> = posture_corpus_de_production().into_iter().map(|(n, _)| n).collect();
        let modules: Vec<&String> = noms.iter().filter(|n| n.ends_with("mod.rs")).collect();
        assert!(modules.len() >= 2, "le corpus ne porte que {} `mod.rs` : le témoin ne juge rien", modules.len());
        let uniques: std::collections::BTreeSet<&String> = noms.iter().collect();
        assert_eq!(uniques.len(), noms.len(), "deux fichiers de production portent le même nom dans le corpus : {modules:?}");
        assert!(noms.iter().any(|n| n == "server/mod.rs") && noms.iter().any(|n| n == "backup/mod.rs") && noms.iter().any(|n| n == "main.rs"),
            "les noms ne sont pas les chemins sous `src/` : {modules:?}");
        assert!(!noms.iter().any(|n| n.starts_with("tests/") || n.ends_with("/tests.rs")), "un fichier de test est entré dans le corpus de production");
    }

    /// Le verdict accuse par `muets()` — l'étape que la garde de production affirme vide — l'écrivain à qui
    /// il ne manque qu'UN signal, en nommant ce signal, et n'y nomme pas l'écrivain qui les atteint tous.
    #[test]
    fn posture_le_verdict_accuse_l_ecrivain_partiel_et_acquitte_le_complet() {
        let w = temoin_posture_w();
        let source = format!("fn partiel(a: &str) {{\n    {w}\n    signal_exercice_essai(&c);\n}}\nfn complet(a: &str) {{\n    {w}\n    {TEMOIN_POSTURE_SIG}\n}}\n");
        let corpus = vec![("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string()), ("essai.rs".to_string(), source)];
        let v = temoin_posture_des_ecrivains(&corpus).expect("source d'essai lisible");
        let noms: Vec<&str> = v.ecrivains.iter().map(|(_, n, _)| n.as_str()).collect();
        assert_eq!(noms, vec!["partiel", "complet"], "les deux écrivains d'essai doivent être trouvés, sinon le témoin ne juge rien");
        assert_eq!(v.muets(), vec!["essai.rs::partiel n'atteint pas : signal_posture_essai".to_string()],
            "muets() doit accuser l'écrivain partiel du seul signal qu'il n'atteint pas, et taire l'écrivain complet");
    }

    /// Une source INCLUSE par `include!` est lue et jugée comme une source de production, nommée par le
    /// fichier qui l'inclut et l'expression de chemin ; un site dont l'expression n'est pas une inclusion
    /// connue fait refuser de conclure en nommant le fichier et la position ; une inclusion connue
    /// qu'aucun site n'atteint est nommée par le verdict. La table de production se lit sur son site réel.
    #[test]
    fn posture_une_source_incluse_est_lue_et_jugee() {
        let w = temoin_posture_w();
        let inclusion_qui_ecrit = format!("fn ecrit_inclus(a: &str) {{\n    {w}\n}}\n");
        let table: [(&str, &str); 1] = [(r#""essai_inclus.rs""#, inclusion_qui_ecrit.as_str())];
        let signaux = ("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string());
        let juge = |source: &str| posture_des_ecrivains_selon(&[signaux.clone(), ("essai.rs".to_string(), source.to_string())],
            &PostureTables { inclusions: &table, ecrivains_interieurs: &[], nommes_par_l_ecrivain: &[] });
        // L'inclusion connue est lue : ce qu'elle écrit est accusé sous son nom, dans le fichier qui la nomme.
        let v = juge("fn f() {}\ninclude!(\"essai_inclus.rs\");\n").expect("inclusion connue");
        assert_eq!(v.muets(), vec![r#"essai.rs > include!("essai_inclus.rs")::ecrit_inclus n'atteint pas : signal_posture_essai, signal_exercice_essai"#.to_string()],
            "la source incluse n'a pas été jugée comme une source de production");
        assert!(v.inclusions_non_atteintes.is_empty(), "l'inclusion atteinte est dite non atteinte : {:?}", v.inclusions_non_atteintes);
        // Un site inconnu, au niveau des éléments puis dans une fonction et par un chemin : refus de conclure.
        assert_eq!(juge("fn f() {}\ninclude!(\"autre.rs\");\n").err().as_deref(),
            Some(r#"essai.rs : ligne 2, colonne 1 : `include!("autre.rs")` inclut une source que le corpus ne lit pas"#));
        assert_eq!(juge("fn f() -> u8 {\n    std::include!(\"autre.rs\")\n}\n").err().as_deref(),
            Some(r#"essai.rs : ligne 2, colonne 10 : `include!("autre.rs")` inclut une source que le corpus ne lit pas"#));
        // Une inclusion connue qu'aucun site n'atteint est nommée ; un commentaire ou une chaîne n'est pas un site.
        let v = juge("fn f() {}\n").expect("source d'essai lisible");
        assert_eq!(v.inclusions_non_atteintes, vec![r#""essai_inclus.rs""#.to_string()], "une inclusion que rien n'atteint n'est pas nommée");
        let v = juge(r#"// include!("autre.rs");
const T: &str = "include!(\"autre.rs\")";
"#).expect("ni un commentaire ni une chaîne ne sont un site");
        assert_eq!(v.inclusions_non_atteintes, vec![r#""essai_inclus.rs""#.to_string()]);
        // La table de PRODUCTION, sur son site réel (`soql_glue.rs`) : le site est connu et la source incluse se lit.
        let site = r#"include!(concat!(env!("OUT_DIR"), "/cim_config_version.rs"));
"#;
        let v = temoin_posture_des_ecrivains(&[signaux.clone(), ("soql_glue.rs".to_string(), site.to_string())])
            .expect("le site réel d'`include!` est une inclusion connue et sa source se lit");
        assert!(v.inclusions_non_atteintes.is_empty() && v.ecrivains.is_empty(),
            "site réel : inclusions non atteintes {:?}, écrivains {:?}", v.inclusions_non_atteintes, v.ecrivains);
    }

    /// L'écrivain d'essai `backup_compressed`, qui délègue l'écriture à `ecrire_interieur_essai` par
    /// l'instruction `fin`, suivi des sources `plus`.
    fn temoin_posture_enveloppe(fin: &str, plus: &str) -> String {
        format!("pub(crate) fn {TEMOIN_POSTURE_ECRIVAIN}(a: &str, b: &str) -> R {{\n    let cle = lire_la_cle();\n    {fin}\n}}\n\
            pub(crate) fn ecrire_interieur_essai(a: &str, b: &str, cle: &K) -> R {{\n    ecrire(a, b, cle)\n}}\n{plus}")
    }
    /// L'écrivain intérieur d'essai, épinglé.
    const TEMOIN_POSTURE_INTERIEUR: &[&str] = &["ecrire_interieur_essai"];
    /// L'ensemble nommé de l'écrivain nominal : son seul appel d'un nom du corpus d'essai, l'écrivain intérieur.
    const TEMOIN_POSTURE_NOMMES: &[&str] = &["ecrire_interieur_essai(…)"];

    /// Un écrivain INTÉRIEUR ÉPINGLÉ : un appelant direct est un écrivain jugé sous son nom, accusé sans les
    /// signaux et acquitté avec ; l'écrivain lui-même ne l'est pas ; une fonction portée par `#[cfg(test)]`,
    /// absente du programme livré, ne l'est pas ; une définition de macro, un statique (au niveau du fichier
    /// ou dans une fonction) qui l'appellent sont accusés, comme une fonction qui écrit son nom dans une
    /// invocation de macro. L'épingle est tenue : un nom épinglé qu'aucune fonction du corpus ne définit,
    /// ou un écrivain qui ne nomme aucun écrivain intérieur épinglé, fait refuser de conclure.
    #[test]
    fn posture_un_appel_direct_de_l_ecrivain_interieur_est_une_ecriture() {
        let (e, s) = (TEMOIN_POSTURE_ECRIVAIN, TEMOIN_POSTURE_SIG);
        let nominale = temoin_posture_enveloppe("ecrire_interieur_essai(a, b, &cle)", "");
        let direct = "fn sauvegarde_directe(a: &str) {\n    let _ = ecrire_interieur_essai(a, b, &k);\n}\n";
        let x = "let _ = ecrire_interieur_essai(a, b, &k);";
        let cas: Vec<(&str, String, &str)> = vec![
            ("appel direct, sans les signaux", format!("{nominale}{direct}"), "accusé sous sauvegarde_directe"),
            ("appel direct par un chemin, avec les signaux",
                format!("{nominale}fn sauvegarde_directe(a: &str) {{\n    let _ = crate::backup::ecrire_interieur_essai(a, b, &k);\n    {s}\n}}\n"),
                "acquitté sous sauvegarde_directe"),
            ("appel direct dans une fonction portée par `#[cfg(test)]`", format!("{nominale}#[cfg(test)]\n{direct}"), "aucun écrivain"),
            ("appel direct dans une fonction portée par un autre `#[cfg(…)]`", format!("{nominale}#[cfg(unix)]\n#[inline]\n{direct}"), "accusé sous sauvegarde_directe"),
            ("l'écrivain et son intérieur seuls", nominale.clone(), "aucun écrivain"),
            ("un appelant de l'écrivain et un appelant de l'intérieur",
                format!("{nominale}fn par_l_ecrivain(a: &str) {{\n    let _ = {e}(a, b);\n}}\n{direct}"),
                "accusé sous par_l_ecrivain ; accusé sous sauvegarde_directe"),
            ("une définition de macro qui appelle l'écrivain intérieur", format!("{nominale}macro_rules! w {{ () => {{ {x} }} }}\n"), "accusé sous macro_rules! w, ligne 8"),
            ("un statique qui appelle l'écrivain intérieur", format!("{nominale}static S: LazyLock<()> = LazyLock::new(|| {{ {x} }});\n"), "accusé sous (hors fonction)"),
            ("un statique dans une fonction, qui appelle l'écrivain intérieur",
                format!("{nominale}fn f() {{\n    static S: LazyLock<()> = LazyLock::new(|| {{ {x} }});\n}}\n"), "accusé sous (hors fonction)"),
            ("le nom de l'écrivain intérieur dans une invocation de macro",
                format!("{nominale}fn sauvegarde_directe(a: &str) {{\n    let _ = appeler!(ecrire_interieur_essai);\n}}\n"), "accusé sous sauvegarde_directe"),
            ("m1b : le nom de l'écrivain intérieur dans une définition de macro, les parenthèses à l'invocation",
                format!("{nominale}macro_rules! chemin {{ () => {{ ecrire_interieur_essai }} }}\nfn sauvegarde_directe(a: &str) {{\n    let _ = chemin!()(a, b, &k);\n}}\n"),
                "accusé sous macro_rules! chemin, ligne 8"),
        ];
        assert_eq!(cas.len(), 11, "la table de l'écrivain intérieur a perdu sa matière");
        temoin_posture_table_selon(&cas, TEMOIN_POSTURE_INTERIEUR, TEMOIN_POSTURE_NOMMES);
        // L'épingle tenue, par la même voie.
        assert_eq!(temoin_posture_verdict_selon(direct, TEMOIN_POSTURE_INTERIEUR, &[]),
            "refus de conclure : `ecrire_interieur_essai`, écrivain intérieur épinglé, n'est défini par aucune fonction du corpus : renommé ou disparu, l'épingle ne désigne plus rien",
            "un écrivain intérieur épinglé qu'aucune fonction ne définit doit faire refuser de conclure");
        assert_eq!(temoin_posture_verdict_selon(&format!("{nominale}{direct}"), &["ecrire_interieur_renomme"], TEMOIN_POSTURE_NOMMES),
            "refus de conclure : `ecrire_interieur_renomme`, écrivain intérieur épinglé, n'est défini par aucune fonction du corpus : renommé ou disparu, l'épingle ne désigne plus rien",
            "un écrivain intérieur épinglé renommé doit faire refuser de conclure en nommant le nom épinglé");
        assert_eq!(temoin_posture_verdict_selon(&format!("{nominale}{direct}"), &[], TEMOIN_POSTURE_NOMMES),
            "refus de conclure : `backup_compressed` ne nomme aucun écrivain intérieur épinglé ([]) : l'épingle ne dit plus à quelle fonction elle délègue l'écriture",
            "une épingle vide alors que l'écrivain est au corpus doit faire refuser de conclure");
        assert_eq!(temoin_posture_verdict_selon(&format!("{nominale}fn autre() {{}}\n{direct}"), &["autre"], TEMOIN_POSTURE_NOMMES),
            "refus de conclure : `backup_compressed` ne nomme aucun écrivain intérieur épinglé ([\"autre\"]) : l'épingle ne dit plus à quelle fonction elle délègue l'écriture",
            "un écrivain intérieur épinglé que l'écrivain ne nomme pas doit faire refuser de conclure");
    }

    /// Une DÉFINITION de macro est SA PROPRE unité, nommée d'après la macro et sa ligne, jugée sur ses seuls
    /// jetons : elle n'emprunte les signaux de personne — ni d'une autre définition, ni d'un statique, ni d'un
    /// appel au niveau des éléments, ni de la fonction qui l'entoure ou qui l'invoque —, et si elle écrit,
    /// ses propres signaux ne l'acquittent pas non plus : le bras que choisit l'invocation, et la résolution
    /// des noms au site d'appel, décident de ce que son expansion exécute. Accuser est donc le seul verdict
    /// sûr. Deux définitions du même nom dans un fichier sont deux unités ; aucune n'entre dans les émetteurs.
    #[test]
    fn posture_une_definition_de_macro_est_sa_propre_unite() {
        let (e, s, emet_tout) = (TEMOIN_POSTURE_ECRIVAIN, TEMOIN_POSTURE_SIG, temoin_posture_emet_tout());
        let ecrit = format!("{e}(a, b, None, None)");
        let table: Vec<(&str, String, &str)> = vec![
            ("deux définitions du même nom dans deux fonctions, l'une émet, l'autre écrit",
                format!("fn emet_tout() {{\n    macro_rules! w {{ () => {{ {s} }} }}\n    w!();\n}}\nfn ecrit_essai(a: &str) {{\n    macro_rules! w {{ () => {{ {ecrit} }} }}\n    w!();\n}}\n"),
                "accusé sous macro_rules! w, ligne 6"),
            ("une définition qui écrit dans une fonction, une définition qui émet au niveau des éléments",
                format!("macro_rules! signaler {{ () => {{ {s} }} }}\nfn emet_tout() {{\n    signaler!();\n}}\nfn ecrit_essai(a: &str) {{\n    macro_rules! w {{ () => {{ {ecrit} }} }}\n    w!();\n}}\n"),
                "accusé sous macro_rules! w, ligne 6"),
            ("une définition qui écrit dans une fonction, un statique qui appelle un émetteur",
                format!("{emet_tout}static S: LazyLock<()> = LazyLock::new(|| emet_tout());\nfn ecrit_essai(a: &str) {{\n    macro_rules! w {{ () => {{ {ecrit} }} }}\n    w!();\n}}\n"),
                "accusé sous macro_rules! w, ligne 7"),
            ("une définition qui écrit, un appel de macro au niveau des éléments qui émet",
                format!("m! {{ {s} }}\n{emet_tout}macro_rules! w {{ () => {{ {ecrit} }} }}\n"),
                "accusé sous macro_rules! w, ligne 6"),
            ("une définition qui écrit, dans la fonction qui l'invoque et qui émet",
                format!("fn ecrit_essai(a: &str) {{\n    macro_rules! w {{ () => {{ {ecrit} }} }}\n    w!();\n    {s}\n}}\n"),
                "accusé sous macro_rules! w, ligne 2"),
            ("une définition qui porte l'écriture ET les deux signaux dans ses propres jetons",
                format!("{emet_tout}macro_rules! w {{ () => {{ {ecrit}; {s} }} }}\n"),
                "accusé sous macro_rules! w, ligne 5"),
            ("une définition à deux bras, écrire et signaler, invoquée pour écrire",
                format!("macro_rules! w {{\n    (ecrire) => {{ {ecrit} }};\n    (signaler) => {{ {s} }};\n}}\nfn ecrit_essai(a: &str) {{\n    w!(ecrire);\n}}\n"),
                "accusé sous macro_rules! w, ligne 1"),
            ("deux définitions du même nom au niveau des éléments, qui écrivent toutes deux",
                format!("macro_rules! w {{ () => {{ {ecrit} }} }}\nmacro_rules! w {{ () => {{ {ecrit}; {s} }} }}\n"),
                "accusé sous macro_rules! w, ligne 1 ; accusé sous macro_rules! w, ligne 2"),
            ("deux définitions du même nom, seule la seconde écrit",
                format!("macro_rules! w {{ () => {{ {s} }} }}\nfn f() {{\n    macro_rules! w {{ () => {{ {ecrit} }} }}\n}}\n"),
                "accusé sous macro_rules! w, ligne 3"),
            ("une définition qui n'écrit pas", format!("{emet_tout}macro_rules! w {{ () => {{ {s} }} }}\n"), "aucun écrivain"),
        ];
        assert_eq!(table.len(), 10, "la table des définitions de macro a perdu sa matière");
        temoin_posture_table(&table);
        let noms: Vec<String> = posture_unites("macro_rules! w { () => {} }\nfn f() {\n    macro_rules! w { () => {} }\n}\n")
            .expect("source d'essai lisible").unites.into_iter().map(|u| u.nom).collect();
        assert_eq!(noms, vec!["(hors fonction)".to_string(), "f".to_string(), "macro_rules! w, ligne 1".to_string(), "macro_rules! w, ligne 3".to_string()],
            "deux définitions du même nom doivent être deux unités, nommées par leur ligne");
        let corpus = vec![("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string()),
            ("essai.rs".to_string(), format!("macro_rules! relais {{ () => {{ signal_posture_essai(&c) }} }}\n{emet_tout}"))];
        let v = temoin_posture_des_ecrivains(&corpus).expect("source d'essai lisible");
        let em = &v.emetteurs.iter().find(|(s, _)| s == "signal_posture_essai").expect("signal d'essai dérivé").1;
        assert_eq!(em, &vec!["signal_posture_essai".to_string(), "emet_tout".to_string()],
            "une définition de macro est entrée dans les émetteurs : elle n'est appelable par personne");
    }

    /// `muets()` — l'étape que la garde de production affirme vide — nomme chaque écrivain accusé SOUS SON
    /// FICHIER, avec les signaux qui lui manquent écrits en entier : à qui ne manque que le SECOND signal
    /// comme à qui ne manque que le premier ; un homonyme acquitté d'un autre fichier ne le cache pas, qu'il
    /// le précède ou le suive dans le corpus.
    #[test]
    fn posture_muets_nomme_chaque_accuse_sous_son_fichier() {
        let (w, s) = (temoin_posture_w(), TEMOIN_POSTURE_SIG);
        let muets = |fichiers: Vec<(&str, &String)>| -> Vec<String> {
            let mut corpus = vec![("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string())];
            corpus.extend(fichiers.into_iter().map(|(f, src)| (f.to_string(), src.clone())));
            temoin_posture_des_ecrivains(&corpus).expect("sources d'essai lisibles").muets()
        };
        let complet = format!("fn ecrit(a: &str) {{\n    {w}\n    {s}\n}}\n");
        let sans_le_second = format!("fn ecrit(a: &str) {{\n    {w}\n    signal_posture_essai(&c);\n}}\n");
        let sans_le_premier = format!("fn ecrit(a: &str) {{\n    {w}\n    signal_exercice_essai(&c);\n}}\n");
        let muet = format!("fn ecrit(a: &str) {{\n    {w}\n}}\n");
        assert_eq!(muets(vec![("a.rs", &sans_le_second)]), vec!["a.rs::ecrit n'atteint pas : signal_exercice_essai".to_string()],
            "l'écrivain à qui ne manque que le SECOND signal doit être accusé, et ce signal nommé");
        assert_eq!(muets(vec![("a.rs", &sans_le_premier)]), vec!["a.rs::ecrit n'atteint pas : signal_posture_essai".to_string()],
            "l'écrivain à qui ne manque que le PREMIER signal doit être accusé, et ce signal nommé");
        assert_eq!(muets(vec![("a.rs", &complet), ("b.rs", &muet)]),
            vec!["b.rs::ecrit n'atteint pas : signal_posture_essai, signal_exercice_essai".to_string()],
            "un homonyme acquitté qui précède l'accusé ne doit pas le cacher");
        assert_eq!(muets(vec![("a.rs", &muet), ("b.rs", &complet)]),
            vec!["a.rs::ecrit n'atteint pas : signal_posture_essai, signal_exercice_essai".to_string()],
            "un homonyme acquitté qui suit l'accusé ne doit pas le cacher");
        assert_eq!(muets(vec![("a.rs", &complet), ("b.rs", &sans_le_second)]), vec!["b.rs::ecrit n'atteint pas : signal_exercice_essai".to_string()],
            "un homonyme acquitté ne doit pas cacher l'accusé à qui ne manque que le second signal");
        assert_eq!(muets(vec![("a.rs", &muet), ("b.rs", &sans_le_second)]),
            vec!["a.rs::ecrit n'atteint pas : signal_posture_essai, signal_exercice_essai".to_string(), "b.rs::ecrit n'atteint pas : signal_exercice_essai".to_string()],
            "deux homonymes accusés doivent l'être chacun sous son fichier");
        temoin_posture_juge("il ne manque que le second signal", &format!("fn ecrit_essai(a: &str) {{\n    {w}\n    signal_posture_essai(&c);\n}}\n"),
            "accusé sous ecrit_essai sans signal_exercice_essai");
    }

    /// Le refus attendu quand l'ensemble nommé de l'écrivain change, ÉCRIT ICI (jamais lu dans le code jugé) :
    /// `entrees` et `sorties` sont les listes telles que le verdict les affiche.
    fn temoin_posture_change(entrees: &str, sorties: &str) -> String {
        format!("refus de conclure : les mentions que fait `backup_compressed` des noms du corpus ont changé — \
            entrées : {entrees} ; sorties : {sorties} : une entrée peut écrire l'archive à sa place (un humain dit si elle l'écrit, et l'épingle), \
            une sortie dit que l'ensemble nommé ne décrit plus son corps")
    }
    /// Le refus attendu quand UNE mention entre dans l'ensemble nommé, et qu'aucune n'en sort.
    fn temoin_posture_entre(mention: &str) -> String {
        temoin_posture_change(&format!("[\"{mention}\"]"), "[]")
    }
    /// Juge chaque ligne (étiquette, source, ensemble nommé, attendu) avec l'écrivain intérieur d'essai épinglé,
    /// et nomme TOUS les écarts à la fois.
    fn temoin_posture_table_des_mentions(cas: &[(&str, String, &[&str], String)]) {
        let ecarts: Vec<String> = cas.iter().filter_map(|(etiquette, source, nommes, attendu)| {
            let lu = temoin_posture_verdict_selon(source, TEMOIN_POSTURE_INTERIEUR, nommes);
            (lu != *attendu).then(|| format!("{etiquette} :\n    attendu : {attendu}\n    lu      : {lu}\n    source  : {source:?}"))
        }).collect();
        assert!(ecarts.is_empty(), "{} verdict(s) inattendu(s) :\n{}", ecarts.len(), ecarts.join("\n"));
    }
    /// Un appelant direct de l'écrivain intérieur, qui n'émet rien : accusé quand l'épingle est tenue.
    const TEMOIN_POSTURE_DIRECT: &str = "fn sauvegarde_directe(a: &str) {\n    let _ = ecrire_interieur_essai(a, b, &k);\n}\n";
    /// L'instruction `x` puis l'appel de l'écrivain intérieur, en fin de corps de l'écrivain d'essai.
    fn temoin_posture_puis_l_interieur(x: &str) -> String {
        format!("{x}\n    ecrire_interieur_essai(a, b, &cle)")
    }
    /// Une fonction du corpus d'essai qui n'est pas épinglée, puis l'appelant direct.
    fn temoin_posture_autre() -> String {
        format!("pub(crate) fn ecrire_autre(a: &str) -> R {{\n    ecrire(a)\n}}\n{TEMOIN_POSTURE_DIRECT}")
    }

    /// Les mentions que fait l'écrivain des noms du corpus sont un ENSEMBLE NOMMÉ, jugé dans les deux sens : une
    /// fonction neuve qu'il appelle, ou qu'il passe comme valeur (chemin en argument, `&f`, turbofish), une
    /// méthode du corpus, une fonction ou un statique déclarés en lui, un nom local homonyme d'une fonction du
    /// corpus font refuser de conclure en nommant la mention ENTRÉE ; une mention qu'il ne fait plus, en la
    /// nommant SORTIE. Une valeur passée en argument est une forme de mention, retenue une fois listée ; un
    /// appel par turbofish est un appel ; un appel de méthode qui ne nomme aucun nom du corpus ne change rien.
    #[test]
    fn posture_ce_que_nomme_l_ecrivain_est_un_ensemble_nomme_juge_dans_les_deux_sens() {
        let n = TEMOIN_POSTURE_NOMMES;
        let (change, entre, env, direct) = (temoin_posture_change, temoin_posture_entre, temoin_posture_enveloppe, TEMOIN_POSTURE_DIRECT);
        let accuse = || "accusé sous sauvegarde_directe".to_string();
        let appliquer = format!("pub(crate) fn appliquer<F: Fn(&str, &str) -> R>(f: F, a: &str, b: &str) -> R {{\n    f(a, b)\n}}\n{direct}");
        let journaliser = format!("pub(crate) fn journaliser<T>(r: T) -> T {{\n    r\n}}\n{direct}");
        let relayer = |corps: &str| format!("pub(crate) fn relayer(a: &str, b: &str, cle: &K) -> R {{\n    {corps}\n}}\n{direct}");
        let nouvel = format!("fn nouvel_ecrivain(a: &str) -> R {{\n    R\n}}\n{direct}");
        let methode_cle = format!("impl K {{\n    fn cle(&self) -> u8 {{\n        0\n    }}\n}}\n{direct}");
        // Un relais qui appelle l'écrivain intérieur à sa place : le relais entre, l'écrivain intérieur sort.
        let relais = change("[\"relayer(…)\"]", "[\"ecrire_interieur_essai(…)\"]");
        // L'écrivain intérieur passé comme valeur, sans être appelé : la valeur entre, l'appel sort.
        let valeur = |avec: &str| change(&format!("[{avec}]"), "[\"ecrire_interieur_essai(…)\"]");
        let cas: Vec<(&str, String, &[&str], String)> = vec![
            ("nominal", env("ecrire_interieur_essai(a, b, &cle)", direct), n, accuse()),
            ("q3a : l'écrivain intérieur passé par chemin en argument d'une fonction du corpus", env("appliquer(ecrire_interieur_essai, a, b)", &appliquer), n,
                valeur("\"appliquer(…)\", \"ecrire_interieur_essai\"")),
            ("q3a2 : idem, par un chemin qualifié", env("appliquer(crate::backup::ecrire_interieur_essai, a, b)", &appliquer), n,
                valeur("\"appliquer(…)\", \"crate::backup::ecrire_interieur_essai\"")),
            ("q3a3 : idem, par référence", env("appliquer(&ecrire_interieur_essai, a, b)", &appliquer), n, valeur("\"appliquer(…)\", \"ecrire_interieur_essai\"")),
            ("q3a4 : idem, en second argument", env("journaliser(a, ecrire_interieur_essai)", &journaliser), n, valeur("\"ecrire_interieur_essai\", \"journaliser(…)\"")),
            ("une fonction du corpus autour de l'appel", env("journaliser(ecrire_interieur_essai(a, b, &cle))", &journaliser), n, entre("journaliser(…)")),
            ("q3b : un relais qui rend l'appel par une valeur nommée", env("relayer(a, b, &cle)", &relayer("let r = ecrire_interieur_essai(a, b, cle);\n    r")), n, relais.clone()),
            ("q3c : un relais qui rend `Ok(…?)`", env("relayer(a, b, &cle)", &relayer("Ok(ecrire_interieur_essai(a, b, cle)?)")), n, relais.clone()),
            ("q3d : un relais qui rend par `return`", env("relayer(a, b, &cle)", &relayer("return ecrire_interieur_essai(a, b, cle);")), n, relais.clone()),
            ("q3e : une fermeture locale homonyme d'une fonction du corpus",
                env("let journaliser = |a: &str, b: &str| ecrire_interieur_essai(a, b, &cle);\n    journaliser(a, b)", &journaliser), n,
                change("[\"journaliser\", \"journaliser(…)\"]", "[]")),
            ("une méthode du corpus", env("moteur.ecrire_moteur(a);\n    ecrire_interieur_essai(a, b, &cle)", &format!("impl M {{\n    fn ecrire_moteur(&self, a: &str) {{}}\n}}\n{direct}")),
                n, entre(".ecrire_moteur(…)")),
            ("une fonction déclarée dans l'écrivain", env("fn interne(a: &str) -> R {\n        nouvel_ecrivain(a)\n    }\n    interne(a);\n    ecrire_interieur_essai(a, b, &cle)", &nouvel),
                n, change("[\"interne(…)\", \"nouvel_ecrivain(…)\"]", "[]")),
            ("un statique déclaré dans l'écrivain", env("static S: LazyLock<R> = LazyLock::new(|| nouvel_ecrivain(\"a\"));\n    ecrire_interieur_essai(a, b, &cle)", &nouvel),
                n, change("[\"S\", \"nouvel_ecrivain(…)\"]", "[]")),
            ("un nom local homonyme d'une méthode du corpus (`&cle`)", env("ecrire_interieur_essai(a, b, &cle)", &methode_cle), n, entre("cle")),
            ("le même, le nom local dans l'ensemble nommé", env("ecrire_interieur_essai(a, b, &cle)", &methode_cle), &["cle", "ecrire_interieur_essai(…)"][..], accuse()),
            ("une valeur passée en argument est retenue une fois listée", env("appliquer(ecrire_interieur_essai, a, b)", &appliquer),
                &["appliquer(…)", "ecrire_interieur_essai"][..], accuse()),
            ("une valeur suivie d'un turbofish est une valeur", env("let f = ecrire_interieur_essai::<K>;\n    f(a, b, &cle)", direct), &["ecrire_interieur_essai"][..], accuse()),
            ("un appel par turbofish est un appel", env("ecrire_interieur_essai::<K>(a, b, &cle)", direct), n, accuse()),
            ("un appel de méthode qui ne nomme aucun nom du corpus", env("ecrire_interieur_essai(a, b, &cle).map_err(|e| e)", direct), n, accuse()),
            ("une mention de l'ensemble que l'écrivain ne fait plus", env("ecrire_interieur_essai(a, b, &cle)", &journaliser), &["ecrire_interieur_essai(…)", "journaliser(…)"][..],
                change("[]", "[\"journaliser(…)\"]")),
            ("l'écrivain absent du corpus", format!("pub(crate) fn ecrire_interieur_essai(a: &str, b: &str, cle: &K) -> R {{\n    ecrire(a, b, cle)\n}}\n{direct}"), n,
                change("[]", "[\"ecrire_interieur_essai(…)\"]")),
        ];
        assert_eq!(cas.len(), 21, "la table de l'ensemble nommé a perdu sa matière");
        temoin_posture_table_des_mentions(&cas);
    }

    /// Une entrée de l'ensemble nommé est une mention SOUS SA FORME, pas un nom nu : un nom déjà présent, mentionné
    /// par un autre chemin (`K::new` à côté de `Vec::new`, un chemin que ne précède aucun identifiant), comme
    /// méthode ou champ d'un nom local (`cle.cle()`, `k.cle`), ou appelé alors qu'il n'était qu'une valeur (`cle(a)`),
    /// est une entrée NEUVE qui fait refuser de conclure en la nommant. Un intervalle (`a..cle`) n'est pas un champ ;
    /// un seul deux-points (`champ: f()`) n'est pas un chemin.
    #[test]
    fn posture_une_mention_de_l_ecrivain_est_jugee_sous_sa_forme() {
        let (entre, env, direct, fin) = (temoin_posture_entre, temoin_posture_enveloppe, TEMOIN_POSTURE_DIRECT, temoin_posture_puis_l_interieur);
        let accuse = || "accusé sous sauvegarde_directe".to_string();
        let tampon = "impl Tampon {\n    fn new() -> Self {\n        Tampon\n    }\n}\n";
        let new_qui_ecrit = "impl K {\n    fn new(a: &str) -> R {\n        ecrire(a)\n    }\n}\n";
        let methode_v = "impl V {\n    fn cle(&self) -> u8 {\n        0\n    }\n}\n";
        let avec_new: &[&str] = &["Vec::new(…)", "ecrire_interieur_essai(…)"];
        let avec_cle: &[&str] = &["cle", "ecrire_interieur_essai(…)"];
        let cas: Vec<(&str, String, &[&str], String)> = vec![
            ("c5c-base : `Vec::new` listé", env(&fin("let v = Vec::new();"), &format!("{tampon}{direct}")), avec_new, accuse()),
            ("c5c : une fonction neuve `new` qui écrit, atteinte par un autre chemin",
                env(&fin("let v = Vec::new();\n    let _ = K::new(a);"), &format!("{tampon}{new_qui_ecrit}{direct}")), avec_new, entre("K::new(…)")),
            ("la même, par un chemin que ne précède aucun identifiant",
                env(&fin("let v = Vec::new();\n    let _ = <K as Tr>::new(a);"), &format!("{tampon}{new_qui_ecrit}{direct}")), avec_new, entre("::new(…)")),
            ("c5d : une méthode neuve `cle` qui écrit, appelée sur le nom local `cle`",
                env(&fin("let _ = cle.cle();"), &format!("{methode_v}impl K {{\n    fn cle(&self) -> R {{\n        ecrire(\"x\")\n    }}\n}}\n{direct}")), avec_cle, entre(".cle(…)")),
            ("un nom déjà présent comme valeur, appelé", env(&fin("let _ = cle(a);"), &format!("{methode_v}{direct}")), avec_cle, entre("cle(…)")),
            ("un nom déjà présent comme valeur, en champ", env(&fin("let _ = k.cle;"), &format!("{methode_v}{direct}")), avec_cle, entre(".cle")),
            ("un intervalle n'est pas un champ", env(&fin("let _ = a..cle;"), &format!("{methode_v}{direct}")), avec_cle, accuse()),
            ("un seul deux-points (champ d'un littéral de structure) n'est pas un chemin",
                env(&fin("let s = S { champ: journaliser(1) };"), &format!("pub(crate) fn journaliser<T>(r: T) -> T {{\n    r\n}}\n{direct}")),
                &["ecrire_interieur_essai(…)", "journaliser(…)"][..], accuse()),
        ];
        assert_eq!(cas.len(), 8, "la table des formes de mention a perdu sa matière");
        temoin_posture_table_des_mentions(&cas);
    }

    /// Un ALIAS qu'un `use … as …` du corpus pose sur un nom du corpus, et que nomme l'écrivain, est RÉSOLU vers ce
    /// qu'il désigne, en chaîne (`<mention> = <nom désigné>`) : au niveau du fichier, dans un module puis par un
    /// chemin, alias d'un alias, alias d'un statique — une entrée neuve, qui fait refuser de conclure en la
    /// nommant, et qui est retenue une fois listée. L'alias d'un nom hors du corpus n'entre pas ; un alias `_`
    /// ne se nomme pas.
    #[test]
    fn posture_un_alias_que_nomme_l_ecrivain_est_resolu_vers_ce_qu_il_designe() {
        let (entre, env, fin) = (temoin_posture_entre, temoin_posture_enveloppe, temoin_posture_puis_l_interieur);
        let (n, autre) = (TEMOIN_POSTURE_NOMMES, temoin_posture_autre());
        let accuse = || "accusé sous sauvegarde_directe".to_string();
        let c6b = env(&fin("let _ = z(a);"), &format!("use crate::x::ecrire_autre as z;\n{autre}"));
        let cas: Vec<(&str, String, &[&str], String)> = vec![
            ("c6b : un alias au niveau du fichier", c6b.clone(), n, entre("z(…) = ecrire_autre")),
            ("c6b2 : un alias dans un module, atteint par un chemin",
                env(&fin("let _ = crate::y::z(a);"), &format!("mod y {{\n    pub(crate) use crate::ecrire_autre as z;\n}}\n{autre}")), n, entre("crate::y::z(…) = ecrire_autre")),
            ("l'alias d'un alias", env(&fin("let _ = z(a);"), &format!("use crate::x::ecrire_autre as y;\nuse crate::w::y as z;\n{autre}")), n, entre("z(…) = ecrire_autre")),
            ("l'alias d'un statique", env(&fin("let _ = &*A;"), &format!("use crate::x::ARCHIVE as A;\nstatic ARCHIVE: LazyLock<R> = LazyLock::new(|| ecrire_autre(\"x\"));\n{autre}")),
                n, entre("A = ARCHIVE")),
            ("l'alias listé dans l'ensemble nommé", c6b, &["ecrire_interieur_essai(…)", "z(…) = ecrire_autre"][..], accuse()),
            ("l'alias d'un nom hors du corpus", env(&fin("let _: Resultat<()> = Ok(());"), &format!("use std::io::Result as Resultat;\n{autre}")), n, accuse()),
            ("un alias `_`", env(&fin("let _ = 1;"), &format!("use crate::x::ecrire_autre as _;\n{autre}")), n, accuse()),
        ];
        assert_eq!(cas.len(), 7, "la table des alias a perdu sa matière");
        temoin_posture_table_des_mentions(&cas);
    }

    /// Un STATIQUE ou une CONSTANTE du corpus que nomme l'écrivain, et dont l'initialiseur n'est pas un littéral,
    /// est un nom du corpus : il entre dans l'ensemble nommé (un initialiseur paresseux qui appelle, une constante
    /// qui porte une fonction, au niveau du fichier, dans un `impl` ou par défaut dans un trait, au nom brut). Une
    /// constante qu'un littéral initialise n'y entre pas ; une constante `_` ne se nomme pas. Un statique ou une
    /// constante que déclarent les jetons d'une macro (`thread_local!`, `lazy_static!`, une `macro_rules!` du
    /// corpus, toute invocation, à toute profondeur de groupe) y entre de même, son initialiseur n'étant pas lu ;
    /// `'static` n'en déclare aucun ; un nom de métavariable (`static $n`) fait refuser de conclure.
    #[test]
    fn posture_un_statique_que_nomme_l_ecrivain_entre_dans_l_ensemble_nomme() {
        let (entre, env, fin) = (temoin_posture_entre, temoin_posture_enveloppe, temoin_posture_puis_l_interieur);
        let (n, autre) = (TEMOIN_POSTURE_NOMMES, temoin_posture_autre());
        let accuse = || "accusé sous sauvegarde_directe".to_string();
        let cas: Vec<(&str, String, &[&str], String)> = vec![
            ("c1b : un statique dont l'initialiseur paresseux appelle",
                env(&fin("let _ = &*ECRIRE;"), &format!("static ECRIRE: LazyLock<R> = LazyLock::new(|| ecrire_autre(\"x\"));\n{autre}")), n, entre("ECRIRE")),
            ("c1 : une constante qui porte une fonction", env(&fin("let _ = ECRIRE(a);"), &format!("const ECRIRE: fn(&str) -> R = ecrire_autre;\n{autre}")), n, entre("ECRIRE(…)")),
            ("une constante d'un `impl`", env(&fin("let _ = K::ECRIRE(a);"), &format!("impl K {{\n    const ECRIRE: fn(&str) -> R = ecrire_autre;\n}}\n{autre}")), n, entre("K::ECRIRE(…)")),
            ("une constante par défaut d'un trait", env(&fin("let _ = <K as T>::ECRIRE(a);"), &format!("trait T {{\n    const ECRIRE: fn(&str) -> R = ecrire_autre;\n}}\n{autre}")),
                n, entre("::ECRIRE(…)")),
            ("une constante qu'un littéral initialise", env(&fin("let _ = TAILLE;"), &format!("const TAILLE: usize = 4;\n{autre}")), n, accuse()),
            ("une constante `_`", env(&fin("let _ = 1;"), &format!("const _: () = {{}};\n{autre}")), n, accuse()),
            ("un statique au nom brut, nommé sans `r#`", env(&fin("let _ = &*ECRIRE;"), &format!("static r#ECRIRE: LazyLock<R> = LazyLock::new(|| ecrire_autre(\"x\"));\n{autre}")),
                n, entre("ECRIRE")),
            // déclarés par les jetons d'une macro, que l'analyseur ne structure pas
            ("un statique de `thread_local!` au niveau du fichier", env(&fin("ECRIRE.with(|_| ());"), &format!("thread_local! {{\n    static ECRIRE: R = ecrire_autre(\"x\");\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("le même, au nom brut", env(&fin("ECRIRE.with(|_| ());"), &format!("thread_local! {{\n    static r#ECRIRE: R = ecrire_autre(\"x\");\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("le second statique d'un `thread_local!`", env(&fin("ECRIRE.with(|_| ());"), &format!("thread_local! {{\n    static A: u8 = 1;\n    static ECRIRE: R = ecrire_autre(\"x\");\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("un `pub static` dans une invocation", env(&fin("let _ = &*ECRIRE;"), &format!("m! {{\n    pub static ECRIRE: LazyLock<R> = LazyLock::new(|| ecrire_autre(\"x\"));\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("un `pub(crate) static` de `thread_local!`", env(&fin("ECRIRE.with(|_| ());"), &format!("thread_local! {{\n    pub(crate) static ECRIRE: R = ecrire_autre(\"x\");\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("un statique de `thread_local!` précédé d'un attribut", env(&fin("ECRIRE.with(|_| ());"), &format!("thread_local! {{\n    #[allow(unused)]\n    static ECRIRE: R = ecrire_autre(\"x\");\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("un `static ref` de `lazy_static!`", env(&fin("let _ = &*ECRIRE;"), &format!("lazy_static! {{\n    static ref ECRIRE: R = ecrire_autre(\"x\");\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("un statique au nom écrit dans une définition de macro",
                env(&fin("let _ = &*ECRIRE;"), &format!("macro_rules! def {{\n    () => {{ static ECRIRE: LazyLock<R> = LazyLock::new(|| ecrire_autre(\"x\")); }};\n}}\ndef!();\n{autre}")),
                n, entre("ECRIRE")),
            ("une constante dans une invocation", env(&fin("let _ = ECRIRE(a);"), &format!("m! {{\n    const ECRIRE: fn(&str) -> R = ecrire_autre;\n}}\n{autre}")),
                n, entre("ECRIRE(…)")),
            ("un `static mut` dans un groupe d'une invocation", env(&fin("let _ = unsafe { ECRIRE };"), &format!("m! {{\n    mod x {{ static mut ECRIRE: R = ecrire_autre(\"x\"); }}\n}}\n{autre}")),
                n, entre("ECRIRE")),
            ("la durée de vie `'static` dans une invocation n'est pas un statique",
                env(&fin("let _: &str = \"x\";"), &format!("m! {{\n    fn f() -> &'static str {{ \"x\" }}\n}}\n{autre}")), n, accuse()),
            ("une constante `_` dans une invocation", env(&fin("let _ = 1;"), &format!("m! {{\n    const _: () = ();\n}}\n{autre}")), n, accuse()),
            ("un statique au nom d'une métavariable",
                env(&fin("let _ = &*ECRIRE;"), &format!("macro_rules! def {{\n    ($n:ident) => {{ static $n: LazyLock<R> = LazyLock::new(|| ecrire_autre(\"x\")); }};\n}}\ndef!(ECRIRE);\n{autre}")),
                n, "refus de conclure : essai.rs : ligne 10, colonne 21 : `static $n` : des jetons de macro déclarent un statique ou une constante sous le nom \
                    d'une métavariable, que fixe chaque invocation : l'ensemble nommé ne lirait pas ce nom".to_string()),
        ];
        assert_eq!(cas.len(), 20, "la table des statiques a perdu sa matière");
        temoin_posture_table_des_mentions(&cas);
    }

    /// Ce que l'écrivain nomme se lit sur ses ATTRIBUTS (une macro d'attribut exécute ses jetons) et sur ce qui suit
    /// son nom (sa signature), pas seulement sur son bloc ; et l'univers des noms du corpus compte une fonction
    /// portée par `#[cfg(test)]`.
    #[test]
    fn posture_l_ensemble_nomme_lit_les_attributs_et_la_signature_de_l_ecrivain() {
        let (e, entre, env, fin, direct) = (TEMOIN_POSTURE_ECRIVAIN, temoin_posture_entre, temoin_posture_enveloppe, temoin_posture_puis_l_interieur, TEMOIN_POSTURE_DIRECT);
        let n = TEMOIN_POSTURE_NOMMES;
        let interieur = "pub(crate) fn ecrire_interieur_essai(a: &str, b: &str, cle: &K) -> R {\n    ecrire(a, b, cle)\n}\n";
        let cas: Vec<(&str, String, &[&str], String)> = vec![
            ("un nom du corpus dans un attribut de l'écrivain",
                format!("#[instrument(fields(x = %autre()))]\npub(crate) fn {e}(a: &str, b: &str) -> R {{\n    ecrire_interieur_essai(a, b, &k)\n}}\n{interieur}fn autre() -> u8 {{\n    0\n}}\n{direct}"),
                n, entre("autre(…)")),
            ("un nom du corpus dans la signature de l'écrivain",
                format!("pub(crate) fn {e}(a: &str, b: [u8; taille()]) -> R {{\n    ecrire_interieur_essai(a, b, &k)\n}}\n{interieur}const fn taille() -> usize {{\n    4\n}}\n{direct}"),
                n, entre("taille(…)")),
            ("une fonction du corpus portée par `#[cfg(test)]`", env(&fin("let _ = aide_de_test();"), &format!("#[cfg(test)]\nfn aide_de_test() -> u8 {{\n    0\n}}\n{direct}")),
                n, entre("aide_de_test(…)")),
        ];
        assert_eq!(cas.len(), 3, "la table des lectures de l'écrivain a perdu sa matière");
        temoin_posture_table_des_mentions(&cas);
    }

    /// Un ÉMETTEUR est tenu par son NOM : un nom d'émetteur qu'une unité appelle et que portent deux définitions du
    /// corpus — deux fonctions, une fonction et l'alias d'un `use … as …`, ou une fonction et une LIAISON qui n'est
    /// pas une fonction (nom lié par un motif — `let`, paramètre de fonction ou de fermeture — qu'une unité de son
    /// fichier appelle ; statique ; constante d'un module, d'un bloc, d'un `impl` ou d'un trait, où qu'on l'appelle ;
    /// structure ou variante tuple ; fonction ou statique d'un bloc `extern`) — fait refuser de conclure en les
    /// nommant (sans quoi l'homonyme qui n'émet rien acquitterait l'écrivain qui l'appelle, et un émetteur qui masque
    /// son propre appel d'émetteur resterait dans le point fixe sans rien émettre). Un tel nom que personne
    /// n'appelle, un homonyme qui n'est pas un émetteur, une liaison d'un autre nom, un nom lié par un motif que son
    /// fichier n'appelle pas, une structure à champs nommés ou une variante unité, qu'un appel ne construit pas, ne
    /// changent rien.
    #[test]
    fn posture_un_nom_d_emetteur_porte_par_deux_definitions_fait_refuser_de_conclure() {
        let (w, s) = (temoin_posture_w(), TEMOIN_POSTURE_SIG);
        // L'émetteur `relais`, lignes 1 à 3 de chaque source qui le porte ; le refus quand une liaison (position, genre)
        // porte aussi son nom, ÉCRIT ICI.
        let relais = format!("fn relais() {{\n    {s}\n}}\n");
        let porte = |liaison: &str| format!("refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions \
            (essai.rs::relais ; essai.rs : {liaison} `relais`) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien acquitterait \
            qui l'appelle");
        let table: Vec<(&str, String, String)> = vec![
            ("un homonyme d'un émetteur, qui n'émet rien, appelé par un écrivain",
                format!("fn run() {{\n    {s}\n}}\nmod b {{\n    pub(crate) fn run() {{}}\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    b::run();\n}}\n"),
                "refus de conclure : `run`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions (essai.rs::run ; essai.rs::run) : \
                 un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien acquitterait qui l'appelle".to_string()),
            ("un alias homonyme d'un émetteur, appelé par un écrivain",
                format!("fn run() {{\n    {s}\n}}\nmod b {{\n    use crate::ailleurs::rien as run;\n    fn ecrit_essai(a: &str) {{\n        {w}\n        run();\n    }}\n}}\n"),
                "refus de conclure : `run`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions (essai.rs::run ; \
                 essai.rs : ligne 5, colonne 26 : `use … rien as run`) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien \
                 acquitterait qui l'appelle".to_string()),
            ("un homonyme d'un émetteur que personne n'appelle",
                format!("fn relais() {{\n    {s}\n}}\nmod b {{\n    fn relais() {{}}\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n}}\n"),
                "accusé sous ecrit_essai".to_string()),
            ("un homonyme appelé qui n'est pas un émetteur",
                format!("mod a {{\n    pub(crate) fn aide() {{}}\n}}\nmod b {{\n    pub(crate) fn aide() {{}}\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    a::aide();\n    {s}\n}}\n"),
                "acquitté sous ecrit_essai".to_string()),
            // Une LIAISON qui n'est pas une fonction porte le nom comme une définition. Le premier cas est un émetteur
            // (il appelle `relais`) qui masque son propre appel d'émetteur par une fermeture locale : il écrit, n'émet
            // plus rien, et resterait dans le point fixe.
            ("un émetteur qui masque son propre appel d'émetteur par une fermeture locale",
                format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let relais = || ();\n    relais();\n}}\n"), porte("ligne 6, colonne 9 : nom lié par un motif")),
            ("la même fermeture au nom brut", format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let r#relais = || ();\n    relais();\n}}\n"),
                porte("ligne 6, colonne 9 : nom lié par un motif")),
            ("un paramètre homonyme d'un émetteur", format!("{relais}fn ecrit_essai(a: &str, relais: impl Fn()) {{\n    {w}\n    relais();\n}}\n"),
                porte("ligne 4, colonne 25 : nom lié par un motif")),
            ("une variable locale homonyme qui porte un pointeur", format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let relais: fn() = rien;\n    relais();\n}}\n"),
                porte("ligne 6, colonne 9 : nom lié par un motif")),
            ("une fermeture homonyme dans un bloc de l'écrivain, l'émetteur restant appelé ailleurs",
                format!("{relais}fn autre() {{\n    relais();\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    {{\n        let relais = |_x: u8| ();\n        relais(1);\n    }}\n}}\n"),
                porte("ligne 10, colonne 13 : nom lié par un motif")),
            ("un paramètre de fermeture homonyme", format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let f = |relais: fn()| relais();\n    f(rien);\n}}\n"),
                porte("ligne 6, colonne 14 : nom lié par un motif")),
            ("une liaison homonyme dans le sous-motif d'un `@`, `let … else`",
                format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let _tout @ Some(relais) = Some(rien as fn()) else {{\n        return;\n    }};\n    relais();\n}}\n"),
                porte("ligne 6, colonne 22 : nom lié par un motif")),
            ("la même dans le sous-motif d'un `@` d'un bras de `match`",
                format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    match Some(rien as fn()) {{\n        _t @ Some(relais) => relais(),\n        _ => (),\n    }}\n}}\n"),
                porte("ligne 7, colonne 19 : nom lié par un motif")),
            ("le même par une constante de son bloc",
                format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    const relais: fn() = rien;\n    relais();\n}}\n"), porte("ligne 6, colonne 11 : constante")),
            ("le même par un statique de son bloc",
                format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    static relais: fn() = rien;\n    relais();\n}}\n"), porte("ligne 6, colonne 12 : statique")),
            ("une constante au nom brut", format!("{relais}mod b {{\n    const r#relais: fn() = rien;\n    fn ecrit_essai(a: &str) {{\n        {w}\n        relais();\n    }}\n}}\n"),
                porte("ligne 5, colonne 11 : constante")),
            ("une constante d'un module homonyme", format!("{relais}mod b {{\n    const relais: fn() = rien;\n    fn ecrit_essai(a: &str) {{\n        {w}\n        relais();\n    }}\n}}\n"),
                porte("ligne 5, colonne 11 : constante")),
            ("un statique d'un module homonyme", format!("{relais}mod b {{\n    static relais: fn() = rien;\n    fn ecrit_essai(a: &str) {{\n        {w}\n        relais();\n    }}\n}}\n"),
                porte("ligne 5, colonne 12 : statique")),
            ("une constante d'un `impl` homonyme", format!("{relais}struct X;\nimpl X {{\n    const relais: fn() = rien;\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    X::relais();\n}}\n"),
                porte("ligne 6, colonne 11 : constante d'`impl`")),
            ("une constante de trait homonyme", format!("{relais}trait T {{\n    const relais: fn();\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    <X as T>::relais();\n}}\n"),
                porte("ligne 5, colonne 11 : constante de trait")),
            ("une structure tuple homonyme", format!("{relais}mod b {{\n    struct relais(u8);\n    fn ecrit_essai(a: &str) {{\n        {w}\n        let _ = relais(1);\n    }}\n}}\n"),
                porte("ligne 5, colonne 12 : structure tuple")),
            ("une variante tuple homonyme", format!("{relais}enum E {{\n    relais(u8),\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    let _ = E::relais(1);\n}}\n"),
                porte("ligne 5, colonne 5 : variante tuple")),
            ("une fonction `extern` homonyme", format!("{relais}extern \"C\" {{\n    fn relais();\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    unsafe {{ relais() }};\n}}\n"),
                porte("ligne 5, colonne 8 : fonction `extern`")),
            ("un statique `extern` homonyme", format!("{relais}extern \"C\" {{\n    static relais: fn();\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    unsafe {{ relais() }};\n}}\n"),
                porte("ligne 5, colonne 12 : statique `extern`")),
            // Un `impl` écrit dans une expression constante pose une méthode visible partout : celle-ci, homonyme de
            // l'émetteur et qui n'émet rien, est une seconde définition, où que l'expression soit écrite.
            ("une méthode homonyme dans la longueur de tableau d'un champ de structure tuple",
                format!("{relais}struct X;\nstruct S([u8; {{ impl X {{ fn relais() {{}} }} 4 }}]);\nfn ecrit_essai(a: &str) {{\n    {w}\n    X::relais();\n}}\n"),
                "refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions \
                 (essai.rs::relais ; essai.rs::relais) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien \
                 acquitterait qui l'appelle".to_string()),
            ("une méthode homonyme dans le discriminant d'une variante",
                format!("{relais}struct X;\nenum E {{\n    A = {{ impl X {{ fn relais() {{}} }} 1 }},\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    X::relais();\n}}\n"),
                "refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions \
                 (essai.rs::relais ; essai.rs::relais) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien \
                 acquitterait qui l'appelle".to_string()),
            ("une méthode homonyme dans le type d'un paramètre d'une fonction `extern`",
                format!("{relais}struct X;\nextern \"C\" {{\n    fn f(x: [u8; {{ impl X {{ fn relais() {{}} }} 4 }}]);\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    X::relais();\n}}\n"),
                "refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions \
                 (essai.rs::relais ; essai.rs::relais) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien \
                 acquitterait qui l'appelle".to_string()),
            ("une méthode homonyme dans le type d'un statique `extern`",
                format!("{relais}struct X;\nextern \"C\" {{\n    static G: [u8; {{ impl X {{ fn relais() {{}} }} 4 }}];\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    X::relais();\n}}\n"),
                "refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions \
                 (essai.rs::relais ; essai.rs::relais) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien \
                 acquitterait qui l'appelle".to_string()),
            ("une liaison qui ne porte pas un nom d'émetteur", format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let autre = || ();\n    autre();\n    relais();\n}}\n"),
                "acquitté sous ecrit_essai".to_string()),
            ("une structure à champs nommés et une variante unité homonymes, qu'un appel ne construit pas",
                format!("{relais}struct relais {{\n    x: u8,\n}}\nenum E {{\n    relais,\n}}\nfn ecrit_essai(a: &str) {{\n    {w}\n    relais();\n}}\n"), "acquitté sous ecrit_essai".to_string()),
            ("une liaison homonyme d'un émetteur que personne n'appelle", format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    let relais = 1;\n    {s}\n}}\n"),
                "acquitté sous ecrit_essai".to_string()),
        ];
        let mut ecarts: Vec<String> = table.iter().filter_map(|(etiquette, source, attendu)| {
            let lu = temoin_posture_verdict(source);
            (lu != *attendu).then(|| format!("{etiquette} :\n    attendu : {attendu}\n    lu      : {lu}"))
        }).collect();
        // Un nom lié par un motif ne porte un nom que dans SON fichier : l'émetteur `relais` est appelé dans `essai.rs`,
        // la liaison est écrite dans `autre.rs`. Une liaison d'élément, qu'un autre fichier peut importer, compte partout.
        let essai = format!("{relais}fn ecrit_essai(a: &str) {{\n    {w}\n    relais();\n}}\n");
        let par_fichier = [
            ("un nom lié par un motif qu'appelle son fichier", "fn f() {\n    let relais = || ();\n    relais();\n}\n",
                "refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions (essai.rs::relais ; \
                autre.rs : ligne 2, colonne 9 : nom lié par un motif `relais`) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet \
                rien acquitterait qui l'appelle"),
            ("un nom lié par un motif que son fichier n'appelle pas", "fn f() {\n    let relais = 1;\n    let _ = relais;\n}\n", "conclut"),
            ("une constante que son fichier n'appelle pas", "const relais: fn() = rien;\n",
                "refus de conclure : `relais`, émetteur de `signal_posture_essai` qu'une unité appelle, est porté par 2 définitions (essai.rs::relais ; \
                autre.rs : ligne 1, colonne 7 : constante `relais`) : un appel par ce nom ne dit pas laquelle il exécute, et celle qui n'émet rien \
                acquitterait qui l'appelle"),
        ];
        for (etiquette, autre, attendu) in par_fichier {
            let corpus = vec![("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string()), ("essai.rs".to_string(), essai.clone()),
                ("autre.rs".to_string(), autre.to_string())];
            let lu = match temoin_posture_des_ecrivains_selon(&corpus, &[], &[]) {
                Ok(_) => "conclut".to_string(),
                Err(e) => format!("refus de conclure : {e}"),
            };
            if lu != attendu { ecarts.push(format!("{etiquette} :\n    attendu : {attendu}\n    lu      : {lu}")); }
        }
        assert!(ecarts.is_empty(), "{} verdict(s) inattendu(s) :\n{}", ecarts.len(), ecarts.join("\n"));
    }

    /// Le NOM d'un écrivain dans les jetons d'une INVOCATION de macro est une écriture, même sans parenthèses
    /// (l'expansion peut composer l'appel avec des parenthèses écrites dans la définition) : dans une fonction,
    /// accusée sous son nom ; au niveau des éléments, sous la pseudo-unité. De même dans les jetons d'une
    /// DÉFINITION de macro (le nom dans la définition, les parenthèses à l'invocation ; un `use … as …` qui y
    /// renomme l'écrivain) et dans les arguments d'un ATTRIBUT, extérieur ou intérieur. Le bloc d'un `if !x`
    /// n'est pas une définition, un tableau n'est pas un attribut. Le nom d'un SIGNAL dans une invocation n'est
    /// pas une émission : seul un appel émet.
    #[test]
    fn posture_le_nom_d_un_ecrivain_dans_une_invocation_de_macro_est_une_ecriture() {
        let (w, e, s) = (temoin_posture_w(), TEMOIN_POSTURE_ECRIVAIN, TEMOIN_POSTURE_SIG);
        let appeler = "macro_rules! appeler { ($f:path) => { $f(a, b, None, None) } }\n";
        let table: Vec<(&str, String, &str)> = vec![
            ("q1b : le nom dans l'invocation, les parenthèses dans la définition", format!("{appeler}fn ecrit_essai(a: &str) {{\n    let _ = appeler!({e});\n}}\n"), "accusé sous ecrit_essai"),
            ("q1b2 : au niveau des éléments, la fonction engendrée appelée ailleurs",
                format!("macro_rules! def {{ ($n:ident, $f:ident) => {{ fn $n(a: &str) {{ let _ = $f(a, b, None, None); }} }} }}\ndef!(ecrit_genere, {e});\nfn prod() {{\n    ecrit_genere(\"x\");\n}}\n"),
                "accusé sous (hors fonction)"),
            ("par un chemin, entre crochets", format!("{appeler}fn ecrit_essai(a: &str) {{\n    let _ = appeler![crate::backup::{e}];\n}}\n"), "accusé sous ecrit_essai"),
            ("dans un groupe de l'invocation", format!("fn ecrit_essai(a: &str) {{\n    m! {{ ({{ {e} }}) }}\n}}\n"), "accusé sous ecrit_essai"),
            ("dans une invocation imbriquée dans un bloc", format!("fn ecrit_essai(a: &str) {{\n    if a.is_empty() {{\n        m!({e});\n    }}\n}}\n"), "accusé sous ecrit_essai"),
            ("avec les deux signaux appelés", format!("{appeler}fn ecrit_essai(a: &str) {{\n    let _ = appeler!({e});\n    {s}\n}}\n"), "acquitté sous ecrit_essai"),
            ("les signaux seulement nommés dans une invocation", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    m!(signal_posture_essai, signal_exercice_essai);\n}}\n"), "accusé sous ecrit_essai"),
            ("m1 : le nom dans la définition, sans parenthèses ; les parenthèses à l'invocation",
                format!("macro_rules! chemin {{ () => {{ crate::backup::{e} }} }}\nfn ecrit_essai(a: &str) {{\n    let _ = chemin!()(a, b, None, None);\n}}\n"),
                "accusé sous macro_rules! chemin, ligne 1"),
            ("m9 : un `use … as …` qui renomme l'écrivain dans une définition invoquée au niveau des éléments",
                format!("macro_rules! importer {{ () => {{ use crate::backup::{e} as sauver; }} }}\nimporter!();\nfn ecrit_essai(a: &str) {{\n    let _ = sauver(a, b, None, None);\n}}\n"),
                "accusé sous macro_rules! importer, ligne 1"),
            ("m2 : le nom dans les arguments d'un attribut", format!("{}#[m({e})]\nfn ecrit_essai(a: &str) {{}}\n", temoin_posture_emet_tout()), "accusé sous ecrit_essai"),
            ("le nom dans les arguments d'un attribut intérieur", format!("fn ecrit_essai(a: &str) {{\n    #![m({e})]\n}}\n"), "accusé sous ecrit_essai"),
            ("le bloc d'un `if !x` n'est pas une définition", format!("fn f(a: &str) {{\n    if !pret {{\n        let g = {e};\n    }}\n}}\n"), "aucun écrivain"),
            ("un tableau n'est pas un attribut", format!("fn f(a: &str) {{\n    let t = [{e}];\n}}\n"), "aucun écrivain"),
        ];
        assert_eq!(table.len(), 13, "la table des invocations de macro a perdu sa matière");
        temoin_posture_table(&table);
    }

    /// Un `use … as …` qui RENOMME un écrivain — l'écrivain ou un écrivain intérieur épinglé, à la racine, dans
    /// un groupe d'import ou dans une fonction, par un identifiant brut ou non — fait refuser de conclure en
    /// nommant le fichier, la position et l'import : ses appels sous l'alias ne se liraient pas au nom. Un
    /// renommage d'autre chose, ou l'import d'un écrivain sous son nom, ne change rien.
    #[test]
    fn posture_un_use_qui_renomme_un_ecrivain_fait_refuser_de_conclure() {
        let e = TEMOIN_POSTURE_ECRIVAIN;
        let refus = |ou: &str, nom: &str| format!("refus de conclure : essai.rs : {ou}`use … {nom} as sauver` renomme un écrivain : ses appels sous l'alias ne se liraient pas au nom");
        let table: Vec<(&str, String, String)> = vec![
            ("q6b : à la racine", format!("use crate::backup::{e} as sauver;\nfn ecrit_essai(a: &str) {{\n    let _ = sauver(a, b, None, None);\n}}\n"), refus("ligne 1, colonne 20 : ", e)),
            ("dans un groupe d'import", format!("use crate::backup::{{autre, {e} as sauver}};\n"), refus("ligne 1, colonne 28 : ", e)),
            ("dans une fonction", format!("fn f() {{\n    use crate::backup::{e} as sauver;\n    let _ = sauver(a, b, None, None);\n}}\n"), refus("ligne 2, colonne 24 : ", e)),
            ("par un identifiant brut", format!("use crate::backup::r#{e} as sauver;\n"), refus("ligne 1, colonne 20 : ", e)),
            ("un renommage d'autre chose", "use std::io::Result as R;\nfn f() {}\n".to_string(), "aucun écrivain".to_string()),
            ("l'import de l'écrivain sous son nom", format!("use crate::backup::{e};\nfn ecrit_essai(a: &str) {{\n    let _ = {e}(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai".to_string()),
        ];
        let ecarts: Vec<String> = table.iter().filter_map(|(etiquette, source, attendu)| {
            let lu = temoin_posture_verdict(source);
            (lu != *attendu).then(|| format!("{etiquette} :\n    attendu : {attendu}\n    lu      : {lu}"))
        }).collect();
        assert!(ecarts.is_empty(), "{} verdict(s) inattendu(s) :\n{}", ecarts.len(), ecarts.join("\n"));
        let nominale = temoin_posture_enveloppe("ecrire_interieur_essai(a, b, &cle)", "use crate::backup::ecrire_interieur_essai as sauver;\n");
        assert_eq!(temoin_posture_verdict_selon(&nominale, TEMOIN_POSTURE_INTERIEUR, TEMOIN_POSTURE_NOMMES), refus("ligne 8, colonne 20 : ", "ecrire_interieur_essai"),
            "un `use … as …` qui renomme un écrivain intérieur épinglé doit faire refuser de conclure");
    }

    /// Un appel par TURBOFISH (`f::<T>(…)`) est un appel libre, écrire comme émettre — les arguments génériques
    /// sont sautés jusqu'au chevron qui les équilibre, et la flèche d'un type de fonction n'en ferme aucun ; une
    /// simple mention avec turbofish, ou un appel de méthode, n'en est pas un.
    #[test]
    fn posture_un_appel_par_turbofish_est_un_appel() {
        let (w, e) = (temoin_posture_w(), TEMOIN_POSTURE_ECRIVAIN);
        let table: Vec<(&str, String, &str)> = vec![
            ("écriture par turbofish vide", format!("fn ecrit_essai(a: &str) {{\n    let _ = {e}::<>(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai"),
            ("écriture par turbofish imbriqué", format!("fn ecrit_essai(a: &str) {{\n    let _ = {e}::<Vec<Vec<u8>>, [u8; 4]>(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai"),
            ("écriture par turbofish d'un type de fonction", format!("fn ecrit_essai(a: &str) {{\n    let _ = {e}::<fn(u8) -> u8>(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai"),
            ("écriture par un chemin et un turbofish", format!("fn ecrit_essai(a: &str) {{\n    let _ = crate::backup::{e}::<u8>(a, b, None, None);\n}}\n"), "accusé sous ecrit_essai"),
            ("émission par turbofish", format!("fn ecrit_essai(a: &str) {{\n    {w}\n    signal_posture_essai::<u8>(&c); crate::x::signal_exercice_essai::<>(&c);\n}}\n"), "acquitté sous ecrit_essai"),
            ("mention avec turbofish", format!("fn f(a: &str) {{\n    let g = {e}::<u8>;\n    let h = Some({e}::<u8>);\n}}\n"), "aucun écrivain"),
            ("appel de méthode avec turbofish", format!("fn f(a: &str) {{\n    let _ = client.{e}::<u8>(a, b);\n}}\n"), "aucun écrivain"),
        ];
        assert_eq!(table.len(), 7, "la table des turbofish a perdu sa matière");
        temoin_posture_table(&table);
    }

    /// `#[cfg(test)]` porté par un module, un `impl`, un trait ou une fonction s'HÉRITE : une fonction déclarée
    /// en lui, à toute profondeur, est absente du programme livré, et son appel de l'écrivain intérieur n'est pas
    /// une écriture. Et AUCUNE fonction du programme livré ne sort du jugement : ni celle qui suit l'élément
    /// porté par `#[cfg(test)]` (module, `impl` ou trait : l'état d'avant est rétabli à sa sortie), ni celle d'un
    /// `cfg(not(test))`, d'un `cfg(any(test, …))` ou d'un `cfg_attr(test, …)`, ni celle imbriquée dans une fonction
    /// de production jugée après une fonction de test.
    #[test]
    fn posture_cfg_test_herite_ne_sort_que_ce_qui_n_est_pas_livre() {
        let nominale = temoin_posture_enveloppe("ecrire_interieur_essai(a, b, &cle)", "");
        let x = "let _ = ecrire_interieur_essai(a, b, &k);";
        let voisins = format!("{nominale}#[cfg(test)]\nmod t {{\n    fn dans_le_test(a: &str) {{ {x} }}\n}}\n\
            fn apres_le_module(a: &str) {{ {x} }}\n\
            #[cfg(not(test))]\nmod p {{\n    fn sous_cfg_not(a: &str) {{ {x} }}\n}}\n\
            #[cfg(any(test, feature = \"x\"))]\nimpl S {{\n    fn sous_cfg_any(&self) {{ {x} }}\n}}\n\
            #[cfg(test)]\nfn t2() {{\n    fn imbrique_dans_le_test(a: &str) {{ {x} }}\n}}\n\
            fn apres_la_fonction() {{\n    fn imbrique_de_production(a: &str) {{ {x} }}\n}}\n\
            #[cfg_attr(test, allow(dead_code))]\ntrait U {{\n    fn sous_cfg_attr(&self) {{ {x} }}\n}}\n\
            mod q {{\n    fn module_de_production(a: &str) {{ {x} }}\n}}\n");
        let table: Vec<(&str, String, &str)> = vec![
            ("appelant dans un module #[cfg(test)]", format!("{nominale}#[cfg(test)]\nmod t {{\n    fn dans_le_test(a: &str) {{ {x} }}\n}}\n"), "aucun écrivain"),
            ("appelant dans un module d'un module #[cfg(test)]", format!("{nominale}#[cfg(test)]\nmod t {{\n    mod u {{\n        fn dans_le_test(a: &str) {{ {x} }}\n    }}\n}}\n"), "aucun écrivain"),
            ("appelant dans un `impl` #[cfg(test)]", format!("{nominale}#[cfg(test)]\nimpl S {{\n    fn dans_le_test(&self) {{ {x} }}\n}}\n"), "aucun écrivain"),
            ("appelant dans un trait #[cfg(test)]", format!("{nominale}#[cfg(test)]\ntrait T {{\n    fn dans_le_test(&self) {{ {x} }}\n}}\n"), "aucun écrivain"),
            ("appelant imbriqué dans une fonction #[cfg(test)]", format!("{nominale}#[cfg(test)]\nfn t() {{\n    fn dans_le_test(a: &str) {{ {x} }}\n}}\n"), "aucun écrivain"),
            ("appelant dans une fermeture d'une fonction d'un module #[cfg(test)]",
                format!("{nominale}#[cfg(test)]\nmod t {{\n    fn f() {{\n        let g = || {{\n            fn dans_le_test(a: &str) {{ {x} }}\n        }};\n    }}\n}}\n"), "aucun écrivain"),
            ("les voisins de production", voisins,
                "accusé sous apres_le_module ; accusé sous sous_cfg_not ; accusé sous sous_cfg_any ; accusé sous sous_cfg_attr ; accusé sous module_de_production ; accusé sous imbrique_de_production"),
            ("q4a : un `impl` de production qui suit un `impl` #[cfg(test)]",
                format!("{nominale}#[cfg(test)]\nimpl S {{\n    fn t(&self) {{}}\n}}\nimpl T {{\n    fn apres_l_impl(&self) {{ {x} }}\n}}\n"), "accusé sous apres_l_impl"),
            ("q4b : un trait de production qui suit un trait #[cfg(test)]",
                format!("{nominale}#[cfg(test)]\ntrait S {{\n    fn t(&self) {{}}\n}}\ntrait T {{\n    fn apres_le_trait(&self) {{ {x} }}\n}}\n"), "accusé sous apres_le_trait"),
        ];
        assert_eq!(table.len(), 9, "la table de l'héritage de `#[cfg(test)]` a perdu sa matière");
        temoin_posture_table_selon(&table, TEMOIN_POSTURE_INTERIEUR, TEMOIN_POSTURE_NOMMES);
    }

    /// Un élément déclaré dans le bloc d'une fonction — statique, constante, module en ligne qui en porte un —
    /// n'est pas le code de cette fonction : il est jugé dans la pseudo-unité hors fonction, accusé s'il écrit,
    /// et jamais acquitté, ni par les signaux de la fonction qui le porte, ni par ses propres jetons, ni par un
    /// autre élément hors fonction qui émet.
    #[test]
    fn posture_un_element_declare_dans_une_fonction_n_est_pas_son_code() {
        let (w, s, emet_tout) = (temoin_posture_w(), TEMOIN_POSTURE_SIG, temoin_posture_emet_tout());
        let table: Vec<(&str, String, &str)> = vec![
            ("statique dans une fonction qui émet, forcé par une fonction imbriquée",
                format!("fn emet_tout() {{\n    static A: LazyLock<()> = LazyLock::new(|| {{ {w} }});\n    fn ecrit_essai() {{\n        LazyLock::force(&A);\n    }}\n    {s}\n}}\n"),
                "accusé sous (hors fonction)"),
            ("statique d'un module en ligne d'une fonction qui émet, forcé par une fonction imbriquée",
                format!("fn emet_tout() {{\n    mod m {{\n        pub static A: LazyLock<()> = LazyLock::new(|| {{ {w} }});\n    }}\n    fn ecrit_essai() {{\n        LazyLock::force(&m::A);\n    }}\n    {s}\n}}\n"),
                "accusé sous (hors fonction)"),
            ("constante dans une fonction qui émet, appelée par une fonction imbriquée",
                format!("fn emet_tout() {{\n    const F: fn() = || {{ {w} }};\n    fn ecrit_essai() {{\n        F();\n    }}\n    {s}\n}}\n"),
                "accusé sous (hors fonction)"),
            ("statique dans une fonction, qui écrit et émet dans son propre initialiseur",
                format!("fn f() {{\n    static A: LazyLock<()> = LazyLock::new(|| {{ {w} {s} }});\n    LazyLock::force(&A);\n}}\n"),
                "accusé sous (hors fonction)"),
            ("deux statiques au niveau des éléments, l'un écrit, l'autre appelle un émetteur",
                format!("{emet_tout}static A: LazyLock<()> = LazyLock::new(|| {{ {w} }});\nstatic B: LazyLock<()> = LazyLock::new(|| emet_tout());\n"),
                "accusé sous (hors fonction)"),
        ];
        assert_eq!(table.len(), 5, "la table des éléments déclarés dans une fonction a perdu sa matière");
        temoin_posture_table(&table);
    }

    /// Un site `include!` est l'identifiant `include`, BRUT OU NON, suivi d'un point d'exclamation PUIS d'un
    /// groupe : `r#include!(…)` en est un (le compilateur l'accepte), un identifiant `include` suivi d'une autre
    /// ponctuation (`include: (…)`, `include = (…)`) n'en est pas un.
    #[test]
    fn posture_un_site_include_est_l_identifiant_brut_ou_non_suivi_d_un_point_d_exclamation() {
        let table: [(&str, &str); 1] = [(r#""essai_inclus.rs""#, "fn f() {}\n")];
        let signaux = ("signaux.rs".to_string(), TEMOIN_POSTURE_SIGNAUX.to_string());
        let juge = |source: &str| posture_des_ecrivains_selon(&[signaux.clone(), ("essai.rs".to_string(), source.to_string())],
            &PostureTables { inclusions: &table, ecrivains_interieurs: &[], nommes_par_l_ecrivain: &[] })
            .map(|v| v.inclusions_non_atteintes);
        assert_eq!(juge("fn f() {\n    r#include!(\"autre.rs\");\n}\n"),
            Err(r#"essai.rs : ligne 2, colonne 5 : `include!("autre.rs")` inclut une source que le corpus ne lit pas"#.to_string()),
            "`r#include!` est un site `include!` : son inclusion inconnue doit faire refuser de conclure");
        assert_eq!(juge("struct S {\n    include: (u8, u8),\n}\nfn f() {\n    let include = (1, 2);\n}\n"),
            Ok(vec![r#""essai_inclus.rs""#.to_string()]),
            "un identifiant `include` suivi d'une autre ponctuation que `!` n'est pas un site");
    }
