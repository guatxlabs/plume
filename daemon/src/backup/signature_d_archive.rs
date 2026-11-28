//! backup::signature_d_archive — QUI A PRODUIT UNE ARCHIVE. Signature Ed25519 de l'émetteur, portée par l'archive
//! elle-même, vérifiée par la restauration avant toute publication contre les clés de confiance de l'opérateur.
//! Sous-module de `backup` (cf. `backup/mod.rs`), qui ré-exporte sa surface `pub(crate)`.
use super::*;

// ============================================================================
// L'ORIGINE D'UNE ARCHIVE
// ----------------------------------------------------------------------------
// En mode DESTINATAIRE, l'archive est chiffrée pour une clé PUBLIQUE : quiconque la connaît peut fabriquer une
// archive de schéma conforme que la restauration accepte, et la liste fermée (`restauration_liste_fermee`) ne borne
// que ce que l'archive fait JOUER au moteur, pas d'où viennent ses lignes. En mode PHRASE DE PASSE, seul le
// détenteur de la clé de la base peut chiffrer : l'origine y est déjà prouvée par le chiffrement.
//
// OÙ VOYAGE LA SIGNATURE. Dans une TRAME IGNORABLE zstd (magic 0x184D2A50 à 0x184D2A5F, longueur sur 4 octets, puis
// le contenu), posée APRÈS la trame zstd de la charge, à l'intérieur du chiffrement age : `age( zstd(charge) ++
// trame )`. Les décodeurs zstd sautent une trame ignorable (`zstd -d`, et le décodeur multi-trame du démon) : un
// fichier signé reste une archive, `age -d | zstd -d` redonne la charge à l'octet, et un binaire d'avant la
// signature restaure une archive signée sans la voir (le dump typé s'arrête à sa sentinelle ; le format ancien est
// décodé en multi-trame, qui saute la trame). Les deux formats de charge sont signés de la même façon.
//
// CE QUI EST SIGNÉ : `ETIQUETTE_DE_DOMAINE ++ [VERSION_DE_SIGNATURE] ++ SHA-256(charge entière)`, la charge étant
// TOUT ce que la trame zstd décompresse, telle que la restauration la relit. Le condensé se calcule en flux des deux
// côtés (aucun second passage, aucune copie en clair de plus) : à l'écriture sur ce qui entre dans zstd, à la
// lecture sur ce qui en sort, jusqu'à la fin de la trame.
//
// LA CONFIANCE VIENT DE L'OPÉRATEUR. La clé publique que porte l'archive sert à vérifier la signature ; elle ne vaut
// jamais confiance par elle-même. Les clés de confiance sont celles de `PLUME_BACKUP_TRUSTED_SIGNERS` (une clé
// publique n'est pas un secret : elle se pose en clair).
//
// LA CLÉ PRIVÉE vit dans le fichier de `PLUME_BACKUP_SIGNING_KEY_FILE`, lu comme le secret SSO par fichier
// (`guatx_core::secret::FileProvider`, octets verbatim). Cet idiome ne juge pas les droits du fichier, et cette
// lecture ne les juge pas non plus ; la sous-commande `backup-signing-keygen` crée le fichier en 0600. Le fichier est
// relu À CHAQUE SAUVEGARDE : une clé remplacée sert dès la sauvegarde suivante, sans redémarrer. Sa valeur n'est
// jamais journalisée ni mise dans un message.
// ============================================================================

/// Chemin du fichier de la clé PRIVÉE de signature des archives.
pub(crate) const CLE_BACKUP_SIGNING_KEY_FILE: &str = "PLUME_BACKUP_SIGNING_KEY_FILE";
/// Clés PUBLIQUES de confiance de la restauration (séparées par des virgules ou des blancs).
pub(crate) const CLE_BACKUP_TRUSTED_SIGNERS: &str = "PLUME_BACKUP_TRUSTED_SIGNERS";

/// Étiquette de domaine en tête du message signé : une signature d'archive ne vaut pour rien d'autre.
pub(crate) const ETIQUETTE_DE_DOMAINE: &[u8] = b"plume-archive-signature\0";
/// Version du format de signature, signée avec le condensé.
pub(crate) const VERSION_DE_SIGNATURE: u8 = 1;
/// Magic de la trame ignorable zstd qui porte la signature (plage réservée 0x184D2A50..=0x184D2A5F).
pub(crate) const MAGIC_DE_LA_TRAME: u32 = 0x184D_2A5C;
/// En-tête du contenu de la trame.
pub(crate) const ENTETE_DE_LA_TRAME: &[u8; 8] = b"PLUMESIG";
/// Contenu de la trame : en-tête, version, clé publique, signature.
pub(crate) const LONGUEUR_DU_CONTENU_DE_LA_TRAME: usize = 8 + 1 + 32 + 64;
/// Ce que la restauration accepte de lire après la trame zstd de la charge ; au-delà, l'archive est mal formée.
const RESTE_MAX: u64 = 4096;

/// Préfixe de la forme texte d'une clé PUBLIQUE de signature.
pub(crate) const PREFIXE_CLE_PUBLIQUE: &str = "plume-sig-ed25519:";
/// Préfixe de la ligne qui porte la clé PRIVÉE dans son fichier.
pub(crate) const PREFIXE_CLE_PRIVEE: &str = "plume-sig-ed25519-privee:";

/// Le message signé : étiquette, version, condensé.
pub(crate) fn message_signe(condense: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(ETIQUETTE_DE_DOMAINE.len() + 1 + 32);
    m.extend_from_slice(ETIQUETTE_DE_DOMAINE);
    m.push(VERSION_DE_SIGNATURE);
    m.extend_from_slice(condense);
    m
}

/// Forme texte d'une clé publique : `plume-sig-ed25519:<64 hex>`.
pub(crate) fn texte_de_cle_publique(cle: &ed25519_dalek::VerifyingKey) -> String {
    format!("{PREFIXE_CLE_PUBLIQUE}{}", hex_encode(cle.as_bytes()))
}

/// Empreinte courte d'une clé publique : les 16 premiers caractères hexadécimaux de son SHA-256.
pub(crate) fn empreinte(cle: &ed25519_dalek::VerifyingKey) -> String {
    use sha2::{Digest, Sha256};
    hex_encode(&Sha256::digest(cle.as_bytes()))[..16].to_string()
}

// ---------------------------------------------------------------------------- clé privée

/// Pourquoi une archive est partie NON signée. Vocabulaire fermé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CauseNonSignee {
    /// `PLUME_BACKUP_SIGNING_KEY_FILE` n'est pas posé.
    AucuneCleReglee,
    /// Le fichier est absent, vide ou illisible.
    FichierIllisible,
    /// Le fichier se lit mais ne porte pas une clé privée de signature.
    FichierMalForme,
}

impl CauseNonSignee {
    /// La phrase fixe de la ligne de résultat.
    pub(crate) fn phrase(self) -> &'static str {
        match self {
            CauseNonSignee::AucuneCleReglee => "aucune clé de signature réglée (PLUME_BACKUP_SIGNING_KEY_FILE)",
            CauseNonSignee::FichierIllisible => "fichier de clé de signature illisible (absent, vide ou refusé)",
            CauseNonSignee::FichierMalForme => "fichier de clé de signature mal formé",
        }
    }

    /// Le mot stable (champ d'événement).
    pub(crate) fn mot(self) -> &'static str {
        match self {
            CauseNonSignee::AucuneCleReglee => "aucune_cle_reglee",
            CauseNonSignee::FichierIllisible => "fichier_illisible",
            CauseNonSignee::FichierMalForme => "fichier_mal_forme",
        }
    }
}

/// Ce qu'une sauvegarde sait de sa clé de signature, lu UNE fois par sauvegarde.
pub(crate) enum CleDeSignature {
    Lue(ed25519_dalek::SigningKey),
    NonLue(CauseNonSignee),
}

/// La clé que règle la configuration : `PLUME_BACKUP_SIGNING_KEY_FILE` (`env > fichier PLUME_CONFIG`), puis le
/// fichier. Relue à chaque appel.
pub(crate) fn cle_de_signature_reglee() -> CleDeSignature {
    let chemin = reglage_sauvegarde(CLE_BACKUP_SIGNING_KEY_FILE);
    if chemin.trim().is_empty() {
        return CleDeSignature::NonLue(CauseNonSignee::AucuneCleReglee);
    }
    lire_la_cle_de_signature(&chemin)
}

/// Lit la clé privée dans `chemin` par l'idiome du secret SSO par fichier (`FileProvider`) : absent, vide ou
/// refusé -> illisible ; non UTF-8 ou sans ligne `plume-sig-ed25519-privee:<64 hex>` -> mal formé. Les lignes vides
/// et les commentaires `#` sont ignorés ; la première autre ligne décide.
pub(crate) fn lire_la_cle_de_signature(chemin: &str) -> CleDeSignature {
    use guatx_core::secret::{SecretError, SecretOutcome, SecretProvider, SecretRef};
    let texte = match guatx_core::secret::FileProvider.get(&SecretRef::file(chemin)) {
        Ok(SecretOutcome::Present(v)) => v.into_string(),
        Ok(SecretOutcome::NotFound) | Err(SecretError::Unreadable(_)) | Err(SecretError::Backend(_)) => {
            return CleDeSignature::NonLue(CauseNonSignee::FichierIllisible)
        }
        Err(SecretError::Malformed(_)) => return CleDeSignature::NonLue(CauseNonSignee::FichierMalForme),
    };
    let ligne = texte.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'));
    let octets = ligne
        .and_then(|l| l.strip_prefix(PREFIXE_CLE_PRIVEE))
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    match octets {
        Some(b) => CleDeSignature::Lue(ed25519_dalek::SigningKey::from_bytes(&b)),
        None => CleDeSignature::NonLue(CauseNonSignee::FichierMalForme),
    }
}

/// GÉNÈRE UNE PAIRE : 32 octets de `/dev/urandom`, écrits dans `chemin` par `poser_un_secret_neuf_ou_rien`
/// (création exclusive en 0600, synchronisée ; un fichier existant est REFUSÉ, jamais écrasé). Rend la clé PUBLIQUE
/// sous sa forme texte. La clé privée ne sort jamais de cette fonction autrement que dans le fichier.
pub(crate) fn generer_une_paire_de_signature(chemin: &str) -> Result<String, String> {
    use std::io::Read;
    let mut graine = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut graine))
        .map_err(|e| format!("aléa système illisible (/dev/urandom) : {e}"))?;
    let cle = ed25519_dalek::SigningKey::from_bytes(&graine);
    let publique = texte_de_cle_publique(&cle.verifying_key());
    let contenu = format!(
        "# plume : clé PRIVÉE de signature des archives (PLUME_BACKUP_SIGNING_KEY_FILE). Ne la copiez nulle part.\n\
         # clé publique correspondante : {publique}\n\
         {PREFIXE_CLE_PRIVEE}{}\n",
        hex_encode(&graine)
    );
    crate::poser_un_secret_neuf_ou_rien(chemin, contenu.as_bytes())?;
    Ok(publique)
}

// ---------------------------------------------------------------------------- clés de confiance

/// Lit une clé publique `plume-sig-ed25519:<64 hex>`.
pub(crate) fn cle_publique_depuis(texte: &str) -> Option<ed25519_dalek::VerifyingKey> {
    let b = hex_decode(texte.trim().strip_prefix(PREFIXE_CLE_PUBLIQUE)?)?;
    ed25519_dalek::VerifyingKey::from_bytes(&<[u8; 32]>::try_from(b).ok()?).ok()
}

/// Les clés de confiance d'une valeur brute de `PLUME_BACKUP_TRUSTED_SIGNERS` (virgules ou blancs). Une entrée qui
/// n'est pas une clé publique REFUSE la liste entière : une liste amputée en silence pourrait devenir vide et lever
/// l'exigence de signature en mode phrase de passe.
pub(crate) fn cles_de_confiance_depuis(brut: &str) -> Result<Vec<ed25519_dalek::VerifyingKey>, String> {
    brut.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|e| !e.is_empty())
        .enumerate()
        .map(|(i, e)| {
            cle_publique_depuis(e).ok_or_else(|| {
                format!(
                    "{CLE_BACKUP_TRUSTED_SIGNERS} : l'entrée n°{} n'est pas une clé publique de signature \
                     ({PREFIXE_CLE_PUBLIQUE}<64 caractères hexadécimaux>) — aucune restauration ni vérification sous une \
                     liste de confiance mal formée",
                    i + 1
                )
            })
        })
        .collect()
}

/// Les clés de confiance que règle la configuration (`env > fichier PLUME_CONFIG`).
pub(crate) fn cles_de_confiance_reglees() -> Result<Vec<ed25519_dalek::VerifyingKey>, String> {
    cles_de_confiance_depuis(&reglage_sauvegarde(CLE_BACKUP_TRUSTED_SIGNERS))
}

// ---------------------------------------------------------------------------- écriture

/// Écrivain transparent qui condense en SHA-256 ce qui le traverse (la charge, avant zstd).
pub(crate) struct EcrivainCondense<'a, W: std::io::Write> {
    inner: &'a mut W,
    sha: sha2::Sha256,
}

impl<'a, W: std::io::Write> EcrivainCondense<'a, W> {
    pub(crate) fn new(inner: &'a mut W) -> Self {
        use sha2::Digest;
        EcrivainCondense { inner, sha: sha2::Sha256::new() }
    }

    pub(crate) fn condense(self) -> [u8; 32] {
        use sha2::Digest;
        self.sha.finalize().into()
    }
}

impl<W: std::io::Write> std::io::Write for EcrivainCondense<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        let n = self.inner.write(buf)?;
        self.sha.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Ce que l'archive écrite porte. `NonSignee::dite` : la ligne de résultat le dit (archive au destinataire, ou clé
/// réglée mais non lue). En mode phrase de passe sans clé réglée, rien n'est dit : la ligne reste celle d'avant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SignatureEcrite {
    Signee { empreinte: String },
    NonSignee { cause: CauseNonSignee, dite: bool },
}

impl SignatureEcrite {
    /// L'état d'une sauvegarde en mode phrase de passe sans clé réglée : non signée, rien à dire.
    #[cfg(test)]
    pub(crate) const MUETTE: SignatureEcrite = SignatureEcrite::NonSignee { cause: CauseNonSignee::AucuneCleReglee, dite: false };

    /// Le segment de la ligne de résultat, vide quand rien n'est à dire.
    pub(crate) fn segment(&self) -> String {
        match self {
            SignatureEcrite::Signee { empreinte } => format!("  signature=signée (clé {empreinte})"),
            SignatureEcrite::NonSignee { dite: false, .. } => String::new(),
            SignatureEcrite::NonSignee { cause, .. } => format!("  signature=NON SIGNÉE ({})", cause.phrase()),
        }
    }
}

/// APRÈS la trame zstd de la charge (déjà finie), écrit dans `w` (le flux age) la trame ignorable de la signature
/// quand la clé est lue ; sinon n'écrit rien. Rend ce que l'archive porte.
pub(crate) fn ecrire_la_signature<W: std::io::Write>(
    w: &mut W,
    cle: &CleDeSignature,
    condense: &[u8; 32],
    au_destinataire: bool,
) -> std::io::Result<SignatureEcrite> {
    use ed25519_dalek::Signer;
    match cle {
        CleDeSignature::Lue(k) => {
            let signature = k.sign(&message_signe(condense));
            w.write_all(&MAGIC_DE_LA_TRAME.to_le_bytes())?;
            w.write_all(&(LONGUEUR_DU_CONTENU_DE_LA_TRAME as u32).to_le_bytes())?;
            w.write_all(ENTETE_DE_LA_TRAME)?;
            w.write_all(&[VERSION_DE_SIGNATURE])?;
            w.write_all(k.verifying_key().as_bytes())?;
            w.write_all(&signature.to_bytes())?;
            Ok(SignatureEcrite::Signee { empreinte: empreinte(&k.verifying_key()) })
        }
        CleDeSignature::NonLue(cause) => Ok(SignatureEcrite::NonSignee {
            cause: *cause,
            dite: au_destinataire || *cause != CauseNonSignee::AucuneCleReglee,
        }),
    }
}

// ---------------------------------------------------------------------------- lecture

/// Lecteur transparent qui condense en SHA-256 ce qui le traverse (la charge, à la sortie de zstd).
pub(crate) struct LecteurCondense<R: std::io::Read> {
    inner: R,
    sha: sha2::Sha256,
}

impl<R: std::io::Read> LecteurCondense<R> {
    pub(crate) fn new(inner: R) -> Self {
        use sha2::Digest;
        LecteurCondense { inner, sha: sha2::Sha256::new() }
    }

    /// Lit la charge jusqu'à sa fin (ce que la restauration n'a pas consommé est condensé aussi), puis rend le
    /// lecteur intérieur et le condensé de TOUTE la charge.
    pub(crate) fn finir(mut self) -> Result<(R, [u8; 32]), String> {
        use sha2::Digest;
        std::io::copy(&mut self, &mut std::io::sink()).map_err(|e| format!("restore : lecture de la fin de la charge : {e}"))?;
        Ok((self.inner, self.sha.finalize().into()))
    }
}

impl<R: std::io::Read> std::io::Read for LecteurCondense<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        let n = self.inner.read(buf)?;
        self.sha.update(&buf[..n]);
        Ok(n)
    }
}

/// Ce que l'archive porte après la trame zstd de sa charge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Trame {
    Absente,
    MalFormee,
    Presente { cle: [u8; 32], signature: [u8; 64] },
}

/// Lit `reste` (ce qui suit la trame zstd, dans le flux age) jusqu'à sa fin, borné à `RESTE_MAX` octets : rien ->
/// `Absente` ; exactement la trame de signature -> `Presente` ; toute autre chose -> `MalFormee`. Une erreur de
/// lecture (dernier bloc age non authentifié) est rendue telle quelle : ce n'est pas une signature.
pub(crate) fn lire_la_trame<R: std::io::Read>(reste: R) -> Result<Trame, String> {
    use std::io::Read;
    let mut octets = Vec::new();
    reste.take(RESTE_MAX + 1).read_to_end(&mut octets).map_err(|e| format!("restore : lecture de la fin de l'archive : {e}"))?;
    if octets.is_empty() {
        return Ok(Trame::Absente);
    }
    let attendu = 8 + LONGUEUR_DU_CONTENU_DE_LA_TRAME;
    if octets.len() != attendu
        || octets[0..4] != MAGIC_DE_LA_TRAME.to_le_bytes()
        || octets[4..8] != (LONGUEUR_DU_CONTENU_DE_LA_TRAME as u32).to_le_bytes()
        || &octets[8..16] != ENTETE_DE_LA_TRAME
        || octets[16] != VERSION_DE_SIGNATURE
    {
        return Ok(Trame::MalFormee);
    }
    let mut cle = [0u8; 32];
    cle.copy_from_slice(&octets[17..49]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&octets[49..113]);
    Ok(Trame::Presente { cle, signature })
}

// ---------------------------------------------------------------------------- jugement

/// Pour quoi la signature est jugée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Usage {
    /// Restauration : une archive non signée est refusée quand la signature est exigée, sauf drapeau.
    Restauration,
    /// Vérification (`backup-verify`, exercice) : une archive non signée est admise et dite.
    Verification,
}

/// Ce que l'opérateur fournit : ses clés de confiance, et le drapeau qui admet une archive NON signée.
pub(crate) struct PolitiqueDeSignature {
    pub(crate) confiance: Vec<ed25519_dalek::VerifyingKey>,
    pub(crate) admettre_non_signee: bool,
    pub(crate) usage: Usage,
}

impl PolitiqueDeSignature {
    pub(crate) fn de_restauration(confiance: Vec<ed25519_dalek::VerifyingKey>, admettre_non_signee: bool) -> Self {
        PolitiqueDeSignature { confiance, admettre_non_signee, usage: Usage::Restauration }
    }

    pub(crate) fn de_verification(confiance: Vec<ed25519_dalek::VerifyingKey>) -> Self {
        PolitiqueDeSignature { confiance, admettre_non_signee: true, usage: Usage::Verification }
    }
}

/// Le drapeau de la sous-commande `restore` qui admet une archive NON signée.
pub(crate) const DRAPEAU_ADMETTRE_NON_SIGNEE: &str = "--allow-unsigned";

/// La politique de la sous-commande `restore` : clés de confiance de la configuration, et le drapeau lu dans ses
/// arguments.
pub(crate) fn politique_de_la_sous_commande_restore(args: &[String]) -> Result<PolitiqueDeSignature, String> {
    let admettre = args.iter().skip(2).any(|a| a == DRAPEAU_ADMETTRE_NON_SIGNEE);
    Ok(PolitiqueDeSignature::de_restauration(cles_de_confiance_reglees()?, admettre))
}

/// Une archive ADMISE, et ce qu'on sait de son émetteur.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IssueDeSignature {
    /// Signature valide d'une clé de confiance.
    Verifiee { empreinte: String },
    /// Signature valide, aucune clé de confiance fournie : l'émetteur n'est pas jugé.
    ValideNonJugee { empreinte: String },
    /// Archive non signée, signature non exigée (phrase de passe sans clé de confiance, ou vérification).
    NonSignee,
    /// Archive non signée, signature exigée, admise par le drapeau de l'opérateur.
    NonSigneeAdmiseParLeDrapeau,
}

impl IssueDeSignature {
    /// La phrase fixe de la ligne de résultat.
    pub(crate) fn phrase(&self) -> String {
        match self {
            IssueDeSignature::Verifiee { empreinte } => format!("signature vérifiée : signataire de confiance (clé {empreinte})"),
            IssueDeSignature::ValideNonJugee { empreinte } => format!(
                "signature valide, signataire NON JUGÉ : aucune clé de confiance fournie ({CLE_BACKUP_TRUSTED_SIGNERS}) (clé {empreinte})"),
            IssueDeSignature::NonSignee => "archive NON SIGNÉE : son émetteur n'est pas prouvé".to_string(),
            IssueDeSignature::NonSigneeAdmiseParLeDrapeau => format!(
                "archive NON SIGNÉE, admise sans signature par le drapeau {DRAPEAU_ADMETTRE_NON_SIGNEE} : son émetteur n'est pas prouvé"),
        }
    }

    /// Le mot stable de l'attestation d'exercice.
    pub(crate) fn mot(&self) -> &'static str {
        match self {
            IssueDeSignature::Verifiee { .. } => "verifiee",
            IssueDeSignature::ValideNonJugee { .. } => "valide_non_jugee",
            IssueDeSignature::NonSignee | IssueDeSignature::NonSigneeAdmiseParLeDrapeau => "non_signee",
        }
    }
}

/// Les trois causes de refus. Vocabulaire fermé ; aucune ne recopie un octet de l'archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusDeSignature {
    NonSignee,
    SignataireNonDeConfiance,
    SignatureInvalide,
}

impl RefusDeSignature {
    pub(crate) fn phrase(self) -> &'static str {
        match self {
            RefusDeSignature::NonSignee => {
                "restore : signature : archive NON SIGNÉE, refusée (une archive d'avant la signature se restaure par le drapeau --allow-unsigned)"
            }
            RefusDeSignature::SignataireNonDeConfiance => {
                "restore : signature : signataire qui n'est pas de confiance, archive refusée (aucun drapeau ne la fait passer)"
            }
            RefusDeSignature::SignatureInvalide => {
                "restore : signature : signature INVALIDE (charge altérée, signature tronquée ou mal formée), archive refusée (aucun drapeau ne la fait passer)"
            }
        }
    }
}

/// LE JUGEMENT. Une signature présente est d'abord VÉRIFIÉE sur le condensé relu (`verify_strict`) : invalide ou mal
/// formée -> refus, quel que soit le drapeau. Valide : de confiance -> admise ; sinon refusée, sauf quand aucune clé
/// de confiance n'est fournie et que l'archive est à la phrase de passe ou seulement vérifiée (l'émetteur n'est alors
/// pas jugé, et c'est dit). Absente : refusée si la signature est exigée (restauration d'une archive au destinataire,
/// ou clé de confiance fournie), sauf drapeau.
pub(crate) fn juger_la_signature(
    au_destinataire: bool,
    trame: &Trame,
    condense: &[u8; 32],
    politique: &PolitiqueDeSignature,
) -> Result<IssueDeSignature, RefusDeSignature> {
    use ed25519_dalek::{Signature, VerifyingKey};
    match trame {
        Trame::MalFormee => Err(RefusDeSignature::SignatureInvalide),
        Trame::Presente { cle, signature } => {
            let cle = VerifyingKey::from_bytes(cle).map_err(|_| RefusDeSignature::SignatureInvalide)?;
            cle.verify_strict(&message_signe(condense), &Signature::from_bytes(signature))
                .map_err(|_| RefusDeSignature::SignatureInvalide)?;
            let empreinte = empreinte(&cle);
            if politique.confiance.iter().any(|c| c.as_bytes() == cle.as_bytes()) {
                return Ok(IssueDeSignature::Verifiee { empreinte });
            }
            if politique.confiance.is_empty() && (!au_destinataire || politique.usage == Usage::Verification) {
                return Ok(IssueDeSignature::ValideNonJugee { empreinte });
            }
            Err(RefusDeSignature::SignataireNonDeConfiance)
        }
        Trame::Absente => {
            let exigee = politique.usage == Usage::Restauration && (au_destinataire || !politique.confiance.is_empty());
            if !exigee {
                Ok(IssueDeSignature::NonSignee)
            } else if politique.admettre_non_signee {
                Ok(IssueDeSignature::NonSigneeAdmiseParLeDrapeau)
            } else {
                Err(RefusDeSignature::NonSignee)
            }
        }
    }
}

/// Fin de lecture et jugement : la charge est lue jusqu'au bout (condensé complet), la trame zstd close, puis ce qui
/// suit est lu et jugé. Appelé par la restauration AVANT la publication.
pub(crate) fn finir_et_juger<R: std::io::BufRead>(
    lecteur: LecteurCondense<zstd::Decoder<'static, R>>,
    au_destinataire: bool,
    politique: &PolitiqueDeSignature,
) -> Result<IssueDeSignature, String> {
    let (decodeur, condense) = lecteur.finir()?;
    let trame = lire_la_trame(decodeur.finish())?;
    juger_la_signature(au_destinataire, &trame, &condense, politique).map_err(|r| r.phrase().to_string())
}

// ---------------------------------------------------------------------------- santé

/// SIGNAL SOC NON PURGEABLE : une archive au DESTINATAIRE vient d'être publiée NON SIGNÉE. État dégradé, pas un échec.
/// Jumeau de `emit_backup_symmetric_signal` (source `plume-config`, `category='health'`, `origin='daemon'`, dédup
/// horaire), sévérité 3. Rien n'est émis pour une archive signée ni pour une archive à la phrase de passe. Rend vrai
/// si une ligne a été écrite.
pub(crate) fn emettre_le_signal_d_archive_non_signee(conn: &Connection, signature: &SignatureEcrite, au_destinataire: bool, now_ts: i64) -> bool {
    let SignatureEcrite::NonSignee { cause, .. } = signature else { return false };
    if !au_destinataire {
        return false;
    }
    let dedup = format!("plume-backup-unsigned-{}", now_ts / 3600);
    let msg = format!(
        "POSTURE BACKUP DÉGRADÉE : archive au destinataire age publiée NON SIGNÉE ({}). Quiconque connaît la clé \
         publique du destinataire peut fabriquer une archive que rien ne distingue de celle-ci. Générez une paire \
         (`plume-daemon backup-signing-keygen --out <fichier>`), posez {CLE_BACKUP_SIGNING_KEY_FILE}, et gardez la \
         clé publique avec l'identité de séquestre.",
        cause.phrase()
    );
    let fields = json!({ "backup_signature": "unsigned", "reason": cause.mot() }).to_string();
    let n = store()
        .insert_event(
            conn,
            &EventRow {
                ts: now_ts,
                source: "plume-config".into(),
                category: "health".into(),
                severity: 3,
                message: msg,
                host: Some("plume-daemon".into()),
                src_ip: None,
                dst_ip: None,
                url: None,
                dedup: Some(dedup),
                fields: Some(fields),
                engagement_id: String::new(),
                origin: "daemon".into(),
                env_id: None,
            },
        )
        .unwrap_or(0);
    n > 0
}
