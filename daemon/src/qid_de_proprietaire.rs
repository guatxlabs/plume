//! `P10.32-c` — LE QID D'ANNULATION D'UNE REQUÊTE, LIÉ À SON PROPRIÉTAIRE PAR LE TYPE.
//!
//! `/api/cancel` n'honore une annulation que pour l'identité qui a lancé la requête, ou pour un admin
//! de la base ; sinon sa réponse est EXACTEMENT celle d'un qid inconnu. Le registre d'annulation
//! (`query_exec::cancel_register`) doit donc connaître le propriétaire de chaque entrée.
//!
//! POURQUOI UN TYPE. Le lien entre le qid du client et son propriétaire était porté par un TEXTE (une
//! marque en tête du qid, relue par le registre) : un qid sans marque posait une entrée sans propriétaire,
//! annulable par tout appelant de la base, et seul un témoin qui cherchait dans le source les appelants
//! passant un qid brut l'empêchait — témoin contourné par un alias d'import, un identifiant brut
//! (`r#…`) ou une macro locale. Ici, le registre et tous les chemins de lecture qui y mènent
//! (`run_query_ex`, `run_on_conn`, le tier froid) prennent un [`QidDeProprietaire`] : un texte venu du
//! client ne compile pas à leur place, sous quelque forme qu'il soit écrit.
//!
//! CE QUI REND LA FAUTE IMPOSSIBLE, et pourquoi le type vit dans ce module à lui :
//!   · ses champs sont PRIVÉS à ce module — `query_exec.rs` lui-même ne peut pas en bâtir un ;
//!   · aucune conversion depuis un texte : ni `From`, ni `FromStr`, ni `Deserialize`, ni `Default`, ni
//!     `Clone` (un appelant qui doit partager le qid entre la page et le COUNT le partage par `Arc`) ;
//!   · hors des tests, UN SEUL constructeur, [`QidDeProprietaire::de_la_requete`], qui lit le propriétaire
//!     dans l'`AuthUser` de l'appelant et JAMAIS dans le corps de la requête. Le corps ne fournit que le
//!     qid, tenu pour un texte opaque : un qid qui imite une forme liée reste au nom de qui l'envoie.
//!
//! CE QUE LE TYPE NE TIENT PAS : l'identité est `AuthUser::name`, si bien que deux identités de même nom
//! sur une même base (un compte et un jeton d'agent homonymes) se confondent.

use crate::AuthUser;
use serde_json::Value;

/// Le qid d'annulation d'une requête en vol et l'identité qui l'a lancée. Voir l'en-tête du module.
#[derive(Debug)]
pub(crate) struct QidDeProprietaire {
    proprietaire: String,
    qid: String,
}

impl QidDeProprietaire {
    /// LE constructeur de production : le qid du client (`qid` du corps, rogné), au nom de l'appelant
    /// authentifié. `None` sans qid (absent, non textuel ou vide après rognage) : la requête n'est pas
    /// annulable, comme avant.
    pub(crate) fn de_la_requete(au: &AuthUser, body: &Value) -> Option<Self> {
        let qid = body.get("qid").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty())?;
        Some(QidDeProprietaire { proprietaire: au.name.clone(), qid: qid.to_string() })
    }

    /// TESTS seulement : un qid au nom d'un propriétaire EXPLICITE, pour les témoins qui posent une
    /// entrée sans passer par la route.
    #[cfg(test)]
    pub(crate) fn pour_les_tests(proprietaire: &str, qid: &str) -> Self {
        QidDeProprietaire { proprietaire: proprietaire.to_string(), qid: qid.to_string() }
    }

    /// Le qid tel que le client l'a envoyé (rogné) : c'est lui que `/api/cancel` reçoit.
    pub(crate) fn qid(&self) -> &str {
        &self.qid
    }

    /// L'identité qui a lancé la requête.
    pub(crate) fn proprietaire(&self) -> &str {
        &self.proprietaire
    }
}
