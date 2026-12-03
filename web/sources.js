// sources.js — extracted from app.js (DEEP state-container split).
// Sources (inventaire + métadonnées d'affichage) + mutations de métadonnées (editor+, auditées).
import { $, LANG, apiSend, confirmModal, effacerLeRefusDUnGeste, fetchInto, fmtTs, humanAge, ic, modal, pagedList, peindreLeRefusDUnGeste, puitsDuRefusDUnGeste, socRole, toast, faceDansLaLangue, ilYA, noeudDuRefusDUneLecture, unRefusServiEnDeuxCents } from './core.js';
// `P10.29-c` — LES TEXTES COMPOSÉS DE L'INVENTAIRE DES SOURCES, DANS LES DEUX LANGUES (témoin 120c : l'invite des
// sources non déclarées, « déclarée par … le … » et deux titres de fenêtre restaient français sous `LANG='en'`).
const MOTS_DE_L_INVENTAIRE_DES_SOURCES = {
  non_declarees: { fr: "{n} source(s) que personne n'a déclarée(s) — ni ce dépôt, ni le démon, ni le produit, ni un connecteur, ni l'exploitant. ", en: '{n} source(s) nobody declared — neither this repository, nor the daemon, nor the product, nor a connector, nor the operator. ' },
  geste_de_declaration: { fr: 'Une source installée hors de ce dépôt se déclare ici : Actions → « déclarer attendue » (persistant, réversible, audité).', en: 'A source installed outside this repository is declared here: Actions → “declare expected” (persistent, reversible, audited).' },
  declaration_reservee: { fr: 'Une source installée hors de ce dépôt se déclare ici ; il faut le rôle éditeur ou administrateur (geste persistant, réversible, audité).', en: 'A source installed outside this repository is declared here; it takes the editor or administrator role (persistent, reversible, audited action).' },
  declaree_par: { fr: 'déclarée par {qui}{le}', en: 'declared by {qui}{le}' },
  declaree_non_attendue_par: { fr: 'déclarée NON attendue par {qui}{le}', en: 'declared NOT expected by {qui}{le}' },
  le: { fr: ' le {date}', en: ' on {date}' },
  declaree_par_la_sonde: { fr: 'déclarée par la sonde « {sonde} »', en: 'declared by the probe “{sonde}”' },
  editer: { fr: 'Éditer : {source}', en: 'Edit: {source}' },
  cadence_attendue: { fr: 'Cadence attendue : {source}', en: 'Expected cadence: {source}' },
  // `P10.29-r` — ce que la lecture refusée n'a pas servi, nommé devant sa face.
  inventaire: { fr: 'Inventaire des sources', en: 'Source inventory' },
};

// ============ SOURCES (inventaire + métadonnées d'affichage) ============
// ═════════════════════════════════════════════════════════════════════════════════════════════════
// `P11.18-f` — LE STATUT DE L'INVENTAIRE ET CELUI DE LA FRAÎCHEUR : LA MESURE D'ABORD, LE VERDICT ENSUITE.
//
// LA QUESTION POSÉE. « Le statut porté par l'inventaire fait-il doublon avec la vue de fraîcheur ? »
// Elle ne se tranche ni au goût ni au coup d'œil : elle se tranche en lisant D'OÙ chacun des deux
// affichages dérive.
//
// CE QUE LA LECTURE DONNE. Les deux dérivent de la MÊME grandeur, par la MÊME fonction :
// `daemon/src/handlers/sources.rs` et `daemon/src/handlers/freshness.rs` appellent tous deux
// `statut_de_source(age_s, pipeline_fresh, cadence)` — âge du dernier point d'`event_rollup`, fraîcheur
// du pipeline, cadence DÉCLARÉE — et cette fonction rend quatre mots : muet, en_retard, frais, calme.
// Sur ces quatre mots, la colonne « Statut » de l'inventaire est donc un MIROIR de la fraîcheur, et un
// miroir finit toujours par diverger : c'est la famille de défaut que ce dépôt poursuit.
//
// CE QUI N'EST PAS UN MIROIR, ET POURQUOI LA COLONNE RESTE. L'inventaire rend un CINQUIÈME mot que la
// fraîcheur ne peut pas rendre : `dormant`, posé par le démon quand l'inventaire ne retient aucun signe
// de vie sur sa fenêtre (`last_seen` nul — ses trois portes sont dites à `raisonDUnDormant`). Une source
// dans cet état n'a AUCUN flux dans `/api/freshness` — elle n'y
// figure pas du tout. Retirer la colonne ferait donc perdre une information que l'autre vue ne porte
// pas ; c'est ce que la mesure évite, et c'est pourquoi rien n'est retiré ici.
//
// CE QUE LE MIROIR COÛTAIT DÉJÀ, MESURÉ. Le mot `dormant` était rendu tel quel dans la colonne, et la
// légende de cette même vue ne le définissait nulle part : elle définissait « en attente » — un mot que
// le démon ne rend JAMAIS pour une source. Un lecteur voyait donc un état sans définition à côté d'une
// définition sans état. La table ci-dessous est désormais l'UNIQUE vocabulaire d'état de source de la
// console (pastille, couleur, rang de tri, mot court) ; `freshness.js` la LIT au lieu d'en tenir une
// copie, et la légende nomme `dormant` pour ce qu'il est.
// ═════════════════════════════════════════════════════════════════════════════════════════════════
// ═════════════════════════════════════════════════════════════════════════════════════════════════
// `P10.20-b` (rang 2) — LE SIXIÈME MOT : `non_lu`, ET IL N'EST PAS UN ÉTAT DE COLLECTE.
//
// CE QUE LE DÉMON SERT. `daemon/src/handlers/freshness.rs` rend `status: "non_lu"`
// (`STATUT_DE_SOURCE_NON_LU`) pour CHAQUE flux quand la santé du pipeline n'a pas été lue — la lecture
// dont dépend le mot de tous les autres — et pour le flux dont la lecture propre a échoué, qui porte en
// plus `non_lu: true` et sa `cause`. C'est le MÊME mot que `StatutCapteur::NonLu` sert déjà au panneau
// Intégrations (`P10.7-g`) : une console, un vocabulaire.
//
// CE QUI ÉTAIT FAUX, ET C'EST LE DÉFAUT LE PLUS GRAVE DE CE LOT. `etatDeSource` ne connaissait pas ce
// mot, et son repli — écrit pour un mot INCONNU — est `calme`, c'est-à-dire le ton bleu de la
// « collecte saine ». Un relevé dont AUCUNE ligne n'a pu être jugée se peignait donc comme un parc
// entier en bonne santé : un verdict qui RASSURE, formé précisément quand rien n'a été observé.
//
// CE QUE LA ROUTE SERT, RELU DANS `daemon/src/handlers/sources.rs`. L'échec de SA lecture de la fraîcheur
// du pipeline (typée depuis `P10.7-g`, lot 98) rend toujours l'INVENTAIRE ENTIER non lu
// (`corps_inventaire_non_lu`, `pipeline_fresh: null`, aucune source) : ce cas-là ne sort aucune ligne.
// MAIS LE MOT SORT DÉSORMAIS SUR UNE LIGNE — « `/api/sources` ne sert JAMAIS ce mot », écrit ici avant
// `P10.32-s`, est devenu FAUX avec ce lot du démon : une source dont la lecture de la dernière collecte
// hors aveu a RÉELLEMENT échoué (index absent, lecture interrompue) sort `status: "non_lu"`, avec la
// cause sous `derniere_collecte_non_etablie` et un `last_seen` qui reste celui du rollup (aveux compris).
// Le plafond de lignes atteint, lui, n'est PAS une lecture ratée : il sort un statut tiré de la borne
// (jamais `frais`, jamais `non_lu`) et le champ `derniere_collecte_au_dela_des_lignes`, lu par la colonne
// « Dernier vu ». Le mot vit donc dans cette table pour les deux surfaces : `freshness.js` la LIT, et
// l'inventaire le reçoit pour ses propres lignes.
//
// LE TON. Pastille et encre du plus grave — celles de `muet` —, JAMAIS celles de `calme` : c'est le
// geste que la rangée d'Intégrations tient déjà pour ses « capteur(s) non lu(s) ». Le RANG, lui, est
// distinct et le place AVANT `muet` : ce qui n'a pas été lu se regarde avant ce qui a été jugé. Le mot
// court est bilingue par construction — il n'est pas posé dans un puits que le lexique regarde.
// ═════════════════════════════════════════════════════════════════════════════════════════════════
// non_lu(rouge, hors collecte) > muet(rouge) > en_retard(orange) > attente(gris) > frais(vert) >
// calme(bleu) ; `dormant` prend le ton calme (la collecte n'est pas en cause) mais garde son mot,
// parce qu'il dit autre chose.
// Le mot court de `non_lu` est DÉCLARÉ À PART, et non dans la table : un choix `LANG` posé DANS le
// littéral d'objet range ses VOISINS du même côté aux yeux de la garde du lexique — `en retard` et
// `en attente` cessaient d'être avoués hors-regard sans que rien n'ait changé pour eux. Un aveu qui
// rétrécit parce qu'on a écrit à côté est un aveu faux.
const MOT_COURT_DE_L_ETAT_NON_LU = LANG === 'en' ? 'not read' : 'non lu';
// `P10.32-s` — LES AUTRES MOTS COURTS, DANS LA LANGUE DE L'ÉCRAN. Le lexique ne rattrapait que ceux qu'un nœud porte
// SEUL (« muet », « calme »…) ; « en retard » et « en attente » n'y étaient pas, et dans la rangée de la fraîcheur le mot
// suit un nombre dans le même nœud (« 3 calme »), qu'aucune clé n'égale. Les faces anglaises sont celles du lexique là
// où il en portait une ; le français est inchangé. « dormant » est le même mot dans les deux langues : il reste un littéral.
const MOTS_COURTS_D_ETAT_DE_SOURCE = {
  muet: { fr: 'muet', en: 'down' },
  en_retard: { fr: 'en retard', en: 'late' },
  attente: { fr: 'en attente', en: 'pending' },
  frais: { fr: 'frais', en: 'fresh' },
  calme: { fr: 'calme', en: 'quiet' },
};
const ETAT_DE_SOURCE = {
  non_lu:    { dot: 'muet',    txt: 'bad',   rang: -1, court: MOT_COURT_DE_L_ETAT_NON_LU },
  muet:      { dot: 'muet',    txt: 'bad',   rang: 0, court: faceDansLaLangue(MOTS_COURTS_D_ETAT_DE_SOURCE.muet) },
  en_retard: { dot: 'warn',    txt: 'fwarn', rang: 1, court: faceDansLaLangue(MOTS_COURTS_D_ETAT_DE_SOURCE.en_retard) },
  attente:   { dot: 'attente', txt: 'mut',   rang: 2, court: faceDansLaLangue(MOTS_COURTS_D_ETAT_DE_SOURCE.attente) },
  frais:     { dot: 'frais',   txt: 'ok',    rang: 3, court: faceDansLaLangue(MOTS_COURTS_D_ETAT_DE_SOURCE.frais) },
  calme:     { dot: 'calme',   txt: 'calm',  rang: 4, court: faceDansLaLangue(MOTS_COURTS_D_ETAT_DE_SOURCE.calme) },
  dormant:   { dot: 'calme',   txt: 'calm',  rang: 4, court: 'dormant' },
};
// Les mots que le démon a rendus sous d'autres noms, ramenés au vocabulaire ci-dessus ; un mot INCONNU
// retombe sur `calme`, le repli que les deux surfaces tenaient déjà chacune de leur côté.
const ALIAS_D_ETAT_DE_SOURCE = { inconnu: 'attente', en_attente: 'attente' };
function etatDeSource(status) {
  const e = ALIAS_D_ETAT_DE_SOURCE[status] || status;
  return Object.prototype.hasOwnProperty.call(ETAT_DE_SOURCE, e) ? e : 'calme';
}
const rangDEtatDeSource = (etat) => (ETAT_DE_SOURCE[etat] ? ETAT_DE_SOURCE[etat].rang : 9);
// UN STATUT ABSENT N'EST PAS UN STATUT CALME. Le repli `calme` d'`etatDeSource` vaut pour un MOT que
// la console ne connaît pas, jamais pour l'ABSENCE de mot : une ligne sans verdict prendrait sinon le
// ton d'une collecte saine. Sans statut, pas de vocabulaire — la ligne le dit (tiret) et ferme la liste.
const vocDeSource = (s) => (s && s.status ? ETAT_DE_SOURCE[etatDeSource(s.status)] : null);
const rangDeSource = (s) => { const v = vocDeSource(s); return v ? v.rang : 9; };

// Libellé de la cadence DÉCLARÉE (par une sonde du démon OU par l'exploitant) — jamais la moyenne
// observée, qui est rendue à part. P11.3-c : « non déclarée » n'est PAS un défaut et ne se dit plus comme
// tel — c'est un blanc que personne n'a comblé, et l'événementiel est une RÉPONSE, pas un trou.
// `P10.32-s` — ces trois mots sont dans la langue de l'écran, et la vue Fraîcheur importe les MÊMES faces : la colonne
// Cadence de l'inventaire et la ligne d'un flux de la fraîcheur ne se contredisent plus sous l'anglais. Français inchangé.
const MOTS_DE_LA_CADENCE_DECLAREE = {
  continu: { fr: 'continu{intervalle}', en: 'continuous{intervalle}' },
  evenementiel: { fr: 'événementiel — pas de cadence par nature', en: 'event-driven — no cadence by nature' },
  sans_cadence: { fr: 'aucune cadence déclarée', en: 'no declared cadence' },
};
function cadenceLabel(s) {
  if (s.cadence_declaree === 'continue') return faceDansLaLangue(MOTS_DE_LA_CADENCE_DECLAREE.continu, { intervalle: s.cadence_interval_s ? ' · ' + humanAge(s.cadence_interval_s) : '' });
  if (s.cadence_declaree === 'evenementielle') return faceDansLaLangue(MOTS_DE_LA_CADENCE_DECLAREE.evenementiel);
  return faceDansLaLangue(MOTS_DE_LA_CADENCE_DECLAREE.sans_cadence);
}
// D'OÙ vient la cadence affichée, en clair : la sonde du démon, l'exploitant (avec sa date), ou personne.
// `P10.32-s` — l'infobulle de la colonne Cadence, dans la langue de l'écran : des faces rangées côte à côte, le français
// celui d'avant à l'octet. Le nom du déclarant et `cadence_declarant` sont des valeurs servies, collées telles quelles.
const MOTS_DE_L_INFOBULLE_DE_CADENCE = {
  evenementielle_par: { fr: 'déclarée événementielle par {qui}{le}', en: 'declared event-driven by {qui}{le}' },
  evenementielle: {
    fr: ' — le débit dépend d\'une activité extérieure : un silence ne prouve rien, cette source ne sera jamais « en retard ».',
    en: ' — the flow depends on an outside activity: a silence proves nothing, this source will never be “late”.' },
  continue: { fr: ' — au-delà de trois cycles sans donnée, le statut passe « en retard ».', en: ' — beyond three cycles without data, the status turns “late”.' },
  rythme: { fr: ' Rythme observé sur 24 h : ~1 donnée / {age}.', en: ' Rhythm observed over 24 h: ~1 data point / {age}.' },
  personne: {
    fr: 'Personne ne l\'a déclarée : ni une sonde du démon, ni l\'exploitant. Ce n\'est pas un défaut de collecte — la console ignore simplement le rythme attendu, donc cette source ne peut pas être « en retard ».',
    en: 'Nobody declared it: neither a daemon probe nor the operator. This is not a collection fault — the console simply does not know the expected rhythm, so this source cannot be “late”.' },
};
function cadenceTitre(s) {
  const le = s.cadence_le ? faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.le, { date: fmtTs(s.cadence_le) }) : '';
  const rythme = s.observed_interval_s ? faceDansLaLangue(MOTS_DE_L_INFOBULLE_DE_CADENCE.rythme, { age: humanAge(s.observed_interval_s) }) : '';
  if (s.cadence_declaree === 'evenementielle') {
    return (s.cadence_par ? faceDansLaLangue(MOTS_DE_L_INFOBULLE_DE_CADENCE.evenementielle_par, { qui: s.cadence_par, le }) : s.cadence_declarant || '')
      + faceDansLaLangue(MOTS_DE_L_INFOBULLE_DE_CADENCE.evenementielle);
  }
  if (s.cadence_declaree === 'continue') {
    return (s.cadence_par ? faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.declaree_par, { qui: s.cadence_par, le }) : s.cadence_declarant || '')
      + faceDansLaLangue(MOTS_DE_L_INFOBULLE_DE_CADENCE.continue) + rythme;
  }
  return faceDansLaLangue(MOTS_DE_L_INFOBULLE_DE_CADENCE.personne) + rythme;
}

// Le marquage / acquittement est un geste ÉDITORIAL : editor et admin (miroir du path-guard RBAC editor+).
const canEditSources = () => { const r = socRole(); return r === 'admin' || r === 'editor'; };

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// `P11.18-y` — CE QUE L'INVENTAIRE ÉCARTE SE DIT, ET CE QU'IL NE PEUT PAS COMPTER SE DIT AUSSI.
//
// LA MESURE, LE 2026-08-26. La route ne rend pas « les sources » : elle rend celles que DEUX bornes
// laissent passer. `daemon/src/handlers/sources.rs` lit `event_rollup` sous
// `WHERE bucket>=now-FENETRE_INVENTAIRE_S` (la fenêtre, déclarée dans `daemon/src/handlers/freshness.rs`)
// ET `HAVING SUM(n)>=3` (le volume) — une source qui a poussé une ou deux lignes sur la fenêtre n'est
// donc PAS dans la charge utile. La fenêtre était nommée à l'écran ; le seuil ne l'était NULLE PART.
// Sur une console de sécurité, « cette source n'existe pas » et « cette source est trop discrète pour
// mon seuil » sont deux faits opposés : une vue qui écarte en silence fait conclure au premier.
//
// CE QUE CETTE VUE NE PEUT PAS DIRE, ET POURQUOI ELLE NE L'INVENTE PAS. Le COMBIEN — le nombre de
// sources écartées — n'est dérivable d'AUCUNE charge utile servie à la console : la route ne rend que
// les lignes RETENUES, jamais leur complément, et aucune autre route ne porte la mesure (mesuré :
// `/api/freshness` applique les deux MÊMES bornes sur la même table — plus, le cas échéant, un filtre
// d'environnement — donc son compte de flux ne peut pas servir de complément). Le publier demande une
// écriture côté démon, hors de ce fichier ; ici, la vue DIT qu'elle ne le sait pas, ce qui vaut mieux
// que de laisser lire un inventaire complet.
//
// POURQUOI LES DEUX BORNES SONT ÉCRITES ICI. La route ne les publie pas : les nommer à l'écran demande
// de les recopier, et une copie finit toujours par diverger. Elle n'est donc pas laissée seule — le
// harnais ESM (témoin 41) DÉRIVE les deux valeurs du démon (la clause `HAVING` de la requête
// d'inventaire, la constante de fenêtre) et exige que le texte rendu les nomme : le jour où le démon
// bouge une borne sans que cette vue suive, le témoin rougit. C'est le même geste que la table
// `SOURCES_LIVREES` du démon, miroir dérivé tenu par une garde, jamais une liste libre.
const FENETRE_INVENTAIRE_JOURS = 7;
const SEUIL_EVENEMENTS_INVENTAIRE = 3;

// LE PÉRIMÈTRE EST RENDU MÊME SUR UNE LISTE VIDE — c'est le seul cas où le lecteur pourrait conclure
// « il n'y a rien » alors que la réponse est « rien n'a franchi les bornes ». Il est donc posé avant le
// tableau, et non dans la légende, qui ne paraît qu'avec des lignes.
function noteDePerimetreDeLInventaire() {
  const el = document.createElement('div'); el.className = 'muted srcperimetre';
  el.style.cssText = 'margin:0 0 9px;font-size:11px';
  el.textContent = LANG === 'en'
    ? 'What this inventory holds, and what it cannot count. The daemon only lets a source in once it has pushed at least '
      + SEUIL_EVENEMENTS_INVENTAIRE + ' event(s) over the last ' + FENETRE_INVENTAIRE_JOURS + ' days; below that, the source EXISTS and pushes, but is not in this list — unless someone has already put a declaration or a piece of metadata on it, in which case it does appear, with no retained data at all (« dormant »). HOW MANY sources are set aside this way: the route only returns the rows it kept, never their count — so this view cannot say, and does not make it up. A source missing from here is looked up in the events themselves by its name (source=…): finding it there proves it pushes.'
    : 'Ce que cet inventaire tient, et ce qu\'il ne peut pas compter. Le démon n\'y fait entrer une source qu\'à partir d\'au moins '
      + SEUIL_EVENEMENTS_INVENTAIRE + ' événement(s) poussé(s) sur les ' + FENETRE_INVENTAIRE_JOURS + ' derniers jours ; en dessous, la source EXISTE et pousse, mais ne figure pas dans cette liste — sauf si quelqu\'un a déjà posé une déclaration ou une métadonnée sur elle, auquel cas elle y entre sans aucune donnée retenue (« dormant »). COMBIEN de sources sont ainsi écartées : la route ne rend que les lignes qu\'elle a gardées, jamais leur compte — cette vue ne peut donc pas le dire, et ne l\'invente pas. Une source absente d\'ici se cherche dans les événements eux-mêmes par son nom (source=…) : l\'y trouver prouve qu\'elle pousse.';
  return el;
}

// CE QUE « dormant » DIT VRAIMENT, à côté du mot. RELU dans `daemon/src/handlers/sources.rs` (démon
// `P10.32-s`) : le statut `dormant` est posé sur `last == 0`, et `last` vaut 0 par TROIS portes.
//   (1) et (2) LA PORTE DES MARQUAGES (`obs.entry(src).or_insert((0, 0))`) : une source qui porte une
//       ligne de déclaration ou de métadonnée (`source_settings`, d'où `marquage` non nul) et que la
//       lecture du rollup n'a pas retenue — soit rien n'est arrivé, soit le volume reste sous le seuil
//       `HAVING`. Les deux arrivent sous le même mot, `n_24h` à 0, et rien ne les distingue.
//   (3) LES AVEUX SEULS : la source FRANCHIT les deux bornes, mais `event` ne retient d'elle, sous le
//       plafond de lecture (`LIGNES_HORS_AVEU_MAX`, `daemon/src/sondes.rs`), que des aveux « capteur
//       indisponible » (`last_du_rollup_hors_aveu` rend `None`). Une telle source n'a pas besoin d'être
//       déclarée pour être listée, et `n_24h` compte ses aveux (le volume du rollup).
// La phrase d'avant (« une source n'entre avec `last_seen` nul QUE par la porte des marquages », d'où
// « deux faits ») est FAUSSE depuis ce lot du démon : elle taisait la troisième porte, celle du capteur
// aveugle qui avoue. La charge utile PROUVE la troisième dans deux cas, et la raison le dit alors : aucun
// `marquage` (pas de ligne de déclaration, donc pas d'entrée par les marquages), ou un `n_24h` positif
// (la porte des marquages insère 0). Sinon, les trois restent possibles et la raison les nomme toutes.
// CE QUI N'EST PAS DIT : un événement réel horodaté à l'instant 0 rendrait lui aussi `last == 0` — cas
// pathologique que rien à l'écran ne distingue. Le plafond ATTEINT, lui, n'est pas un dormant : il sort
// avec une borne (cf. `noeudDuDernierVu`).
const MOTS_DU_DORMANT = {
  trois_portes: {
    fr: 'Aucun signe de vie RETENU par l\'inventaire sur sa fenêtre de {jours} jours. Trois faits différents arrivent sous ce même mot : soit rien n\'est arrivé, soit ce qui est arrivé reste sous le seuil de volume ({seuil} événement(s)) — ces deux-là ne concernent qu\'une source qui porte une déclaration ou une métadonnée, et « dernier vu » y est à blanc alors que la source a pu pousser —, soit tout ce que la base retient de cette source, sous le plafond de lecture du démon, n\'est qu\'aveux « capteur indisponible » : le capteur dit lui-même qu\'il ne collecte pas, et la colonne « 24 h » compte ces aveux.',
    en: 'No sign of life RETAINED by the inventory over its {jours}-day window. Three different facts land on this same word: either nothing arrived, or what arrived stays below the volume threshold ({seuil} event(s)) — those two only concern a source carrying a declaration or a piece of metadata, and « last seen » is blank there while the source may have pushed —, or everything the database retains of this source, under the daemon\'s read cap, is only “sensor unavailable” admissions: the sensor itself says it is not collecting, and the « 24 h » column counts those admissions.' },
  aveux_sans_marquage: {
    fr: ' Ici, c\'est le troisième : aucune déclaration ni métadonnée n\'est posée sur cette source, elle n\'est donc entrée que par ses propres lignes — et ce ne sont que des aveux d\'indisponibilité.',
    en: ' Here it is the third one: no declaration or metadata is set on this source, so it only came in through its own rows — and those are only unavailability admissions.' },
  aveux_comptes: {
    fr: ' Ici, c\'est le troisième : {n} ligne(s) comptée(s) sur 24 h sans aucun signe de vie retenu — ce sont des aveux d\'indisponibilité.',
    en: ' Here it is the third one: {n} row(s) counted over 24 h with no sign of life retained — those are unavailability admissions.' },
};
const raisonDUnDormant = (s) => {
  const bornes = { jours: FENETRE_INVENTAIRE_JOURS, seuil: SEUIL_EVENEMENTS_INVENTAIRE };
  const base = faceDansLaLangue(MOTS_DU_DORMANT.trois_portes, bornes);
  if (s && s.marquage === null) return base + faceDansLaLangue(MOTS_DU_DORMANT.aveux_sans_marquage);
  if (s && Number.isFinite(s.n_24h) && s.n_24h > 0) return base + faceDansLaLangue(MOTS_DU_DORMANT.aveux_comptes, { n: s.n_24h });
  return base;
};

// `P10.32-s` — LE FAIT BORNÉ DU DÉMON, LU. Quand la lecture hors aveu atteint son plafond sans trouver un
// seul événement réel, `/api/sources` sert `derniere_collecte_au_dela_des_lignes` = le NOMBRE de lignes
// lues (le plafond), et un `last_seen` qui est une BORNE : le dernier événement réel est AU PLUS TARD là.
// L'écrire « il y a … » comme une date vue serait affirmer une collecte que personne n'a observée ; la
// cellule dit donc « au moins … » et nomme le plafond, l'infobulle dit la nature de la borne. Champ
// absent, nul ou non numérique (démon antérieur, chemin nominal) -> l'affichage d'avant, à l'identique
// (« il y a … », l'infobulle porte la date).
// LA LECTURE RATÉE EST LA MÊME FAUTE, ET ELLE A LE MÊME REMÈDE. Une source dont la lecture hors aveu a
// RÉELLEMENT échoué sort `derniere_collecte_non_etablie` (la cause) avec un `last_seen` qui reste celui
// du rollup, AVEUX COMPRIS : ce n'est pas l'instant d'une collecte vue, c'est la dernière ligne comptée,
// peut-être un aveu « capteur indisponible ». Le rollup compte tout ce qu'`event` reçoit, donc le
// dernier événement réel est au plus tard là : c'est AUSSI une borne, et elle se dit « au moins … » avec
// la cause dans l'infobulle — jamais « il y a … ».
// LA FAÇON DE LE DIRE EST PARTAGÉE : `faceDuDernierVuBorne` sert aussi `freshness.js`, dont
// `/api/freshness` porte le même champ et la même cause sur ses flux d'événements (même emprunt que le
// vocabulaire d'état, `P11.18-f`) ; une surface ne dit pas « il y a » d'une borne que l'autre nomme.
const MOTS_DU_DERNIER_VU_BORNE = {
  cellule: { fr: 'au moins {age} — au-delà du plafond de lignes', en: 'at least {age} — beyond the row cap' },
  cellule_sans_age: { fr: 'au-delà du plafond de lignes', en: 'beyond the row cap' },
  titre: {
    fr: 'Aucun signe de vie de cette source dans ses {n} dernières lignes — le plafond de lecture du démon : seuls des aveux « capteur indisponible » s\'y trouvent. Le dernier événement réel, s\'il existe, est AU PLUS TARD au {date} : c\'est une BORNE, pas l\'instant d\'une collecte vue.',
    en: 'No sign of life from this source in its last {n} rows — the daemon\'s read cap: only “sensor unavailable” admissions are there. The last real event, if any, is AT THE LATEST at {date}: this is a BOUND, not the time of a collection seen.' },
  // `P10.32-s` — la cause d'une lecture ratée, écrite dans la cellule du statut (et pas seulement dans l'infobulle).
  cause: { fr: 'cause : « {cause} »', en: 'cause: “{cause}”' },
  cause_non_servie: { fr: 'cause non servie', en: 'cause not served' },
  cellule_non_etablie: { fr: 'au moins {age} — dernière collecte non établie', en: 'at least {age} — last collection not established' },
  cellule_non_etablie_sans_age: { fr: 'dernière collecte non établie', en: 'last collection not established' },
  titre_non_etabli: {
    fr: 'La lecture de la dernière collecte réelle a échoué (« {cause} ») : la date retenue est celle de la dernière ligne comptée par le rollup, aveux « capteur indisponible » compris. Le dernier événement réel, s\'il existe, est AU PLUS TARD au {date} : c\'est une BORNE, pas l\'instant d\'une collecte vue.',
    en: 'Reading the last real collection failed (“{cause}”): the date kept is that of the last row counted by the rollup, “sensor unavailable” admissions included. The last real event, if any, is AT THE LATEST at {date}: this is a BOUND, not the time of a collection seen.' },
};
const lignesAuDelaDuPlafond = (s) => (s && Number.isFinite(s.derniere_collecte_au_dela_des_lignes) && s.derniere_collecte_au_dela_des_lignes > 0
  ? s.derniere_collecte_au_dela_des_lignes : null);
// `P10.32-s` — LA CAUSE D'UNE LECTURE RATÉE, UNE SEULE FOIS POUR LES DEUX SURFACES (inventaire et fraîcheur, qui l'importe) :
// un texte servi non vide est cité ; absent, vide, nombre ou objet -> `null`, dit « cause non servie » par `faceDeLaCause`.
const causeServie = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);
const causeDeLaCollecteNonEtablie = (s) => (s ? causeServie(s.derniere_collecte_non_etablie) : null);
const faceDeLaCause = (v) => { const c = causeServie(v); return c === null ? faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.cause_non_servie) : faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.cause, { cause: c }); };
// `null` -> rien n'est borné, la date est une collecte vue ; sinon `{ texte, titre }`, dans la langue de la console.
function faceDuDernierVuBorne(s) {
  const age = s && Number.isFinite(s.age_s) ? humanAge(s.age_s) : null;
  const n = lignesAuDelaDuPlafond(s);
  if (n !== null) {
    return {
      texte: age !== null ? faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.cellule, { age }) : faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.cellule_sans_age),
      titre: faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.titre, { n, date: fmtTs(s.last_seen) }),
    };
  }
  const cause = causeDeLaCollecteNonEtablie(s);
  if (cause === null) return null;
  return {
    texte: age !== null ? faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.cellule_non_etablie, { age }) : faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.cellule_non_etablie_sans_age),
    titre: faceDansLaLangue(MOTS_DU_DERNIER_VU_BORNE.titre_non_etabli, { cause, date: fmtTs(s.last_seen) }),
  };
}
function noeudDuDernierVu(s) {
  const sp = document.createElement('span');
  const borne = faceDuDernierVuBorne(s);
  if (borne === null) {
    sp.textContent = s.last_seen ? ilYA(s.age_s) : '—'; if (s.last_seen) sp.title = fmtTs(s.last_seen);
    return sp;
  }
  sp.setAttribute('data-dernier-vu-borne', '1');
  sp.textContent = borne.texte;
  sp.title = borne.titre;
  return sp;
}

// RENDU PUR de l'inventaire à partir de la charge utile de /api/sources (exercé par le harnais ESM sur des
// objets fabriqués ; `loadSourcesView` ne fait que l'appeler après le fetch).
function renderSourcesInventory(wrap, d) {
  // `P10.7-g` (lot 98) — UN INVENTAIRE NON LU N'EST PAS UNE INGESTION EN PANNE. Le démon sert `ok: false`,
  // `pipeline_fresh: null` et la cause sous `error` : on écrit la cause, et rien d'autre — ni bandeau de panne,
  // ni note de périmètre, ni tableau vide qui se lirait « aucune source ».
  // `P10.29-r` — la cause sous la face nommée d'une lecture non servie (MESURÉ AVANT CE LOT, témoin 121rr : la cause NUE, seule
  // dans son nœud — ni ce qui n'est pas lu, ni que rien n'en est établi).
  if (d && d.error) {
    wrap.replaceChildren();
    const aveu = noeudDuRefusDUneLecture(unRefusServiEnDeuxCents(d), faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.inventaire), 'bad');
    aveu.style.cssText = 'margin:0 0 9px;font-size:12px';
    wrap.appendChild(aveu);
    return;
  }
  const sources = (d.sources || []).slice();
  // `P10.7-f` — UNE SOURCE INDÉTERMINÉE N'EST PAS UN ZÉRO ÉTABLI. Le démon sert `unexpected: null` (et
  // `expected: null`) quand la déclaration par connecteur n'a pas été lue : `Number(null)` vaut 0, donc le
  // tri initial la rangeait EXACTEMENT comme une source dont il est établi qu'elle n'est pas un signal —
  // au fond de la liste, sous les lignes déjà jugées. Le rang est donc TROIS ÉTATS et non un booléen :
  // inattendue (le signal) 2, indéterminée (le verdict manque, il faut le regarder) 1, jugée non-signal 0.
  const rangDeSignalDeSource = (s) => (s && s.unexpected) ? 2 : ((s && s.indeterminee) ? 1 : 0);
  // tri INITIAL : inattendues d'abord (signal), puis par statut, puis nom. Le tri par colonne (clic
  // en-tête) prend ensuite le relais via pagedList (mode client).
  sources.sort((a, c) => (rangDeSignalDeSource(c) - rangDeSignalDeSource(a))
    || (rangDeSource(a) - rangDeSource(c))
    || String(a.source).localeCompare(String(c.source)));
  wrap.replaceChildren();
  const banner = document.createElement('div');
  banner.className = d.pipeline_fresh ? 'muted' : 'bad';
  banner.style.cssText = 'margin:0 0 9px;font-size:12px';
  banner.textContent = d.pipeline_fresh
    ? 'Inventaire des sources d\'ingestion. Les déclarations et métadonnées ci-dessous (déclarée, cadence attendue, libellé, catégorie, note) ne changent que ce qui est AFFICHÉ — la collecte, les règles et les alertes ne sont jamais modifiées depuis cette console. La configuration des collecteurs hôte est hors périmètre.'
    : 'Ingestion en panne — aucune donnée reçue récemment.';
  wrap.appendChild(banner);
  // `P11.18-y` — LE PÉRIMÈTRE AVANT LA LISTE, ET MÊME QUAND ELLE EST VIDE (voir l'en-tête du module).
  // `P11.20-u` — MAIS SOUS LA GARDE DE CE QU'IL COMMENTE. La note explique un vide INEXPLIQUÉ : « la liste
  // ne montre pas tout, et voici les bornes ». Quand le bandeau juste au-dessus a déjà DIT la cause — l'ingestion
  // est en panne —, l'ajouter donne DEUX explications d'un même vide sans dire laquelle s'applique, et prête à
  // une panne une raison bornée-et-honnête qui est fausse. Elle suit donc la MÊME garde que le bandeau.
  if (d.pipeline_fresh) wrap.appendChild(noteDePerimetreDeLInventaire());
  const tblHost = document.createElement('div'); wrap.appendChild(tblHost);
  const editable = canEditSources();
  const nUnexpected = sources.filter(s => s.unexpected).length;
  if (nUnexpected) {
    const hint = document.createElement('div'); hint.className = 'fwarn'; hint.style.cssText = 'margin:0 0 8px;font-size:12px';
    hint.textContent = faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.non_declarees, { n: nUnexpected })
      + faceDansLaLangue(editable ? MOTS_DE_L_INVENTAIRE_DES_SOURCES.geste_de_declaration : MOTS_DE_L_INVENTAIRE_DES_SOURCES.declaration_reservee);   // `P10.29-c`
    wrap.insertBefore(hint, tblHost);
  }
  // colonnes : render -> NŒUD (badges/pastilles/boutons survivent) ; sortVal -> clé de tri par colonne.
  const columns = [
    { key: 'source', label: 'Source', sortable: true, sortVal: s => s.source == null ? '' : s.source, render: s => {
      const f = document.createDocumentFragment();
      const nm = document.createElement('span'); nm.textContent = s.source == null ? '' : s.source; f.appendChild(nm);
      if (s.unexpected) {
        const bad = document.createElement('span'); bad.className = 'badge srcbadge-unexpected'; bad.textContent = 'non déclarée';
        bad.style.cssText = 'margin-left:6px;color:var(--warn);border-color:color-mix(in srgb,var(--warn) 40%,transparent)';
        bad.title = 'Personne n\'a déclaré cette source — un signal à examiner, pas un défaut de collecte. Si elle est voulue (une sonde installée hors de ce dépôt l\'est autant qu\'une autre), un éditeur la déclare depuis Actions.';
        f.appendChild(bad);
      }
      // P11.16-a — LE PRODUCTEUR EST ÉCRIT SOUS LE NOM. Relevé en usage réel le 2026-08-25 : une source
      // figure à l'inventaire et celui-là même qui a installé le produit ne sait ni d'où elle vient ni où
      // on la déclare. LE NOM D'UNE SOURCE NE NOMME PAS SON PRODUCTEUR : les deux diffèrent souvent, et
      // aucune lecture de l'écran ne permettait de les rapprocher.
      //
      // LE RAPPROCHEMENT N'EST PAS ÉCRIT ICI, ET IL NE PEUT PAS L'ÊTRE. Une table nom-de-capteur ->
      // nom-de-source recopiée dans la console serait fausse au premier capteur ajouté, et donnerait
      // l'illusion d'une couverture. Le démon la DÉRIVE déjà (`raison_attendue` nomme le fichier livré, la
      // sonde, le produit ou le connecteur qui émet la source, et une garde tient cette dérivation contre
      // les fichiers livrés) ; elle n'était rendue que sous la colonne « Déclarée », en 10 px, là où un
      // lecteur cherche un oui/non et non une provenance. Elle est désormais SOUS LE NOM, où la question
      // se pose.
      //
      // CE QUI DÉCIDE EST DÉRIVÉ DE DEUX BOOLÉENS PUBLIÉS, jamais d'une liste : `in_collectors` dit que le
      // démon connaît un producteur PAR CONSTRUCTION, et `expected` que ce verdict-là n'a pas été remplacé
      // par un geste humain (un retrait rend le geste à la place du producteur — le nom du producteur
      // n'est alors plus dans la charge utile, et l'inventer serait une devinette). Là où la console ne
      // peut pas nommer, elle le DIT : un blanc se lirait comme une origine évidente.
      const prod = document.createElement('span'); prod.className = 'muted srcprod'; prod.style.cssText = 'display:block;font-size:10px';
      // P11.16-a — LE QUATRIÈME CAS, QUI RENDAIT UN BLANC. Les deux booléens décidaient de trois cas, mais
      // le premier posait `s.raison_attendue || ''` : une charge utile qui déclare le producteur connu par
      // construction SANS en rendre le nom (un démon antérieur au champ, un champ renommé) laissait une
      // ligne VIDE sous le nom de la source — exactement le blanc que le reste de ce bloc refuse, et qui se
      // lit comme une origine évidente. La règle que ce bloc énonce vaut maintenant sur ses quatre chemins.
      if (s.in_collectors && s.expected && !s.raison_attendue) {
        prod.textContent = LANG === 'en' ? 'producer known by construction, but this route did not name it' : 'producteur connu par construction, mais cette route ne l\'a pas nommé';
        prod.title = LANG === 'en' ? 'The daemon says a shipped producer emits this source, yet the payload carries no name for it — an older daemon, or a renamed field. The console does not guess one: it says what it received.' : 'Le démon dit qu\'un producteur livré émet cette source, mais la charge utile n\'en porte aucun nom — démon antérieur au champ, ou champ renommé. La console n\'en devine pas : elle dit ce qu\'elle a reçu.';
      } else if (s.in_collectors && s.expected) {
        prod.textContent = s.raison_attendue;
        prod.title = LANG === 'en' ? 'Where this source comes from: the producer that emits it, derived from what this repository ships, observes, aggregates or configures — never from a hand-written table. A source name and its producer name often differ. A sensor is enabled or removed on the host (its collector and its timer), not from this console.' : 'D\'où vient cette source : le producteur qui l\'émet, dérivé de ce que ce dépôt livre, observe, agrège ou configure — jamais d\'une table écrite à la main. Le nom d\'une source et celui de son producteur diffèrent souvent. Un capteur s\'active ou se retire sur l\'hôte (son collecteur et son minuteur), pas depuis cette console.';
      } else if (s.in_collectors) {
        prod.textContent = LANG === 'en' ? 'producer known by construction, not named here while the declaration is withdrawn' : 'producteur connu par construction, non nommé ici tant que la déclaration est retirée';
        prod.title = LANG === 'en' ? 'A producer of this repository does emit this source, but the inventory renders the withdrawal gesture in place of its name. Restoring the declaration (Actions) brings the producer back.' : 'Un producteur de ce dépôt émet bien cette source, mais l\'inventaire rend le geste de retrait à la place de son nom. Rétablir la déclaration (Actions) fait réapparaître le producteur.';
      } else {
        prod.textContent = LANG === 'en' ? 'no producer named — the console does not know what emits this source' : 'aucun producteur nommé — la console ne sait pas ce qui émet cette source';
        prod.title = LANG === 'en' ? 'Matching a source with its producer is DERIVED from what the shipped producers declare: a probe installed outside this repository does not enter that derivation. Declaring a source expected says it is WANTED, never what EMITS it — so this blank is said rather than left to be guessed.' : 'Le rapprochement entre une source et son producteur est DÉRIVÉ de ce que les producteurs livrés déclarent : une sonde installée hors de ce dépôt n\'y entre pas. Déclarer une source attendue dit qu\'on la VEUT, jamais ce qui l\'ÉMET — ce blanc est donc dit, plutôt que laissé à deviner.';
      }
      f.appendChild(prod);
      // `P4.12-b` — depuis le démarrage du démon, les événements de cette source ÉCRITS sans adresse source :
      // les règles par entité (src_ip) ne les voient pas. `null` = aucun compté ; rien n'est dit alors.
      if (typeof s.without_src_ip_since_start === 'number' && s.without_src_ip_since_start > 0) {
        const sansAdresse = document.createElement('span'); sansAdresse.className = 'muted srcsansadresse'; sansAdresse.style.cssText = 'display:block;font-size:10px;color:var(--warn)';
        sansAdresse.textContent = LANG === 'en'
          ? s.without_src_ip_since_start + ' event(s) written without a source address since the daemon started — invisible to entity rules; a rename processor (fields.key->src_ip) fills the column'
          : s.without_src_ip_since_start + ' événement(s) écrit(s) sans adresse source depuis le démarrage du démon — invisibles des règles par entité ; un processeur rename (fields.clé->src_ip) remplit la colonne';
        f.appendChild(sansAdresse);
      }
      return f;
    } },
    { key: 'expected', label: 'Déclarée', sortable: true, sortVal: s => s.expected ? 1 : 0, render: s => {
      const f = document.createDocumentFragment();
      const exp = document.createElement('span'); exp.className = 'badge srcbadge-expected';
      // `P10.7-f` — LE TROISIÈME MOT, PARCE QU'AUCUN DES DEUX AUTRES N'EST VRAI. Le démon sert
      // `indeterminee: true` avec `expected` ET `unexpected` à `null` quand la déclaration par connecteur
      // n'a pas été lue (daemon/src/handlers/sources.rs) : « personne » — le mot que ce badge peignait par
      // défaut, `null` étant faux — AFFIRME qu'aucune des cinq voies ne déclare la source, c'est-à-dire
      // exactement ce que la lecture ratée n'a pas pu établir ; et « oui » nommerait un déclarant. La
      // RAISON servie est déjà écrite par la cellule de dessous (`s.raison_attendue`), qui nomme la lecture
      // manquante : ce badge n'en pose que le mot.
      if (s.indeterminee) {
        exp.textContent = 'indéterminée';
        exp.style.color = 'var(--warn)';
        exp.title = 'Verdict NON ÉTABLI : la déclaration par connecteur n\'a pas pu être lue. Ni « déclarée » ni « personne ne l\'a déclarée » ne serait vrai ici, et cette source n\'est PAS classée inattendue.';
      } else {
        // « attendu » veut dire DÉCLARÉ PAR QUELQU'UN : le badge nomme le déclarant plutôt qu'un oui/non nu.
        exp.textContent = s.expected ? (s.declaree_par || 'oui') : 'personne';
        exp.style.color = s.expected ? 'var(--ok)' : 'var(--warn)';
        exp.title = s.expected
          ? 'Cette source est DÉCLARÉE : quelqu\'un l\'a voulue. Le détail dit qui.'
          : 'Personne ne l\'a déclarée — ni ce dépôt, ni le démon, ni le produit, ni un connecteur, ni un humain de cette installation.';
      }
      f.appendChild(exp);
      // QUI l'a déclarée et QUAND : la provenance PROPRE du geste, jamais le dernier compte qui a touché
      // la ligne (le démon écrit `marquage.updated_by` seulement quand `set_expected` est joué).
      // P11.16-a — CETTE COLONNE NE RÉPÈTE PLUS LE PRODUCTEUR : il est écrit sous le nom (colonne Source),
      // et la même phrase rendue deux fois dans une ligne serait du bruit. Elle ne porte donc que ce qui
      // relève de la DÉCLARATION — le geste humain quand il existe, la déclaration que le producteur ne
      // porte pas, ou l'absence de toute déclaration. Une case vide dit alors : « rien de plus que ce que
      // la colonne Source vient de nommer ».
      const why = document.createElement('span'); why.className = 'muted srcwhy'; why.style.cssText = 'display:block;font-size:10px';
      const mark = s.marquage;
      const producteurSousLeNom = !!(s.in_collectors && s.expected);
      // `P10.7-f` — LA RAISON DE L'INDÉTERMINÉE PASSE AVANT LE GESTE HUMAIN. Un marquage posé sur la même
      // source (lecture INDÉPENDANTE, qui, elle, a abouti) ferait écrire « déclarée NON attendue par … » à
      // la place de la raison servie — un geste ancien rendu à la place du fait du jour, qui est que le
      // verdict n'a pas pu être établi. Le mot du badge resterait seul, sans sa cause.
      if (s.indeterminee) {
        why.textContent = s.raison_attendue || '';
      } else if (mark && mark.updated_by && ((mark.expected && !s.in_collectors) || !mark.expected)) {
        why.textContent = faceDansLaLangue(mark.expected ? MOTS_DE_L_INVENTAIRE_DES_SOURCES.declaree_par : MOTS_DE_L_INVENTAIRE_DES_SOURCES.declaree_non_attendue_par, { qui: mark.updated_by, le: mark.updated ? faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.le, { date: fmtTs(mark.updated) }) : '' });
      } else if (s.raison_attendue && !producteurSousLeNom) {
        why.textContent = s.raison_attendue;
      } else if (!s.raison_attendue && !s.expected) {
        // P11.16-a — « aucune déclaration » NE SE DIT QUE LÀ OÙ PERSONNE N'A DÉCLARÉ. Sans la seconde
        // condition, une ligne DÉCLARÉE dont la route n'a pas rendu la raison (le quatrième cas traité
        // sous le nom) portait un badge nommant son déclarant À CÔTÉ de « aucune déclaration » : la
        // cellule démentait le badge de la même ligne. Une absence de RAISON n'est pas une absence de
        // DÉCLARATION, et l'inventaire ne peut pas dire les deux à la fois.
        why.textContent = 'aucune déclaration';
      }
      if (why.textContent) f.appendChild(why);
      return f;
    } },
    { key: 'cadence', label: 'Cadence', sortable: true, sortVal: s => cadenceLabel(s), render: s => {
      const f = document.createDocumentFragment();
      const sp = document.createElement('span'); sp.textContent = cadenceLabel(s); sp.title = cadenceTitre(s);
      f.appendChild(sp);
      const qui = document.createElement('span'); qui.className = 'muted srccadwho'; qui.style.cssText = 'display:block;font-size:10px';
      qui.textContent = s.cadence_par ? faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.declaree_par, { qui: s.cadence_par, le: s.cadence_le ? faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.le, { date: fmtTs(s.cadence_le) }) : '' })
        : s.cadence_capteur ? faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.declaree_par_la_sonde, { sonde: s.cadence_capteur })
        : 'personne ne l\'a déclarée';
      f.appendChild(qui);
      return f;
    } },
    { key: 'age', label: 'Dernier vu', sortable: true, sortVal: s => s.last_seen || 0, render: s => noeudDuDernierVu(s) },
    { key: 'n_24h', label: '24 h', sortable: true, align: 'r', sortVal: s => s.n_24h || 0, render: s => s.n_24h != null ? String(s.n_24h) : '0' },
    { key: 'status', label: 'Statut', sortable: true, sortVal: s => rangDeSource(s), render: s => {
      const f = document.createDocumentFragment();
      const voc = vocDeSource(s);
      const dot = document.createElement('span'); dot.className = 'fdot ' + (voc ? voc.dot : 'calme');
      const lbl = document.createElement('b'); lbl.className = voc ? voc.txt : 'calm'; lbl.textContent = voc ? voc.court : '—';
      // `P11.18-y` — SEUL `dormant` porte sa raison, et il la porte parce qu'il RECOUVRE trois faits (voir
      // `raisonDUnDormant`, `P10.32-s` : « deux faits » taisait les aveux seuls). Les autres mots dérivent
      // d'un âge et d'une cadence, que la ligne montre déjà : leur coller une phrase de plus n'apprendrait rien.
      if (s && s.status && etatDeSource(s.status) === 'dormant') lbl.title = raisonDUnDormant(s);
      f.append(dot, lbl);
      // `P10.32-s` — UNE LECTURE RATÉE DIT SA CAUSE À CÔTÉ DE « non lu », DANS LE DOCUMENT. La cause servie sous
      // `derniere_collecte_non_etablie` n'était citée que dans l'infobulle de « Dernier vu » : au clavier, sur un écran
      // tactile ou à l'impression, elle n'existait pas. Elle est écrite ici en texte (jamais en balisage) ; absente,
      // vide ou d'une autre forme qu'un texte, elle se dit « cause non servie ». L'infobulle reste en plus.
      if (s && s.status && etatDeSource(s.status) === 'non_lu') {
        const cause = document.createElement('span'); cause.className = 'muted srccause'; cause.style.cssText = 'display:block;font-size:10px';
        cause.setAttribute('data-cause-de-la-lecture-ratee', '1');
        cause.textContent = faceDeLaCause(s.derniere_collecte_non_etablie);
        f.appendChild(cause);
      }
      return f;
    } },
    { key: 'category', label: 'Catégorie', sortable: true, sortVal: s => s.category || '', render: s => s.category || '—' },
    { key: 'note', label: 'Note', render: s => { const sp = document.createElement('span'); sp.textContent = s.note || ''; if (s.note) sp.title = s.note; return sp; } },
  ];
  if (editable) columns.push({ key: 'actions', label: 'Actions', render: s => {
    const box = document.createElement('span'); box.style.whiteSpace = 'nowrap';
    const edit = document.createElement('button'); edit.type = 'button'; edit.className = 'picon'; edit.innerHTML = ic('pencil');
    edit.title = 'Éditer libellé / catégorie / note'; edit.onclick = e => { e.stopPropagation(); editSourceMeta(s); };
    const tog = document.createElement('button'); tog.type = 'button';
    tog.className = 'picon srctoggle ' + (s.expected ? 'on' : 'off'); tog.style.marginLeft = '6px';
    tog.textContent = s.expected ? 'retirer la déclaration' : 'déclarer attendue';
    tog.title = s.expected ? 'Retirer la déclaration : la source redevient un signal à examiner (persistant, audité)' : 'Déclarer cette source voulue par cette installation (persistant, réversible, audité)';
    tog.onclick = e => { e.stopPropagation(); toggleExpected(s); };
    box.append(edit, tog);
    // LA CADENCE NE SE DÉCLARE QUE LÀ OÙ AUCUNE SONDE N'EN DÉCLARE : ailleurs, la sonde fait foi et le
    // démon REFUSE l'écriture — offrir le geste serait promettre un réglage qui n'aurait aucun effet.
    if (s.cadence_declarable) {
      const cad = document.createElement('button'); cad.type = 'button'; cad.className = 'picon srccadence'; cad.style.marginLeft = '6px';
      cad.textContent = 'déclarer la cadence';
      cad.title = 'Dire le rythme attendu de cette source (affichage seul : aucune alerte n\'en dérive)';
      cad.onclick = e => { e.stopPropagation(); declareCadence(s); };
      box.append(cad);
    }
    const clr = document.createElement('button'); clr.type = 'button'; clr.className = 'picon'; clr.style.marginLeft = '6px'; clr.innerHTML = ic('x');
    clr.title = 'Réinitialiser les déclarations et les métadonnées d\'affichage de cette source'; clr.onclick = e => { e.stopPropagation(); clearSourceMeta(s); };
    box.append(clr); return box;
  } });
  // `P11.18-m` — LA RECHERCHE PORTE SUR TOUT L'INVENTAIRE. `/api/sources` ne pagine pas et ne tronque pas :
  // ce que la vue reçoit est l'inventaire entier, dont la fenêtre de sept jours est déjà nommée dans la
  // légende ci-dessous. Le texte cherché est celui des cellules RENDUES — une source se cherche donc aussi
  // par le PRODUCTEUR écrit sous son nom, par le mot de son statut et par son déclarant.
  // `P11.18-z` — IDENTITÉ DE CETTE LISTE (littérale, stable, propre à elle) : éditer les métadonnées
  // d'une source, déclarer ou retirer « voulue par cette installation », déclarer une cadence ou
  // réinitialiser une source rappellent tous `loadSourcesView()`, qui refabrique l'hôte de la liste.
  pagedList(tblHost, { mode: 'client', pageSize: 50, rows: sources, columns, emptyText: 'aucune source', storeKey: 'soc_sources_inventory', recherche: true });
  if (sources.length) {
    const legend = document.createElement('div'); legend.className = 'muted'; legend.style.cssText = 'margin-top:8px;font-size:11px';
    legend.textContent = 'Statut = santé de collecte (même dérivation que Données → Fraîcheur) : frais (donnée < 15 min) · calme (collecte saine, source peu active) · en retard (cadence DÉCLARÉE continue dépassée — c\'est le « muet » du capteur dans Intégrations) · en attente (déclarée, pas encore de donnée) · muet (plus rien n\'arrive, toutes sources confondues). « Déclarée » veut dire voulue par QUELQU\'UN : ce dépôt (un fichier livré l\'émet), le démon (une sonde l\'observe), le produit (il l\'agrège), un connecteur configuré, ou l\'exploitant — une source installée hors de ce dépôt se déclare ici, et la colonne dit qui l\'a fait et quand. La cadence attendue se déclare de la même façon là où aucune sonde n\'en déclare : « aucune cadence déclarée » est un blanc, pas un défaut, et une source événementielle ou sans cadence n\'est jamais « en retard ».';
    wrap.appendChild(legend);
    // P11.16-a — CE QUE LA COLONNE « Source » DIT MAINTENANT, ET CE QU'ELLE NE PEUT PAS DIRE. Écrit dans
    // son PROPRE nœud, à côté de la légende existante : ajouté au même texte, il aurait rendu cette
    // légende-là intraduisible (le lexique apparie un nœud entier).
    const prov = document.createElement('div'); prov.className = 'muted'; prov.style.cssText = 'margin-top:6px;font-size:11px';
    prov.textContent = LANG === 'en' ? 'Under each source name: the PRODUCER that emits it. A source name does not name its producer — the two often differ — and this match is DERIVED from what the shipped producers declare, never from a hand-written table that would be wrong the day a sensor is added. A source installed outside this repository has no producer the console can name, and the screen says so instead of suggesting an obvious origin. Enabling or removing a sensor happens on the host (its collector and its timer): this console only ever changes what is DISPLAYED.' : 'Sous chaque nom de source : le PRODUCTEUR qui l\'émet. Le nom d\'une source ne nomme pas son producteur — les deux diffèrent souvent — et ce rapprochement est DÉRIVÉ de ce que les producteurs livrés déclarent, jamais d\'une table écrite à la main, qui serait fausse le jour où un capteur s\'ajoute. Une source installée hors de ce dépôt n\'a aucun producteur que la console sache nommer, et l\'écran le dit au lieu de laisser croire à une origine évidente. Activer ou retirer un capteur se fait sur l\'hôte (son collecteur et son minuteur) : cette console ne change jamais que ce qui est AFFICHÉ.';
    wrap.appendChild(prov);
    // `P11.18-f` — CE QUE CE STATUT PORTE DE PLUS QUE LA FRAÎCHEUR, dans son PROPRE nœud (ajouté au
    // texte ci-dessus, il l'aurait rendu intraduisible : le lexique apparie un nœud entier).
    const doublon = document.createElement('div'); doublon.className = 'muted'; doublon.style.cssText = 'margin-top:6px;font-size:11px';
    // `P11.18-y` — LA DÉFINITION DE « dormant » ÉTAIT FAUSSE dans un cas que le démon produit : elle
    // affirmait qu'aucune donnée n'avait été OBSERVÉE, alors que le mot couvre aussi une source qui a
    // poussé sous le seuil de volume (mesuré : `sources.rs`, la porte des marquages insère `(0, 0)` sans
    // regarder ce que la source a poussé). `P10.32-s` — ET ELLE ÉTAIT FAUSSE UNE SECONDE FOIS : « une source
    // déclarée ici », « deux faits ». Une source que personne n'a déclarée sort `dormant` dès que la base ne
    // retient d'elle que des aveux d'indisponibilité (troisième porte, cf. `raisonDUnDormant`). Ce que le
    // mot dit vraiment est dit — ici, et au survol du mot.
    doublon.textContent = LANG === 'en'
      ? 'Four of these words come from the SAME derivation as Data → Source freshness, on the same measure: they say the same thing, seen from the inventory. The fifth belongs to this view alone — « dormant » : a source of which the inventory RETAINED no sign of life over its '
        + FENETRE_INVENTAIRE_JOURS + '-day window, for one of three reasons the word does not always tell apart: nothing arrived, or the volume stays below the threshold named above (those two only for a source declared or annotated here), or everything retained is “sensor unavailable” admissions — the sensor says itself that it is not collecting, and the « 24 h » column counts them. Such a source has no feed at all in Source freshness, so it does not appear there.'
      : 'Quatre de ces mots viennent de la MÊME dérivation que Données → Fraîcheur des sources, sur la même mesure : ils disent la même chose, vue depuis l\'inventaire. Le cinquième n\'appartient qu\'à cette vue — « dormant » : une source dont l\'inventaire n\'a RETENU aucun signe de vie sur sa fenêtre de '
        + FENETRE_INVENTAIRE_JOURS + ' jours, pour l\'une de trois raisons que le mot ne distingue pas toujours : rien n\'est arrivé, ou le volume reste sous le seuil nommé plus haut (ces deux-là pour une source déclarée ou annotée ici), ou tout ce qui est retenu n\'est qu\'aveux « capteur indisponible » — le capteur dit lui-même qu\'il ne collecte pas, et la colonne « 24 h » les compte. Une telle source n\'a aucun flux dans Fraîcheur des sources, elle n\'y figure donc pas.';
    wrap.appendChild(doublon);
  }
}

async function loadSourcesView() {
  const wrap = $('#sources-body'); if (!wrap) return;
  const d = await fetchInto(wrap, '/sources'); if (!d) return;
  renderSourcesInventory(wrap, d);
}

// `P10.27-d` — LE PUITS DES GESTES SUR L'INVENTAIRE DES SOURCES, juste avant lui (hors de ce que `loadSourcesView`
// repeint) : réglages d'une source (libellé, catégorie, note, déclaration attendue, réinitialisation) et cadence
// déclarée. La forme est celle du point commun (`peindreLeRefusDUnGeste`, core.js). MESURÉ AVANT CE LOT (témoin 118) :
// « 503 {"error":"RÉGLAGES DE SOURCE INCHANGÉS : … » dans un avis qui s'efface, coupé avant ce qui reste vrai.
function puitsDesSources() { const hote = $('#sources-body'); return hote && hote.parentNode ? puitsDuRefusDUnGeste(hote.parentNode, 'sources', hote) : null; }
async function sourcePut(source, action, value) {
  const b = { source, action };
  if (value !== undefined) b.value = value;
  const puits = puitsDesSources(); effacerLeRefusDUnGeste(puits);
  try { await apiSend('/sources/settings', 'PUT', b); }
  catch (e) { peindreLeRefusDUnGeste(puits, e); return false; }
  return true;
}

async function editSourceMeta(s) {
  const r = await modal({
    title: faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.editer, { source: s.source }), okText: 'Enregistrer', danger: false, fields: [
      { name: 'label', label: 'Libellé', value: s.label || '', placeholder: 'nom lisible (affichage)' },
      { name: 'category', label: 'Catégorie', value: s.category || '', placeholder: 'ex: réseau, auth, système' },
      { name: 'note', label: 'Note', type: 'textarea', value: s.note || '', placeholder: 'note libre (affichage)' },
    ],
  });
  if (!r) return;
  const ops = [];
  if ((r.label || '') !== (s.label || '')) ops.push(['set_label', r.label || '']);
  if ((r.category || '') !== (s.category || '')) ops.push(['set_category', r.category || '']);
  if ((r.note || '') !== (s.note || '')) ops.push(['set_note', r.note || '']);
  if (!ops.length) { toast('aucune modification', 'info'); return; }
  for (const [action, value] of ops) { if (!await sourcePut(s.source, action, value)) return; }
  toast('métadonnées mises à jour', 'ok'); loadSourcesView();
}

async function toggleExpected(s) {
  const target = !s.expected;
  const suppressing = target && s.unexpected;   // déclarer une source que rien ne déclarait = étouffer un signal (audité sév. 3 côté démon)
  const msg = target
    ? `Déclarer « ${s.source} » attendue ?` + (s.unexpected ? ' Le signal « personne ne l\'a déclarée » disparaît, et l\'inventaire dira que vous l\'avez déclarée, avec la date. La collecte et les règles ne sont PAS modifiées (affichage seul). Geste persistant, réversible, audité.' : ' (affichage seul, geste audité)')
    : `Retirer la déclaration de « ${s.source} » ? (elle redevient un signal à examiner ; affichage seul, geste audité)`;
  if (!await confirmModal(msg, { danger: suppressing, okText: target ? 'Déclarer attendue' : 'Retirer la déclaration' })) return;
  if (await sourcePut(s.source, 'set_expected', target)) { toast('mis à jour', 'ok'); loadSourcesView(); }
}

// DÉCLARER LA CADENCE d'une source que ce dépôt n'observe pas. Trois réponses possibles, dont le RETRAIT :
// sans lui, un exploitant pourrait déclarer et jamais se dédire. Le démon refuse le geste là où une sonde
// déclare déjà — la question n'est donc pas posée dans ce cas (le bouton n'est pas rendu).
async function declareCadence(s) {
  const r = await modal({
    title: faceDansLaLangue(MOTS_DE_L_INVENTAIRE_DES_SOURCES.cadence_attendue, { source: s.source }), okText: 'Déclarer', danger: false,
    message: 'La cadence attendue sert au STATUT affiché (ici et dans Fraîcheur). Elle ne crée aucune alerte : le dead-man\'s-switch reste celui des sondes du démon.',
    validate: v => (v.nature === 'continue' && !(Number(v.interval_s) > 0)) ? 'Une cadence continue demande un intervalle en secondes.' : null,
    fields: [
      { name: 'nature', label: 'Nature', type: 'select', value: s.cadence_declaree === 'non_declaree' ? 'inconnue' : (s.cadence_declaree || 'inconnue'), options: [
        { value: 'continue', label: 'continue — un point est attendu à intervalle régulier' },
        { value: 'evenementielle', label: 'événementielle — pas de cadence par nature' },
        { value: 'inconnue', label: 'retirer la déclaration — la console ignore le rythme' },
      ] },
      { name: 'interval_s', label: 'Intervalle attendu (secondes, si continue)', value: s.cadence_interval_s ? String(s.cadence_interval_s) : '' },
    ],
  });
  if (!r) return;
  const b = { source: s.source, action: 'set_cadence', value: r.nature };
  if (r.nature === 'continue') b.interval_s = Number(r.interval_s || 0);
  const puits = puitsDesSources(); effacerLeRefusDUnGeste(puits);
  try { await apiSend('/sources/settings', 'PUT', b); }
  catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
  toast('cadence déclarée', 'ok'); loadSourcesView();
}

async function clearSourceMeta(s) {
  if (!await confirmModal(faceDansLaLangue({ fr: "Réinitialiser « {source} » (libellé, catégorie, note, déclaration attendue, cadence déclarée) ? La source reprend le verdict que ce dépôt en dérive. La collecte n'est pas touchée.", en: 'Reset “{source}” (label, category, note, expected declaration, declared cadence)? The source goes back to the verdict this repository derives for it. Collection is not touched.' }, { source: s.source }), { danger: true, okText: 'Réinitialiser' })) return;
  if (await sourcePut(s.source, 'clear')) { toast('réinitialisé', 'ok'); loadSourcesView(); }
}


export { loadSourcesView, renderSourcesInventory, ETAT_DE_SOURCE, etatDeSource, rangDEtatDeSource, sourcePut, declareCadence, faceDuDernierVuBorne, causeServie, faceDeLaCause, MOTS_DE_LA_CADENCE_DECLAREE };
