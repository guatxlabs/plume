// Dashboards (P3) : tuiles, grilles de panneaux (chargement paresseux, rendu, export), instantané partageable (#54),
// diaporama (#54), vues (ensembles de dashboards) et favoris (#62). Extrait d'`app.js` par déplacement pur ; le
// câblage des boutons et les deux chargements initiaux sont exposés par `initDashboards()`, appelé par `app.js`
// au point où ce bloc vivait (un module s'exécute à l'import, avant l'enveloppe `fetch` d'`app.js`). Les seams
// (`viz.js`, `multitenant.js`) continuent de lire `loadDashboard` / `refreshPanels` via le ré-export d'`app.js`.
// `renderDashboard` est exporté pour le harnais. N'importe pas `app.js`.
import { $, fmtTs, ic, flashStopped, stopBtn, toast, modal, confirmModal, confirmWithConsequence, toCSV, downloadText, tsSlug, exportPDF, miniMenu, api, apiSend, phraseDuRefusDuDemon, makePager, noeudDUnePageServieVide, socIsAdmin, applyRoleClass, roleSansEcriturePartagee, LANG, puitsDuRefusDUnGeste, effacerLeRefusDUnGeste, peindreLeRefusDUnGeste, faceDansLaLangue, noeudDuRefusDUneLecture, refusDUneLectureServie, unRefusServiEnDeuxCents, cadreDUneReponseQuiNeVientPasDuDemon, phraseDUneReponseQuiNeVientPasDuDemon } from './core.js';
import { S } from './state.js';
import { coldShareBadge, coverageBadge, coverageHorizonNodes, provenanceBadge, currentFrom, currentTo, noeudsDeVizReglee, queryCount, runQuery, tableEl, vizElement } from './viz.js'; // `P10.5-q` : l'aveu de part froide que les panneaux reçoivent est LU
// P11.4-h : LE geste de copie de la console (mécanisme partagé).
import { boutonDeCopie } from './copie_et_selection.js';
import { prefGet, prefSet } from './prefs.js';
// P11.13-a : l'inventaire de ce que le produit porte DÉJÀ (modèles livrés, requêtes enregistrées,
// requêtes de règles), offert à qui compose un panneau. Ce module ne connaît rien d'un tableau de bord.
import { choisirDansLexistant } from './composer_depuis_lexistant.js';
import { ICONE_DE_REPRESENTATION, REPRESENTATIONS, poserLesRepresentations } from './representations.js'; // `P11.20-d` : une seule liste de représentations

// `P10.5-i` — CE QU'UN PANNEAU N'A PAS PU VOIR ARRIVE JUSQU'À L'ÉCRAN.
//
// Le démon publie `stats.coverage` sur TOUTE réponse de panneau — servie, mémorisée, ou figée dans un
// instantané. Sans ces deux fabriques, l'aveu arriverait dans le navigateur et ne s'afficherait nulle
// part : c'est le défaut déjà consigné « le démon avoue, la console n'écoute pas », et il serait
// recréé mot pour mot.
//
// LES DEUX GESTES SONT SÉPARÉS PARCE QU'ILS NE DISENT PAS LA MÊME CHOSE. Le BADGE ne paraît que si la
// fenêtre est réellement passée SOUS l'horizon (anti-fatigue : sinon douze panneaux sur douze le
// porteraient). La PHRASE d'horizon, elle, accompagne un corps SANS LIGNE — le cas fondateur de la clé :
// une courbe vide sur une fenêtre plus ancienne que l'horizon, que la console annonçait « aucune donnée
// sur la fenêtre », phrase FAUSSE (il y a eu des données ; elles n'existent plus).

/// Pose LES AVEUX d'une réponse de panneau, s'il y a lieu : la portée (l'horizon atteint) et la
/// provenance (un compte qui n'est qu'un plancher). `avant` = le nœud devant lequel les insérer
/// (`null` -> à la fin). Dans le corps d'un panneau l'aveu se lit AVANT ce qu'il qualifie ; sur une
/// carte d'instantané il se pose après le titre, qui est déjà là.
///
/// LES DEUX BADGES PASSENT PAR LE MÊME GESTE, parce que l'oubli était le même : le démon publiait
/// `provenance_non_derivee` + `rollup_note` et AUCUN module de la console ne les lisait — onze panneaux
/// livrés affichaient un nombre PLAFONNÉ par le top-N d'un pré-agrégé comme un nombre entier.
// `P10.32-o` — UNE CHARGE UTILE VALIDE SERVIE PÉRIMÉE DONT LE DERNIER RAFRAÎCHISSEMENT N'A PAS ABOUTI LE DIT À L'ÉCRAN.
// Le démon pose `stats.rafraichissement_en_echec = { cause, echoue_a }` (`CHAMP_DU_RAFRAICHISSEMENT_EN_ECHEC`,
// daemon/src/handlers/dashboards.rs) sur la charge VALIDE en cache : les lignes servies sont celles d'AVANT. Sans ce nœud,
// la carte les peignait comme le résultat courant. Les lignes restent affichées ; l'aveu les précède.
// LA FACE EST NEUTRE (vague BJ) : le démon pose ce champ pour TROIS faits distincts — le recalcul a échoué
// (`joindre_l_echec_a_la_charge_valide`, phrase de la classe), le calcul a RÉUSSI mais son résultat n'a pas pu être écrit
// au cache (`CAUSE_ECRITURE_DU_CACHE_REFUSEE`, daemon/src/handlers/panneau_avoue.rs) ou l'échec n'a pas pu l'être
// (`CAUSE_ECHEC_DU_CALCUL_NON_ECRIT_AU_CACHE`), et le panneau ne compile plus (refus du compilateur, instant du service).
// L'ancienne face (« le recalcul de ce panneau a échoué », « échec le ») était FAUSSE pour une écriture refusée. La face
// dit ce qui est vrai des trois — le dernier rafraîchissement n'a pas abouti — et laisse la cause servie dire lequel ;
// l'instant est celui de la tentative. Aucun tri par la cause : elle commence en minuscules, sans ouverture ancrable.
// La phrase servie (`cause`, jamais le texte du moteur) et l'instant (`echoue_a`, entier sûr positif seul) sont posés par
// `textContent` : une phrase balisée se lit, elle ne s'exécute pas. Champ absent (ou nul) : rien. Cause non servie : dit
// comme telle, jamais inventée.
const MOTS_DU_RAFRAICHISSEMENT_EN_ECHEC = {
  titre: { fr: "Lignes d'AVANT, servies périmées : le dernier rafraîchissement de ce panneau n'a pas abouti (calcul en échec, résultat non écrit au cache ou requête refusée) — la cause qui suit dit lequel",
    en: 'PREVIOUS rows, served stale: the last refresh of this panel did not complete (computation failed, result not written to the cache, or query refused) — the cause below says which' },
  sans_cause: { fr: 'cause non servie par le démon', en: 'cause not served by the daemon' },
  instant: { fr: 'tentative le {date}', en: 'attempted on {date}' },
  sans_ligne: { fr: "aucune ligne dans la charge servie, celle d'avant — le dernier rafraîchissement n'a pas abouti, rien n'est établi sur la fenêtre courante",
    en: 'no row in the served payload, the previous one — the last refresh did not complete, nothing is established on the current window' },
};
function noeudDuRafraichissementEnEchec(stats) {
  const r = stats ? stats.rafraichissement_en_echec : undefined;
  if (r === undefined || r === null) return null;
  const n = document.createElement('div');
  n.className = 'bad';
  n.setAttribute('data-rafraichissement-en-echec', '1');
  const dit = document.createElement('span');
  dit.textContent = faceDansLaLangue(MOTS_DU_RAFRAICHISSEMENT_EN_ECHEC.titre);
  const cause = r && typeof r.cause === 'string' && r.cause.trim() ? r.cause : '';
  const quand = r && Number.isSafeInteger(r.echoue_a) && r.echoue_a > 0
    ? ' · ' + faceDansLaLangue(MOTS_DU_RAFRAICHISSEMENT_EN_ECHEC.instant, { date: fmtTs(r.echoue_a) }) : '';
  n.append(dit, document.createTextNode(cause ? ' « ' + cause + ' »' : ' — ' + faceDansLaLangue(MOTS_DU_RAFRAICHISSEMENT_EN_ECHEC.sans_cause)), document.createTextNode(quand));
  return n;
}

function poserLesAveuxDuPanneau(hote, stats, avant) {
  const echec = noeudDuRafraichissementEnEchec(stats);
  if (echec) { if (avant) hote.insertBefore(echec, avant); else hote.appendChild(echec); }
  // `P10.5-q` — `stats.cold` arrivait jusqu'ici (panneaux tabulaires servis par /api/query, coffre des panneaux) et
  // personne ne le lisait : les quatre états du lot 65 et le cinquième (bande non lue) sont posés à côté des autres.
  for (const b of [coverageBadge(stats), provenanceBadge(stats), coldShareBadge(stats)]) {
    if (!b) continue;
    if (avant) hote.insertBefore(b, avant); else hote.appendChild(b);
  }
}

/// LE CORPS D'UN PANNEAU SANS LIGNE. `phrase` = le nœud texte que le site d'appel employait déjà — il
/// reste POSÉ CHEZ LUI (la garde du lexique le voit là où il est écrit), et cette fabrique décide
/// seulement s'il est CONSERVÉ ou REMPLACÉ. Aucun aveu -> comportement d'avant, à l'identique.
///
/// `laPhraseAffirmeUneAbsence` — CE QUE LA PHRASE DE L'APPELANT PRÉTEND, ET IL FAUT LE DIRE ICI. La
/// fabrique ne remplace une phrase que si elle est FAUSSE, et la fausseté dépend de ce qu'elle affirme :
///   * « aucune donnée sur la fenêtre » AFFIRME UNE ABSENCE -> faux dès que la fenêtre descend sous
///     l'horizon (il y a eu des données ; elles sont hors de portée) -> remplacé ;
///   * « … chargement (mesure en cours) » décrit un ÉTAT DU CALCUL, pas une absence -> il reste VRAI
///     quelle que soit la portée, et le jeter laissait l'écran dire « l'horizon s'arrête ici » sur un
///     corps que le démon déclare NON ENCORE CALCULÉ, pendant que la carte re-sonde toutes les 3 s.
/// Le défaut est asymétrique : retirer une phrase vraie et garder une phrase fausse sont la même faute.
// `P10.32-o` — LES CORPS SYNTHÉTIQUES DU DÉMON NE SONT PAS UNE ABSENCE. Chaque raison que `coverage_synthetique`
// (daemon/src/handlers/panneau_avoue.rs) pose sur un corps sans ligne a son entrée ICI. AUCUNE GARDE ne juge cet
// ensemble (reste nommé sous `P10.32-o` : une jambe statique a été essayée puis retirée, ses faux verts restant
// plausibles) ; les cinq raisons servies ont été relues à la main le 2026-11-03 et le témoin 164 rend chaque face.
// « aucune donnée sur la fenêtre » y serait FAUX : la phrase de l'appelant qui affirme une absence
// est remplacée. Ce que la carte en voit réellement :
//   · `paye_utile_illisible` — deux cents sans `warming` : la ligne de cache a été lue mais ne se décode pas. Atteint ce
//     chemin ;
//   · `mesure_en_cours` — servie avec `warming:true` : la carte la traite en chauffe AVANT tout rendu, et passe alors
//     `laPhraseAffirmeUneAbsence = false` ;
//   · `cache_non_lu`, `cache_non_ecrit`, `calcul_echoue` — servies avec `error` (cinq cent trois nommé de `serve_swr`, ou
//     corps d'échec `corps_d_echec`) : la carte les envoie au refus d'une lecture avant tout rendu (`if (!r.ok)` /
//     `j.error != null` → `nonServie()`), qui dit la cause entière.
// Les quatre dernières entrées ne sont donc PAS la face servie aujourd'hui : elles tiennent la ligne si un corps de ces
// raisons arrivait un jour ici sans `error` ni `warming` — jamais une absence. Même chose sous un rafraîchissement en
// échec : l'absence est celle de la charge d'avant, pas de la fenêtre courante.
const MOTS_DU_CORPS_SANS_LIGNE_NON_ETABLI = {
  paye_utile_illisible: { fr: "charge utile en cache ILLISIBLE : rien n'est établi sur la fenêtre — ce n'est pas une absence de données",
    en: 'cached payload UNREADABLE: nothing is established on the window — this is not an absence of data' },
  mesure_en_cours: { fr: "aucune ligne encore calculée pour cette fenêtre (mesure en cours) : rien n'est établi — ce n'est pas une absence de données",
    en: 'no row computed yet for this window (measurement in progress): nothing is established — this is not an absence of data' },
  calcul_echoue: { fr: "calcul de ce panneau en ÉCHEC : rien n'est établi sur la fenêtre — ce n'est pas une absence de données",
    en: 'computation of this panel FAILED: nothing is established on the window — this is not an absence of data' },
  cache_non_lu: { fr: "ligne de cache NON LUE : rien n'est établi sur la fenêtre — ce n'est pas une absence de données",
    en: 'cache row NOT READ: nothing is established on the window — this is not an absence of data' },
  cache_non_ecrit: { fr: "résultat NON ÉCRIT au cache : rien n'est établi sur la fenêtre — ce n'est pas une absence de données",
    en: 'result NOT WRITTEN to the cache: nothing is established on the window — this is not an absence of data' },
};
function phraseDUnCorpsSansLigneNonEtabli(stats) {
  const raison = stats && stats.coverage ? stats.coverage.reason : undefined;
  if (typeof raison === 'string' && Object.prototype.hasOwnProperty.call(MOTS_DU_CORPS_SANS_LIGNE_NON_ETABLI, raison)) return faceDansLaLangue(MOTS_DU_CORPS_SANS_LIGNE_NON_ETABLI[raison]);
  if (stats && stats.rafraichissement_en_echec != null) return faceDansLaLangue(MOTS_DU_RAFRAICHISSEMENT_EN_ECHEC.sans_ligne);
  return '';
}
function corpsSansLigne(stats, phrase, laPhraseAffirmeUneAbsence = true) {
  const d = document.createElement('div');
  const nonEtabli = laPhraseAffirmeUneAbsence ? phraseDUnCorpsSansLigneNonEtabli(stats) : '';
  d.className = nonEtabli ? 'bad' : 'muted';
  const h = coverageHorizonNodes(stats);
  if (nonEtabli) {
    d.setAttribute('data-corps-sans-ligne-non-etabli', '1');
    phrase = document.createTextNode(nonEtabli);
    laPhraseAffirmeUneAbsence = false;
  }
  if (!h) { d.appendChild(phrase); return d; }
  const dehors = !!(stats && stats.coverage && stats.coverage.older_outside_window === true);
  if (!dehors || !laPhraseAffirmeUneAbsence) d.append(phrase, document.createElement('br'));
  d.append(...h);
  return d;
}

// --- dashboards (P3) ---
// `P10.32-m` — LE CALENDRIER D'UNE CHAUFFE, ET SA FIN. Pure : rend le délai avant la prochaine relance, ou `null`
// quand le délai borné est franchi (la carte cesse de relancer et le dit). Les relances doublent depuis la première
// jusqu'à leur plafond : un démon qui calcule encore est relu vite, un démon qui ne finira pas n'est plus sondé sans
// fin. Valeurs de conception de la console, aucune n'est relevée sur une installation.
const CALENDRIER_DE_LA_CHAUFFE = { premiere_relance_ms: 3000, relance_maximale_ms: 30000, delai_borne_ms: 120000 };
function prochaineRelanceDeLaChauffe(ecouleMs, essai) {
  if (!(ecouleMs < CALENDRIER_DE_LA_CHAUFFE.delai_borne_ms)) return null;
  return Math.min(CALENDRIER_DE_LA_CHAUFFE.relance_maximale_ms, CALENDRIER_DE_LA_CHAUFFE.premiere_relance_ms * 2 ** Math.max(0, essai));
}
const MOTS_DE_LA_CHAUFFE_SANS_FIN = {
  n_a_pas_abouti: {
    fr: "Le calcul de ce panneau n'a pas abouti en {secondes} s : le serveur répond toujours qu'il le prépare. Budget de calcul dépassé, requête refusée côté serveur, ou rafraîchissement abandonné par un serveur saturé — la console n'en connaît pas la cause. Les relances automatiques sont arrêtées ; ouvrez la requête dans Recherche, avec un budget plus large, pour voir le résultat ou l'erreur, ou rafraîchissez le panneau pour réessayer.",
    en: 'The computation of this panel did not complete within {secondes} s: the server still answers that it is preparing it. Compute budget exceeded, query refused server-side, or refresh dropped by a saturated server — the console does not know the cause. Automatic retries are stopped; open the query in Search, with a larger budget, to see the result or the error, or refresh the panel to try again.' },
  ouvrir: { fr: 'Ouvrir dans Recherche', en: 'Open in Search' },
};
function noeudDeLaChauffeSansFin(ecouleMs, ouvrir) {
  const s = document.createElement('span');
  s.setAttribute('data-chauffe-sans-fin', '1');
  s.appendChild(document.createTextNode(faceDansLaLangue(MOTS_DE_LA_CHAUFFE_SANS_FIN.n_a_pas_abouti, { secondes: Math.round(ecouleMs / 1000) })));
  if (typeof ouvrir === 'function') {   // requête privée (texte masqué) : pas d'ouverture, comme l'outil de tête
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn';
    b.textContent = faceDansLaLangue(MOTS_DE_LA_CHAUFFE_SANS_FIN.ouvrir); b.onclick = ouvrir;
    s.append(document.createTextNode(' '), b);
  }
  return s;
}
/* state: editing, dashList, viewList, panelCards -> S (state.js) */ // mode édition + listes + cartes panneaux
const panelInflight = new Set();   // AbortControllers des panneaux en vol (bouton STOP de la vue Dashboards)
// #dash-stop visible TANT QU'un panneau est en vol ; load()'s finally rappelle ceci -> auto-masquage propre.
function syncDashStop(){ const sb=$('#dash-stop'); if(sb) sb.hidden = panelInflight.size===0; }
function stopDashboards() {
  panelInflight.forEach(c => { try { c.abort(); } catch (e) {} });
  panelInflight.clear();
  S.panelCards.forEach(card => { if (card._warmTimer) { clearTimeout(card._warmTimer); card._warmTimer = null; } });
  const sb = $('#dash-stop'); if (sb) sb.hidden = true;
}
function refreshDashboards() {
  const sb = $('#dash-stop'); if (sb) sb.hidden = false;
  S.panelCards.forEach(c => { if (c.isConnected && c._panel && c._panel.loaded) c._panel.reload('geste'); });   // `P10.32-m` : geste explicite, rouvre le délai de chauffe
  syncDashStop();   // load()'s finally rappelle syncDashStop -> le bouton se masque quand le dernier load se termine
}
// LAZY-LOAD des panneaux : on ne fait le fetch /api/panels/{id}/data QUE lorsque la carte entre dans le
// viewport (IntersectionObserver). Évite la RAFALE de N requêtes au chargement (tous les dashboards de la
// vue + tous leurs panneaux d'un coup), y compris ceux de l'onglet Dashboards encore caché, des dashboards
// repliés et des panneaux hors-écran. rootMargin 200px = précharge juste avant l'entrée à l'écran.
/* state: panelObserver -> S (state.js) */
function getPanelObserver() {
  if (S.panelObserver || !('IntersectionObserver' in window)) return S.panelObserver;
  S.panelObserver = new IntersectionObserver((entries) => {
    for (const en of entries) {
      const pn = en.target._panel; if (!pn) continue;
      pn.visible = en.isIntersecting;
      if (en.isIntersecting && !pn.loaded) { pn.loaded = true; pn.reload(); } // 1er fetch à l'apparition
    }
  }, { rootMargin: '200px' });
  return S.panelObserver;
}
// P5 : auto-refresh -> ne recharge QUE les panneaux suivant le global (window_s=0) ;
// un panneau a fenetre manuelle est fige (resync = remettre la fenetre a 0 dans l'edition).
// auto-refresh : ne recharge QUE les panneaux déjà chargés ET visibles (window_s===0) -> ne force pas le
// fetch des panneaux hors-écran/cachés à chaque tick (le lazy-load s'en charge à leur apparition).
// `P10.32-m` — `origine` = celle que le coureur des charges donne (`'geste'` pour un rafraîchissement demandé, l'en-tête
// « Rafraîchir maintenant » compris ; `'cadence'` pour l'auto-rafraîchissement) : seul un geste rouvre le délai de chauffe.
function refreshPanels(origine) { S.panelCards.forEach(c => { const pn = c._panel; if (c.isConnected && pn && pn.window_s === 0 && pn.loaded && pn.visible) pn.reload(origine); }); }
const VIZOPTS = REPRESENTATIONS; // `P11.20-d` : la liste unique (representations.js), plus une copie ici
// `P11.17-b` — L'ACCÈS À CE QUI EST DÉJÀ ENREGISTRÉ PART DE L'ENDROIT OÙ L'ON COMPOSE, ET PORTE LE NOM DE
// CE QU'IL OFFRE. La console offrait DEUX entrées voisines pour un même but, et une seule aboutissait :
// l'icône « + » (« Ajouter un panneau »), celle qu'on prend spontanément, ouvrait le formulaire nu ; et un
// second bouton, seul à mener à l'inventaire, était libellé « Partir de l'existant » — une formule qui ne
// contient aucun des mots que cherche quelqu'un qui veut ses MODÈLES ou ses REQUÊTES ENREGISTRÉES. Elles ne
// différaient pas que par le nom : la première n'était pas conditionnée au droit d'édition, la seconde
// l'était, donc il existait un état où l'on voyait l'entrée qui ne mène nulle part sans voir celle qui mène
// à l'inventaire. Il n'y a plus qu'UNE entrée — celle qu'on prend — et l'inventaire s'ouvre DEPUIS la
// fenêtre de composition, sous un libellé qui nomme les deux stocks qu'on y cherche. Plus de piège, et plus
// d'asymétrie de droit : il n'y a plus deux contrôles à conditionner.
//
// P11.13-a — LA FENÊTRE DE CHOIX NE S'IMBRIQUE PAS dans celle du panneau : la modale partagée ferme toute
// autre modale à son ouverture, donc imbriquer perdrait la promesse de la première. La composition est donc
// MISE DE CÔTÉ (ce qui est saisi est relevé avant de fermer), le choix s'ouvre seul, puis la composition
// revient — enrichie du choix, ou intacte si la fenêtre de choix est abandonnée. Rien n'est perdu par le
// détour : c'est ce qui permet à l'accès de vivre DANS le formulaire plutôt qu'avant lui.
function accesALexistant(relever) {
  const corps = document.createElement('div');
  const b = document.createElement('button');
  b.type = 'button'; b.className = 'btn dashcompose';
  // Bilingue PAR CONSTRUCTION (les deux langues sont ici, côte à côte) plutôt que par le lexique : le
  // libellé porte les mots que l'exploitant cherche, dans l'une et l'autre langue.
  b.textContent = LANG === 'en' ? 'Templates and saved queries…' : 'Modèles et requêtes enregistrées…';
  b.title = 'Composer un panneau depuis un modèle livré, une requête enregistrée ou une règle de détection';
  b.onclick = () => {
    const f = b.closest('form'); if (!f) return;
    const saisie = {};
    f.querySelectorAll('[data-n]').forEach(el => { saisie[el.dataset.n] = el.type === 'checkbox' ? el.checked : el.value; });
    relever(saisie);
    const annuler = f.querySelector('.m-cancel'); if (annuler) annuler.click();
  };
  corps.appendChild(b);
  return corps;
}

// `prefill` (P11.13-a) : ce qu'une définition existante apporte en plus de son texte — son nom, sa
// visualisation, et sa NATURE telle que le démon l'a déclarée. `is_soql` déclaré vaut mieux que la
// devinette locale : une règle en SQL brut dont le texte porte une barre verticale serait prise pour du
// GXQL par l'heuristique, et le panneau ne compilerait pas. La devinette reprend la main dès que le
// texte est ÉDITÉ — la nature déclarée ne vaut plus pour une requête qui n'est plus celle-là.
async function createPanelModal(did, query = '', prefill = {}) {
  // #54 — LIBRARY PANELS : proposer de RÉFÉRENCER une définition réutilisable (édité une fois, à jour partout).
  // `P10.7-z` — une bibliothèque NON LUE n'est pas une bibliothèque vide : la première entrée le dit, au lieu
  // d'offrir « aucun » comme si l'inventaire avait été consulté. Une panne de réseau compte comme non lue.
  let libs = [], bibliothequeNonLue = false;
  try { const rep = await api('/library-panels'); libs = rep.library_panels || []; bibliothequeNonLue = !!rep.error; } catch (e) { bibliothequeNonLue = true; }
  const aucun = bibliothequeNonLue
    ? (LANG === 'en' ? '— library NOT READ (the read failed): standalone panel only —' : '— bibliothèque NON LUE (la lecture a échoué) : panneau autonome seulement —')
    : '— aucun (panneau autonome) —';
  const libOpts = [{ value: '', label: aucun }, ...libs.map(l => ({ value: String(l.id), label: l.name + ' (' + l.viz + ')' }))];
  // `P11.17-b` — l'accès à l'inventaire vit DANS cette fenêtre (voir `accesALexistant`). `saisie` reste
  // `null` tant qu'on n'y touche pas : c'est ce qui distingue un abandon de la fenêtre d'un détour vers
  // l'inventaire, deux sorties que la modale partagée rend toutes deux par `null`.
  let saisie = null;
  const r = await modal({
    title: 'Nouveau panneau', okText: 'Créer', body: accesALexistant(v => { saisie = v; }), fields: [
      { name: 'library_panel_id', label: 'Panneau de bibliothèque (réutilisable)', type: 'select', value: prefill.library_panel_id || '', options: libOpts },
      { name: 'title', label: 'Titre', required: true, value: prefill.title || 'Panneau' },
      { name: 'query', label: 'Requête (GXQL ou SQL) — ignorée si un panneau de bibliothèque est choisi', type: 'textarea', required: false, value: query, placeholder: 'search source=sudo | stats count by source' },
      { name: 'viz', label: 'Visualisation', type: 'select', value: prefill.viz || 'table', options: VIZOPTS },
      { name: 'visibility', label: 'Panneau', type: 'select', value: prefill.visibility || 'shared', options: [{ value: 'shared', label: 'public' }, { value: 'private', label: 'privé' }] },
      { name: 'query_private', label: 'Requête privée (cacher le texte aux autres)', type: 'checkbox', value: !!prefill.query_private },
      { name: 'drill', label: 'Requête au clic / drill (optionnel : $value, $from, $to)', type: 'textarea', value: prefill.drill || '', placeholder: 'search source=$value | table ts,source,src_ip,message' },
    ],
  });
  // DÉTOUR PAR L'INVENTAIRE, puis retour à la composition. Le choix écrase titre, requête et nature ; tout
  // le reste de ce qui était saisi est rendu tel quel — un abandon du choix ne coûte donc rien non plus.
  // La NATURE déclarée ne survit au détour que si le texte n'a pas été touché : elle ne vaut que pour la
  // requête qu'elle décrit (même règle qu'à la validation, plus bas).
  if (r === null && saisie) {
    const c = await choisirDansLexistant();
    const natureTenue = prefill.is_soql !== undefined && String(saisie.query || '').trim() === String(query || '').trim();
    return createPanelModal(did, c ? c.requete : (saisie.query || ''), {
      title: c ? c.titre : saisie.title,
      viz: c ? c.viz : saisie.viz,
      is_soql: c ? c.is_soql : (natureTenue ? prefill.is_soql : undefined),
      library_panel_id: saisie.library_panel_id,
      visibility: saisie.visibility,
      query_private: saisie.query_private,
      drill: saisie.drill,
    });
  }
  if (!r) return;
  const libId = Number(r.library_panel_id) || 0;
  // P7.13-a — CE COMMENTAIRE AFFIRMAIT LE CONTRAIRE ET C'EST CE RAISONNEMENT QUI A OUVERT LE TROU : il
  // disait « pas de garde SQL brut ici, le library_panel a été gardé à SA création ». Or la garde de la
  // création vise l'AUTEUR de la définition, jamais celui qui CHOISIT de l'exécuter. Un editor pouvait
  // donc référencer une définition SQL brut d'admin et en lire le résultat (mesuré 2026-08-03 : 200,
  // 2 lignes de la table `user`). Le SERVEUR tranche désormais (`panel_create`/`panel_update` résolvent
  // panneau ∪ bibliothèque AVANT la porte) : ce chemin peut légitimement répondre 403, et l'UI le montre.
  // Sinon, panneau autonome : requête requise + garde SQL brut côté saisie.
  // `P10.27-d` — LE REFUS DE LA CRÉATION D'UN PANNEAU SE DIT PAR LA FORME PARTAGÉE (`peindreLeRefusDUnGeste`, core.js),
  // dans le puits des tableaux de bord posé avant la grille (`#dashview`, que `loadDashboards` repeint). MESURÉ AVANT CE
  // LOT (témoin 119d) : « Panneau non créé : » + `e.message` dans un avis qui s'efface — « 403 dashboard non modifiable »,
  // le texte coupé d'une définition refusée, ou « Failed to fetch » nu.
  const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
  if (libId) {
    // Le refus du serveur doit être VU : sans ce catch, un 403 se perdait en rejet non traité (la
    // fenêtre se fermait « comme si » le panneau avait été créé). Une garde invisible n'en est pas une.
    try {
      await apiSend('/panels', 'POST', { dashboard_id: Number(did), title: r.title.trim(), library_panel_id: libId, query: '', is_soql: true, visibility: r.visibility });
    } catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
    await loadDashboards(); toast('Panneau (bibliothèque) créé', 'ok'); return;
  }
  const qq = r.query.trim(); if (!qq) { toast('Requête requise (ou choisis un panneau de bibliothèque).', 'bad'); return; }
  // La NATURE déclarée par le démon fait foi tant que le texte n'a pas bougé ; sinon l'heuristique.
  const intacte = prefill.is_soql !== undefined && qq === String(query || '').trim();
  const isSoql = intacte ? !!prefill.is_soql : (/^\s*search\b/i.test(qq) || qq.includes('|'));
  // FAILLE B (UI) — un panneau en SQL brut (saisie non-GXQL) est réservé admin (miroir serveur panel_create).
  if (!isSoql && !socIsAdmin()) { toast('SQL brut réservé à l\'administrateur (utilisez GXQL)', 'bad'); return; }
  try {
    await apiSend('/panels', 'POST', { dashboard_id: Number(did), title: r.title.trim(), query: qq, is_soql: isSoql, viz: r.viz, visibility: r.visibility, query_private: !!r.query_private, drill: (r.drill || '').trim() });
  } catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
  await loadDashboards(); toast('Panneau créé', 'ok');
}
// Le puits des tableaux de bord : avant la grille, dans sa section — hors de ce que `loadDashboards` repeint.
function puitsDesTableauxDeBord() {
  const grille = $('#dashview');
  return grille && grille.parentNode ? puitsDuRefusDUnGeste(grille.parentNode, 'tableaux_de_bord', grille) : null;
}
// `P11.25-f` (console) — LA LISTE SE DEMANDE PAR PAGES, FILTRÉE PAR LE DÉMON. Avant : `GET /api/dashboards` entier
// (ou `?view=<id>`), une tuile par tableau, et chaque tuile demandait AUSSITÔT la liste de ses panneaux. La page est
// bornée côté démon par `LIMITE_DE_PAGE_DES_TABLEAUX_DE_BORD` (daemon/src/handlers/dashboards.rs, refus nommé au-delà) ;
// la taille choisie ici reste sous cette borne, le harnais la confronte au source. Le filtre vaut l'identifiant d'une
// vue, `none` (« — Sans vue — » : ni rattachement visible ni « toutes les vues »), ou rien (« — Sans filtre de vue — »).
const TAILLE_DE_PAGE_DES_TABLEAUX_DE_BORD = 24;
const FILTRE_SANS_VUE = 'none';
// La valeur du sélecteur, telle quelle (`''`, `none` ou un identifiant de vue).
function filtreDeVueChoisi() { return $('#view') ? String($('#view').value || '') : ''; }
// L'identifiant de la VUE choisie, ou `''` quand le sélecteur ne désigne aucune vue (sans filtre, sans vue).
function vueChoisie() { const f = filtreDeVueChoisi(); return f && f !== FILTRE_SANS_VUE ? f : ''; }
function adresseDeLaPageDesTableaux(decalage) {
  const f = filtreDeVueChoisi();
  return '/dashboards?' + (f ? 'view=' + encodeURIComponent(f) + '&' : '') + 'limit=' + TAILLE_DE_PAGE_DES_TABLEAUX_DE_BORD + '&offset=' + decalage;
}
// Le pied de la liste : « n sur total », et la page suivante tant qu'il en reste. Sans `total` servi, rien n'est dit
// (rien ne permettrait de dire combien il en manque). `aveu` = le refus de la page suivante, peint sous le compte.
function peindreLaPaginationDesTableaux(aveu) {
  const hote = $('#dash-pager'); if (!hote) return;
  hote.replaceChildren();
  const n = S.dashList.length, total = S.dashTotal;
  if (typeof total !== 'number' || (total === 0 && !aveu)) { hote.hidden = true; return; }
  hote.hidden = false;
  const dit = document.createElement('span'); dit.className = 'muted';
  dit.textContent = faceDansLaLangue({ fr: '{n} sur {total} tableau(x) de bord', en: '{n} of {total} dashboard(s)' }, { n, total });
  hote.appendChild(dit);
  if (n < total) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn';
    b.textContent = faceDansLaLangue({ fr: 'Afficher les suivants', en: 'Show the next ones' });
    b.onclick = chargerLaPageSuivanteDesTableaux;
    hote.appendChild(b);
  }
  if (aveu) hote.appendChild(aveu);
}
async function chargerLaPageSuivanteDesTableaux() {
  const wrap = $('#dashview'); if (!wrap) return;
  let data;
  try { data = await api(adresseDeLaPageDesTableaux(S.dashList.length)); }
  catch (e) { peindreLaPaginationDesTableaux(noeudDuRefusDUneLecture(e, faceDansLaLangue({ fr: 'Page suivante des tableaux de bord', en: 'Next page of dashboards' }), 'bad')); return; }
  if (data.error) {
    const { aveu, dit } = boiteDAveu();
    dit.textContent = 'Page suivante des tableaux de bord NON LUE : le démon a refusé et en nomme la cause —';
    aveu.append(' « ' + String(data.error).trim() + ' »');
    peindreLaPaginationDesTableaux(aveu); return;
  }
  const neufs = (data.dashboards || []).filter(d => !S.dashList.some(x => x.id === d.id));
  if (!S.dashList.length && neufs.length) wrap.replaceChildren();   // l'état vide ne reste pas au-dessus des tuiles
  S.dashList = S.dashList.concat(neufs);
  if (typeof data.total === 'number') S.dashTotal = data.total;
  neufs.forEach(d => wrap.appendChild(renderDashboard(d, { paresseux: true })));
  peindreLaPaginationDesTableaux();
}
// La VUE courante affiche ses dashboards, page par page ; chaque dashboard = une tuile (carte) avec sa grille de panneaux.
async function loadDashboards() {
  const wrap = $('#dashview'); if (!wrap) return;
  try {
    const data = await api(adresseDeLaPageDesTableaux(0));
    // `P10.20-a` — UNE LISTE DE TABLEAUX DE BORD NON LUE N'EST PAS UN ESPACE VIDE. Le démon sert, en 200,
    // `{dashboards: [], me, role, error: <cause>}` quand la lecture échoue — par le constructeur partagé
    // (`corps_de_liste_illisible`) comme par le défaut de `read_with` (daemon/src/handlers/dashboards.rs) —
    // et `api()` ne jette que sur `!r.ok` : la cause arrivait donc dans un corps lu comme un succès, et
    // `data.dashboards || []` en refaisait une absence. L'écran peignait alors « Aucun dashboard » sous un
    // bouton « + Dashboard » : c'est affirmer que ce déploiement n'en porte aucun, et inviter à recréer
    // par-dessus ceux que cette lecture n'a pas pu rendre. L'aveu passe AVANT : `S.dashList` n'est pas
    // écrasée par une liste vide, `renderView()` n'est pas appelé, et aucun geste de création n'est peint.
    if (data.error) {
      const { aveu, dit } = boiteDAveu();
      dit.textContent = 'Tableaux de bord NON LUS : le démon a refusé et en nomme la cause —';
      aveu.append(' « ' + String(data.error).trim() + ' »');
      wrap.replaceChildren(aveu);
      S.dashTotal = null; peindreLaPaginationDesTableaux();
      return;
    }
    S.dashList = data.dashboards || [];
    S.dashTotal = typeof data.total === 'number' ? data.total : null;
    applyRoleClass(data.role); // reflète le rôle sur <body> -> le CSS masque les contrôles d'écriture
    renderView();
    peindreLaPaginationDesTableaux();
  } catch (e) {}
}
// rafraichit seulement les DONNEES des panneaux (zoom / intervalle) sans rebatir le layout
// changement de plage/zoom : recharge les panneaux VISIBLES tout de suite ; INVALIDE les non-visibles
// (loaded=false) -> ils se rechargeront avec la nouvelle plage à leur prochaine apparition (pas de rafale).
function loadDashboard() {
  S.panelCards.forEach(c => { const pn = c._panel; if (pn && pn.window_s === 0 && !pn.visible) pn.loaded = false; });
  refreshPanels();
}
// `P11.4-m` — LES DEUX PERSISTANCES D'ETAT DE CETTE VUE, GATEES EN UN SEUL ENDROIT. Plier une tuile ou
// changer la visualisation d'un panneau produit un effet LOCAL permis a tout role, mais la persistance est
// une mutation editoriale (`/api/dashboard/{id}`, `/api/panels/{id}` -> editor+ dans la table du demon) : un
// lecteur y recevait un 403 muet a chaque geste. Le refus est pose ICI, sur la persistance, et non sur les
// controles — les marquer d'ecriture aurait coupe le geste permis. La vue locale suit ; rien n'est envoye.
function patchDash(id, body) { return roleSansEcriturePartagee() ? Promise.resolve(null) : apiSend('/dashboard/' + id, 'POST', body); }
// #62 — FAVORIS de dashboards (per-user), stockés dans le store de préférences self-scoped (/api/prefs,
// clé `favDash` = liste d'ids). AUCUN schéma dashboard partagé n'est touché (les favoris sont propres à
// chaque compte). Les favoris remontent en tête (tri STABLE, hors mode édition -> jamais de conflit avec le
// réordonnancement manuel persisté) et portent une étoile pleine.
function favDashIds() { const a = prefGet('favDash', []); return Array.isArray(a) ? a.map(Number) : []; }
function isFavDash(id) { return favDashIds().includes(Number(id)); }
function toggleFavDash(id) {
  id = Number(id);
  const cur = favDashIds().filter(x => x !== id);
  if (!isFavDash(id)) cur.unshift(id);   // ajout -> en tête (ordre = récence d'ajout) ; retrait -> déjà filtré
  prefSet('favDash', cur);
}
// largeur d'une tuile = c/4 de la ligne (flex-basis) ; flex-grow=1 -> remplit la largeur restante, passe a la ligne quand plein
const tileBasis = c => 'calc(' + (Math.max(1, Math.min(4, c)) * 25) + '% - 12px)';
function renderView() {
  const wrap = $('#dashview'); if (!wrap) return;
  wrap.classList.toggle('editing', S.editing);
  if (S.panelObserver) { S.panelObserver.disconnect(); S.panelObserver = null; } // repart propre (cartes recréées)
  if (S.tileObserver) { S.tileObserver.disconnect(); S.tileObserver = null; }
  S.panelCards = [];
  wrap.replaceChildren();
  if (!S.dashList.length) {
    const es = document.createElement('div'); es.className = 'emptystate';
    const f = filtreDeVueChoisi();
    es.append(Object.assign(document.createElement('div'), { textContent: faceDansLaLangue({ fr: 'Aucun dashboard{vue}.', en: 'No dashboard{vue}.' }, { vue: f === FILTRE_SANS_VUE ? faceDansLaLangue({ fr: ' sans vue', en: ' without a view' }) : f ? faceDansLaLangue({ fr: ' dans cette vue', en: ' in this view' }) : '' }) }));
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn'; b.textContent = '+ Dashboard'; b.onclick = () => $('#dash-new').click(); es.appendChild(b); // P11.4-b : classe partagée
    wrap.replaceChildren(es); return;
  }
  // #62 — hors mode édition, les FAVORIS remontent en tête (tri STABLE : ordre serveur préservé DANS chaque
  // groupe). En mode édition on garde l'ordre canonique S.dashList (le drag-réordonne persiste par index).
  let list = S.dashList;
  if (!S.editing) {
    const favs = favDashIds();
    list = S.dashList.map((d, i) => [d, i]).sort((a, b) => {
      const fa = favs.includes(Number(a[0].id)), fb = favs.includes(Number(b[0].id));
      if (fa !== fb) return fa ? -1 : 1;
      return a[1] - b[1];
    }).map(x => x[0]);
  }
  list.forEach(d => wrap.appendChild(renderDashboard(d, { paresseux: true })));
}
// `P11.25-f` (console) — CE QUE LA TUILE DIT DE SES VUES. `view_ids` porte les vues VISIBLES où le tableau est rangé
// (le démon ne sert jamais l'identifiant d'une vue invisible), `all_views` la présence dans toutes ; `view_id` (vue
// principale) vaut null quand cette vue est invisible — ce n'est donc PAS « sans vue », et la tuile ne le lit pas.
// `''` quand le démon n'a servi ni l'un ni l'autre (rien n'est affirmé).
function phraseDesVuesDuTableau(d) {
  if (d.all_views === true) return faceDansLaLangue({ fr: 'toutes les vues', en: 'all views' });
  if (!Array.isArray(d.view_ids)) return '';
  if (!d.view_ids.length) return faceDansLaLangue({ fr: 'aucune vue visible', en: 'no visible view' });
  const noms = d.view_ids.map(id => { const v = (S.viewList || []).find(x => String(x.id) === String(id)); return v ? v.name : '#' + id; });
  return faceDansLaLangue({ fr: 'vues : {noms}', en: 'views: {noms}' }, { noms: noms.join(', ') });
}
// `P11.25-f` (console) — LA LISTE DES PANNEAUX D'UN TABLEAU (`/api/dashboard/{id}`) N'EST DEMANDÉE QU'À L'APPROCHE DE
// L'ÉCRAN. Avant : chaque tuile la demandait à sa construction, donc tous les tableaux de la vue d'un coup. Frère de
// `getPanelObserver` (qui, lui, diffère les DONNÉES des panneaux et reste tel quel) ; rootMargin plus large, parce que
// la liste doit être là avant que les panneaux ne soient observés. Sans IntersectionObserver : rien n'est différé.
function getTileObserver() {
  if (S.tileObserver || !('IntersectionObserver' in window)) return S.tileObserver;
  S.tileObserver = new IntersectionObserver((entries, obs) => {
    for (const en of entries) {
      if (!en.isIntersecting) continue;
      const tile = en.target; obs.unobserve(tile);
      const grid = tile._grilleEnAttente;
      if (grid && grid._deferredLoad && !tile.classList.contains('collapsed')) grid._deferredLoad();
    }
  }, { rootMargin: '400px' });
  return S.tileObserver;
}
// `P11.25-f` (console) — UNE VISIBILITÉ NON LUE NE SE PEINT PAS COMME UNE VISIBILITÉ COMMUNE. Trois états, jugés sur la
// valeur SERVIE et rien d'autre : `private` ; `shared`, la valeur que le démon sert pour un tableau ou un panneau commun
// (une colonne NULL comprise : `dash_list`, `dash_get` et la liste des panneaux la rendent `shared`,
// daemon/src/handlers/dashboards.rs) ; et NON ÉTABLIE pour tout le reste — vide (la visibilité illisible que la liste
// et la lecture servent à l'administrateur), absente, ou une valeur que cette console ne connaît pas. Un état non
// établi a son propre libellé, jamais celui de « commune », et l'édition d'un panneau ne le remplace pas par `shared`.
const VISIBILITE_NON_ETABLIE = 'non_etablie';
function etatDeLaVisibilite(v) { return v === 'private' || v === 'shared' ? v : VISIBILITE_NON_ETABLIE; }
// La valeur que le sélecteur de visibilité d'un panneau porte à l'ouverture du formulaire : la valeur servie, ou `''`
// (l'option « à choisir », posée seulement pour une visibilité non établie).
function valeurDeVisibiliteAOffrir(v) { const e = etatDeLaVisibilite(v); return e === VISIBILITE_NON_ETABLIE ? '' : e; }
const MARQUE_DE_VISIBILITE_DU_TABLEAU = {
  private: { fr: ' - prive', en: ' - private' },
  shared: { fr: '', en: '' },
  [VISIBILITE_NON_ETABLIE]: { fr: ' - visibilité non établie', en: ' - visibility not established' },
};
// La marque privée d'un panneau reste le littéral d'avant (le relevé du lexique la tient sous cette forme) ; seule la
// marque d'une visibilité non établie est neuve, dans les deux langues.
const MARQUE_DE_VISIBILITE_NON_ETABLIE_DU_PANNEAU = { fr: '  [visibilité non établie]', en: '  [visibility not established]' };
const OPTION_DE_VISIBILITE_A_CHOISIR = { fr: '— visibilité non établie : à choisir —', en: '— visibility not established: choose one —' };
// `opts.paresseux` : la liste des panneaux attend que la tuile approche de l'écran (posé par la liste ; une tuile
// construite seule la charge tout de suite, comme avant).
function renderDashboard(d, opts = {}) {
  const editable = d.editable !== false;
  const tile = document.createElement('section'); tile.className = 'dashtile card2'; tile.dataset.id = d.id;
  const cols = Math.max(1, Math.min(4, d.cols || 2));
  tile.style.flexBasis = tileBasis(cols);
  if (d.collapsed) tile.classList.add('collapsed');
  // --- en-tete : plier + (poignee) + titre + outils ---
  const head = document.createElement('div'); head.className = 'dashtile-head';
  const chev = document.createElement('button'); chev.type = 'button'; chev.className = 'chev picon'; chev.title = 'Plier / deplier'; chev.innerHTML = ic(d.collapsed ? 'chevright' : 'chevdown');
  const grip = document.createElement('span'); grip.className = 'grip editonly'; grip.innerHTML = ic('grip'); grip.title = 'Glisser l\'en-tete pour reordonner';
  const h = document.createElement('h3'); h.textContent = d.name;
  const meta = document.createElement('span'); meta.className = 'dashmeta'; meta.textContent = faceDansLaLangue({ fr: '{n} panneau(x){prive}', en: '{n} panel(s){prive}' }, { n: d.panels, prive: faceDansLaLangue(MARQUE_DE_VISIBILITE_DU_TABLEAU[etatDeLaVisibilite(d.visibility)]) });   // `P10.29-c`, `P11.25-f`
  const phraseDesVues = phraseDesVuesDuTableau(d);
  const vuesDuTableau = document.createElement('span'); vuesDuTableau.className = 'dashmeta'; vuesDuTableau.dataset.vuesDuTableau = '1';
  vuesDuTableau.textContent = phraseDesVues;
  const tools = document.createElement('div'); tools.className = 'paneltools';
  // #62 — étoile FAVORI (tous rôles : préférence perso, pas une mutation partagée). Toggle instantané : on
  // repeint l'étoile et, à l'ajout, on remonte la tuile en tête sans recharger les panneaux (le tri complet
  // favoris-en-tête s'applique au prochain rendu de la vue).
  const fav = document.createElement('button'); fav.type = 'button'; fav.className = 'picon favstar';
  const paintFav = () => { const on = isFavDash(d.id); fav.classList.toggle('on', on); fav.innerHTML = ic(on ? 'starfill' : 'star'); fav.title = on ? 'Retirer des favoris' : 'Ajouter aux favoris'; };
  paintFav();
  fav.onclick = () => {
    const wasFav = isFavDash(d.id);
    toggleFavDash(d.id); paintFav();
    if (!wasFav) { const w = $('#dashview'); if (w && tile.parentElement === w) w.insertBefore(tile, w.firstChild); }
  };
  // `P11.4-m` — LE REFUS SE DECLARE SUR LE CONTROLE, IL NE SE DEDUIT PLUS DU CONTENEUR. La feuille effacait
  // pour un lecteur tout `.picon` pose dans `.paneltools` : elle emportait l'etoile de favori, les deux
  // rafraichissements, l'arret, les exports et l'ouverture dans l'editeur — sept gestes que le demon ACCORDE.
  // Les outils ci-dessous portent donc `crud-btn` un par un, et SEULEMENT ceux dont la route est bornee a
  // `editor+` (`/api/panels`, `/api/dashboard/{id}`, `/api/dashboard-snapshots`) : ils restent visibles,
  // inertes et motives (grammaire de `P11.4-l`). Ce qui ne porte pas la marque reste PERMIS, comme le serveur.
  // `P11.17-b` — UN SEUL geste de création de panneau. Il y en avait deux côte à côte pour le même but, et
  // celui-ci — le seul qu'on prenne — était celui qui n'offrait AUCUN accès aux requêtes enregistrées. Le
  // second est retiré : ce qu'il donnait s'ouvre désormais depuis la fenêtre de composition (`accesALexistant`),
  // sous un libellé qui nomme les stocks. Une entrée qui ne mène pas au but ne subsiste donc plus à côté
  // d'une autre qui y mène — et l'asymétrie de droit entre les deux disparaît avec la seconde entrée.
  const addp = document.createElement('button'); addp.type = 'button'; addp.className = 'picon crud-btn'; addp.innerHTML = ic('plus'); addp.title = 'Ajouter un panneau';
  // refresh PAR DASHBOARD (non editonly : un viewer peut rafraîchir) -> recharge UNIQUEMENT les panneaux de CETTE grille
  const dref = document.createElement('button'); dref.type = 'button'; dref.className = 'picon'; dref.innerHTML = ic('refresh'); dref.title = 'Rafraîchir ce dashboard';
  dref.onclick = () => {
    const sb = $('#dash-stop'); if (sb) sb.hidden = false;
    grid.querySelectorAll('.panel').forEach(c => { if (c._panel && c._panel.loaded) c._panel.reload('geste'); });   // `P10.32-m` : geste explicite, rouvre le délai de chauffe
    syncDashStop();
  };
  const ren = document.createElement('button'); ren.type = 'button'; ren.className = 'picon editonly crud-btn'; ren.innerHTML = ic('pencil'); ren.title = 'Renommer le dashboard';
  const wsel = document.createElement('select'); wsel.className = 'picon editonly crud-btn'; wsel.title = 'Largeur (colonnes)';
  [1, 2, 3, 4].forEach(n => { const o = document.createElement('option'); o.value = n; o.textContent = n + ' col'; wsel.appendChild(o); });
  wsel.value = String(cols);
  const del = document.createElement('button'); del.type = 'button'; del.className = 'picon editonly crud-btn'; del.innerHTML = ic('x'); del.title = 'Supprimer le dashboard';
  // EXPORT dashboard : PDF (impression de la surface #dashboards) ; CSV/JSON se font par panneau.
  const dpdf = document.createElement('button'); dpdf.type = 'button'; dpdf.className = 'picon'; dpdf.innerHTML = ic('print'); dpdf.title = 'Imprimer / exporter ce dashboard en PDF';
  dpdf.onclick = () => exportPDF('dashboards');
  // #54 — INSTANTANÉ : capture le rendu courant (données DÉJÀ masquées côté serveur au rôle de l'appelant),
  // partageable en lecture seule via un token. editor+ (le bouton n'apparaît qu'à eux ; le serveur re-garde).
  const dsnap = document.createElement('button'); dsnap.type = 'button'; dsnap.className = 'picon editonly crud-btn'; dsnap.innerHTML = ic('save'); dsnap.title = 'Capturer un instantané partageable (lecture seule)';
  dsnap.onclick = () => captureSnapshot(d);
  tools.append(fav, dref, addp, dpdf);
  if (editable) tools.append(dsnap, ren, wsel, del);
  // `P11.25-f` (console) — RETIRER CE TABLEAU DE LA VUE CHOISIE (`DELETE /api/views/{id}/dashboards/{dashboard_id}`),
  // offert seulement quand il y est RANGÉ (`view_ids`) : un tableau « toutes les vues » sans rattachement n'a rien à
  // retirer ici. Le démon ne juge que la vue (visible) et le tableau (lisible, donc modifiable) : aucun refus de rôle
  // d'administrateur n'est inventé ; `crud-btn` suit la seule borne de rôle de la route (editor+, rbac.rs).
  const vueCourante = vueChoisie();
  if (vueCourante && Array.isArray(d.view_ids) && d.view_ids.map(String).includes(String(vueCourante))) {
    const ret = document.createElement('button'); ret.type = 'button'; ret.className = 'picon crud-btn'; ret.innerHTML = ic('folder');
    ret.title = 'Retirer ce dashboard de la vue';
    ret.onclick = () => retirerLeTableauDeLaVue(d, vueCourante);
    tools.append(ret);
  }
  // `P11.25-f` (console) — LE PROPRIÉTAIRE ET LE GESTE QUI LE RÉÉCRIT, À L'ADMINISTRATEUR SEUL : la route est réservée à
  // l'administrateur (table des rôles et gestionnaire) ; un éditeur et un lecteur ne voient ni l'un ni l'autre, et leur
  // tuile reste celle d'avant. La console ne juge pas le droit à la place du démon : son refus est peint tel quel.
  let proprietaireDuTableau = null;
  if (socIsAdmin()) {
    proprietaireDuTableau = document.createElement('span'); proprietaireDuTableau.className = 'dashmeta'; proprietaireDuTableau.dataset.proprietaireDuTableau = '1';
    proprietaireDuTableau.textContent = phraseDuProprietaireDuTableau(d);
    const own = document.createElement('button'); own.type = 'button'; own.className = 'picon'; own.innerHTML = ic('user');
    own.dataset.gesteDuProprietaire = '1';
    own.title = PHRASES_DU_PROPRIETAIRE.geste();
    own.onclick = () => changerLeProprietaireDuTableau(d);
    tools.append(own);
  }
  head.append(chev, grip, h, meta);
  if (phraseDesVues) head.append(vuesDuTableau);
  if (proprietaireDuTableau) head.append(proprietaireDuTableau);
  head.append(tools);
  tile.appendChild(head);
  // --- corps : grille de panneaux ---
  const body = document.createElement('div'); body.className = 'dashtile-body';
  const grid = document.createElement('div'); grid.className = 'dashgrid'; grid.textContent = '...'; body.appendChild(grid);
  tile.appendChild(body);
  if (d.height > 0) { body.style.height = d.height + 'px'; body.style.overflow = 'auto'; }
  // un dashboard REPLIÉ ne charge même pas sa liste de panneaux : différé jusqu'à la 1re expansion.
  // `P11.25-f` — dans la liste (`opts.paresseux`), un dashboard déplié la diffère aussi, jusqu'à l'approche de l'écran.
  const chargerLaListe = () => { grid._deferredLoad = null; loadPanelsInto(grid, d); };
  const observateurDesTuiles = !d.collapsed && opts.paresseux ? getTileObserver() : null;
  if (d.collapsed) grid._deferredLoad = chargerLaListe;
  else if (observateurDesTuiles) { grid._deferredLoad = chargerLaListe; tile._grilleEnAttente = grid; observateurDesTuiles.observe(tile); }
  else loadPanelsInto(grid, d);
  // `P10.20-k` — LES CINQ PERSISTANCES DE CETTE TUILE PASSENT PAR UN SEUL ENVOI, ET IL EST ENTOURÉ.
  // Elles partaient toutes sans `catch` : un refus du démon repartait en rejet non traité — rien à
  // l'écran, et la tuile gardant l'état qu'il venait de refuser d'écrire. Rend `true` si l'écriture a eu
  // lieu, pour que le renommage ne recharge la liste que sur un succès.
  const persisterLeTableauDeBord = async (corps) => {
    try {
      await patchDash(d.id, corps);
      // L'AVEU NE SURVIT PAS À LA PANNE QU'IL DÉCRIT : une écriture qui passe le retire.
      const ancien = tile.querySelector('[data-refus-de-tableau-de-bord]');
      if (ancien) ancien.remove();
      return true;
    }
    catch (err) { avouerLeRefusDuTableauDeBord(tile, err); return false; }
  };
  chev.onclick = () => {
    const c = !tile.classList.contains('collapsed');
    tile.classList.toggle('collapsed', c); chev.innerHTML = ic(c ? 'chevright' : 'chevdown');
    d.collapsed = c; // garde dashList a jour -> les re-render ne reviennent pas a l'ancien etat
    if (!c && grid._deferredLoad) grid._deferredLoad(); // expansion -> charge les panneaux (1re fois)
    if (editable) persisterLeTableauDeBord({ collapsed: c });
  };
  addp.onclick = () => createPanelModal(d.id, ($('#sql') && $('#sql').value.trim()) || '');
  ren.onclick = async () => {
    // `P11.25-f` (console) — la case « toutes les vues » porte la valeur SERVIE (`all_views`) et repart en booléen.
    const r = await modal({ title: 'Renommer le dashboard', okText: 'Enregistrer', fields: [{ name: 'name', label: 'Nom', required: true, value: d.name }, { name: 'all_views', label: 'Ajouter à toutes les vues', type: 'checkbox', value: d.all_views === true }], validate: v => S.dashList.some(x => x.id !== d.id && x.name === v.name.trim()) ? 'Un dashboard porte deja ce nom.' : null });
    if (!r) return;
    // UN RECHARGEMENT APRÈS UN REFUS EFFACERAIT L'AVEU qu'on vient de peindre, et reposerait à l'écran
    // l'ancien nom sans un mot : la liste ne se relit que si l'écriture a eu lieu.
    if (await persisterLeTableauDeBord({ name: r.name.trim(), all_views: r.all_views === true })) loadDashboards();
  };
  wsel.onchange = () => { const n = Number(wsel.value); d.cols = n; tile.style.flexBasis = tileBasis(n); persisterLeTableauDeBord({ cols: n }); };
  // `P10.23-t` — LE RETRAIT D'UN TABLEAU DE BORD N'AVAIT AUCUNE CAPTURE : un refus partait en promesse rejetée non traitée, rien
  // n'était dit, la tuile restait. Il se dit par la forme partagée, dans le puits des tableaux de bord (hors de ce que
  // `loadDashboards` repeint) ; la liste ne se relit que si le retrait a eu lieu.
  del.onclick = async () => {
    if (!(await confirmModal('Supprimer ce dashboard et ses panneaux ?', { danger: true }))) return;
    const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
    try { await apiSend('/dashboard/' + d.id, 'DELETE'); } catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
    loadDashboards();
  };
  if (editable) {
    // coin de redimensionnement : hauteur px + largeur 1-4 col (calee sur le quart de ligne = garde-fou)
    const corner = document.createElement('div'); corner.className = 'dcorner editonly'; corner.title = 'Redimensionner (glisser)';
    tile.appendChild(corner);
    corner.onmousedown = e => {
      e.preventDefault();
      const y0 = e.clientY, h0 = body.clientHeight || body.scrollHeight, gw = tile.parentElement;
      const slot = gw ? gw.clientWidth / 4 : 320; // largeur d'une colonne (quart de ligne)
      const left = tile.getBoundingClientRect().left;
      let ncols = cols, nh = h0;
      const mv = ev => {
        nh = Math.max(120, h0 + ev.clientY - y0); body.style.height = nh + 'px'; body.style.overflow = 'auto';
        ncols = Math.max(1, Math.min(4, Math.round((ev.clientX - left) / slot)));
        tile.style.flexBasis = tileBasis(ncols); wsel.value = String(ncols);
      };
      const up = () => { document.removeEventListener('mousemove', mv); document.removeEventListener('mouseup', up); d.cols = ncols; d.height = Math.round(nh); persisterLeTableauDeBord({ cols: ncols, height: Math.round(nh) }); };
      document.addEventListener('mousemove', mv); document.addEventListener('mouseup', up);
    };
    // glisser-deposer pour reordonner (uniquement en mode edition ; poignee = en-tete)
    head.draggable = true;
    head.addEventListener('dragstart', e => { if (!S.editing) { e.preventDefault(); return; } e.dataTransfer.setData('text/plain', String(d.id)); e.dataTransfer.effectAllowed = 'move'; tile.classList.add('dragging'); });
    head.addEventListener('dragend', () => tile.classList.remove('dragging'));
    tile.addEventListener('dragover', e => { if (S.editing) { e.preventDefault(); tile.classList.add('dragover'); } });
    tile.addEventListener('dragleave', () => tile.classList.remove('dragover'));
    tile.addEventListener('drop', e => {
      e.preventDefault(); tile.classList.remove('dragover');
      if (!S.editing) return;
      const from = Number(e.dataTransfer.getData('text/plain'));
      if (from && from !== d.id) reorderDash(from, d.id);
    });
  }
  return tile;
}
// `P10.7-f` (rang 4) — LE SQUELETTE DE L'AVEU À DEUX NŒUDS. La phrase, elle, est écrite AU PUITS par chaque
// appelant (`dit.textContent = …`) et jamais passée ici en argument : le lexique ne regarde que le puits, et
// une phrase qui n'y est pas ne se traduit pas. La cause SERVIE est collée dans un SECOND nœud, jamais dans
// le même littéral — `i18nWalk` n'égale qu'un nœud ENTIER.
function boiteDAveu() {
  const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px';
  const dit = document.createElement('span');
  aveu.appendChild(dit);
  return { aveu, dit };
}

// =================================================================================================
// `P10.20-k` (2026-09-16) — LES TROIS ÉCRITURES DE CETTE VUE LISENT LE REFUS NOMMÉ DU DÉMON.
//
// CE QUE LE DÉMON SERT DEPUIS `25cbf78`, ET QUI N'ATTEIGNAIT AUCUN NŒUD. `dash_update`, `panel_update`
// et `view_update` lisent l'existence ET la visibilité courante en UNE lecture typée : ligne absente ->
// 404 (une absence ÉTABLIE) ; lecture NON FAITE -> 503 portant `CAUSE_VISIBILITE_NON_LUE`, posé AVANT
// que le geste de partage ne soit jugé et avant toute écriture. Le corps de ce 503 nomme sa cause, et
// `api()`/`apiSend()` la portent depuis `P10.20-b` sur `causeDuDemon` — mais AUCUNE des trois surfaces
// ne la lisait : la bascule de partage d'une vue peignait « Changement de partage refusé (503 {"error":
// …}) », l'enregistrement d'un panneau « Panneau non enregistré : 503 {"error": …} », et la persistance
// d'un tableau de bord ne peignait RIEN DU TOUT — `patchDash` part sans `catch` sur cinq gestes (plier,
// renommer, largeur, hauteur, position), si bien qu'un refus repartait en rejet non traité pendant que
// la tuile gardait à l'écran l'état que le démon venait de REFUSER d'écrire.
//
// CE QU'UNE PHRASE DE REFUS N'EST PAS : un code nu, ni un corps JSON recopié. Les quatre refus de
// `panel_update` portent chacun leur phrase depuis `P10.20-k` ; elles sont peintes ENTIÈRES ici.
//
// CE QUI EST INERTE, ET CE QUI NE L'EST PAS. Le 503 dit que la visibilité COURANTE n'a pas été lue :
// le geste de PARTAGE ne peut donc pas être jugé, et il est le seul à porter la marque d'inertie — le
// panneau reverrouille son sélecteur de visibilité sur la valeur SERVIE, la vue reverrouille sa bascule
// et son renommage (les deux passent par `view_update`, donc par la même lecture). La SUPPRESSION d'une
// vue, elle, n'y passe pas (`view_delete` est un autre handler) : elle reste offerte. Sur-refuser est
// un défaut du même genre que sous-refuser.
// =================================================================================================

// LE DISCRIMINANT, ÉCRIT ICI ET CONFRONTÉ AU DÉMON PAR LE HARNAIS (témoin 100) : il doit reconnaître
// `CAUSE_VISIBILITE_NON_LUE` et REFUSER les phrases voisines — « définition de bibliothèque NON LUE »
// (`P10.20-b`, une AUTRE lecture) et le refus de partage de `P11.20-m` (« … est privé »), qui n'est pas
// une lecture manquée mais un état de l'objet.
const OUVERTURE_DU_REFUS_DE_VISIBILITE_NON_LUE = /VISIBILIT[ÉE] COURANTE NON LUE/;
function visibiliteCouranteNonLue(e) { return OUVERTURE_DU_REFUS_DE_VISIBILITE_NON_LUE.test(phraseDuRefusDuDemon(e)); }

// Les phrases de cette vue, FR et EN côte à côte comme les deux registres voisins de ce module : le
// lexique n'a pas à les porter, et aucune des deux langues ne peut partir sans l'autre.
const REFUS_D_ECRITURE_MOTS = {
  visibilite_de_tableau_de_bord: {
    fr: 'Visibilité courante du tableau de bord NON LUE : le démon a refusé et en nomme la cause —',
    en: 'Dashboard current visibility NOT READ: the daemon refused and names the cause —' },
  tableau_de_bord_non_enregistre: {
    fr: 'Tableau de bord NON ENREGISTRÉ : le démon a refusé et en nomme la cause —',
    en: 'Dashboard NOT SAVED: the daemon refused and names the cause —' },
  visibilite_de_panneau: {
    fr: 'Visibilité courante du panneau NON LUE : le démon a refusé et en nomme la cause —',
    en: 'Panel current visibility NOT READ: the daemon refused and names the cause —' },
  panneau_non_enregistre: {
    fr: 'Panneau NON ENREGISTRÉ : le démon a refusé et en nomme la cause —',
    en: 'Panel NOT SAVED: the daemon refused and names the cause —' },
  visibilite_de_vue: {
    fr: 'Visibilité courante de la vue NON LUE : le démon a refusé et en nomme la cause —',
    en: 'View current visibility NOT READ: the daemon refused and names the cause —' },
  // `P10.30-m` — le refus d'un partage de vue qui n'est PAS la visibilité non lue (droit, vue absente, écriture non prise…).
  partage_de_vue_non_enregistre: {
    fr: 'Partage de la vue NON ENREGISTRÉ : le démon a refusé et en nomme la cause —',
    en: 'View sharing NOT SAVED: the daemon refused and names the cause —' },
  partage_non_juge: {
    fr: "Le démon n'a PAS pu lire la visibilité courante : tant qu'elle n'est pas lue, le partage ne peut pas être jugé et rien n'est écrit. Ce n'est NI « déjà partagé » NI « un élément le retient » — réessayez.",
    en: 'The daemon could NOT read the current visibility: until it is read, sharing cannot be judged and nothing is written. This is NEITHER “already shared” NOR “an item holds it back” — retry.' },
};
// `P10.30-m` — la phrase du refus d'un partage de vue : la visibilité non lue n'est dite que sur SA cause (témoin 122 m).
const phraseDuRefusDuPartageDeVue = (e) => phraseDuRefusDEcriture(visibiliteCouranteNonLue(e) ? 'visibilite_de_vue' : 'partage_de_vue_non_enregistre', e);
const motDuRefusDEcriture = (cle) => (LANG === 'en' ? REFUS_D_ECRITURE_MOTS[cle].en : REFUS_D_ECRITURE_MOTS[cle].fr);

// L'aveu à deux nœuds d'un refus d'ÉCRITURE : la phrase est posée au puits (`dit.textContent = …`),
// jamais passée en argument — c'est là, et seulement là, que le lexique et `i18nWalk` la voient —, et la
// phrase SERVIE par le démon est collée dans un SECOND nœud.
// `P10.23-q` — une réponse qui ne vient pas du démon (passerelle, demande non aboutie) n'est ni « NON ENREGISTRÉ » ni « le
// démon a refusé » : sa propre phrase, et le message du transport en second nœud quand il y en a un.
function aveuDeRefusDEcriture(cle, e) {
  const { aveu, dit } = boiteDAveu();
  const horsDuDemon = cadreDUneReponseQuiNeVientPasDuDemon(e);
  dit.textContent = horsDuDemon ? horsDuDemon.mot : motDuRefusDEcriture(cle);
  const cause = horsDuDemon ? horsDuDemon.cause : phraseDuRefusDuDemon(e);
  if (cause) aveu.append(' « ' + cause + ' »');
  return aveu;
}
// La même chose en une chaîne, pour un avis.
const phraseDuRefusDEcriture = (cle, e) => phraseDUneReponseQuiNeVientPasDuDemon(e) || (motDuRefusDEcriture(cle) + ' « ' + phraseDuRefusDuDemon(e) + ' »');

// `P11.25-f` (console) — CE QU'UN REFUS SERT À CÔTÉ DE SA CAUSE, DIT APRÈS ELLE : les identifiants de tableaux de bord
// inconnus (`dashboard_ids`, 404 de `POST /api/views/{id}/dashboards`) et l'identifiant d'un 503 (`id`, celui que le
// journal du démon porte). `''` quand le refus n'en sert aucun.
function piecesDuRefusServi(e) {
  const o = e && e.objetDuRefus; if (!o) return '';
  const morceaux = [];
  if (Array.isArray(o.dashboard_ids) && o.dashboard_ids.length) {
    const noms = o.dashboard_ids.map(id => { const d = (S.dashList || []).find(x => String(x.id) === String(id)); return d ? '« ' + d.name + ' » (#' + id + ')' : '#' + id; });
    morceaux.push(faceDansLaLangue({ fr: 'Tableau(x) de bord en cause : {ids}.', en: 'Dashboard(s) at fault: {ids}.' }, { ids: noms.join(', ') }));
  }
  if (typeof o.id === 'string' && o.id.trim()) morceaux.push(faceDansLaLangue({ fr: 'Identifiant du refus (journal du démon) : {id}.', en: 'Refusal identifier (daemon log): {id}.' }, { id: o.id.trim() }));
  return morceaux.join(' ');
}
// Le refus d'un geste, peint par la forme partagée, puis ses pièces servies.
function peindreLeRefusEtSesPieces(puits, e) {
  peindreLeRefusDUnGeste(puits, e);
  const pieces = piecesDuRefusServi(e);
  if (puits && pieces) puits.append(document.createTextNode(' ' + pieces));
}
// LE REFUS D'UNE PERSISTANCE DE TABLEAU DE BORD, PEINT DANS LA TUILE QUI LE SUBIT. Un avis fugace ne
// suffirait pas : le geste refusé (plier, renommer, largeur, hauteur, position) a laissé la tuile dans
// l'état que le démon a précisément REFUSÉ d'écrire, et ce désaccord se relit tant que la page tient.
// L'aveu est posé JUSTE SOUS l'en-tête, avant la grille — un lecteur qui va de haut en bas le rencontre
// avant les panneaux dont il ne dit rien. Un seul aveu à la fois : le suivant remplace le précédent.
// AUCUN GESTE DE PARTAGE N'EST RENDU INERTE ICI, et c'est mesuré, pas oublié : cette console n'offre
// AUCUNE bascule de visibilité de tableau de bord — `visibility` n'entre dans un corps que par la
// CRÉATION (`/api/dashboards`), jamais par `patchDash`. Il n'y a donc pas de geste de partage à retenir ;
// ce que le 503 emporte ici, c'est l'écriture elle-même.
function avouerLeRefusDuTableauDeBord(tile, e) {
  const cle = visibiliteCouranteNonLue(e) ? 'visibilite_de_tableau_de_bord' : 'tableau_de_bord_non_enregistre';
  if (!tile) { toast(phraseDuRefusDEcriture(cle, e), 'bad', 9000); return; }
  const ancien = tile.querySelector('[data-refus-de-tableau-de-bord]');
  if (ancien) ancien.remove();
  const aveu = aveuDeRefusDEcriture(cle, e);
  const pieces = piecesDuRefusServi(e); if (pieces) aveu.append(' ' + pieces);   // `P11.25-f` : l'identifiant d'un 503 servi
  aveu.dataset.refusDeTableauDeBord = '1';   // marque de POSE, pas de style : aucune règle CSS ne la vise
  aveu.style.cssText = 'margin:4px 0;font-size:12px';
  tile.insertBefore(aveu, tile.children[1] || null);
}
// LE REFUS D'UN ENREGISTREMENT DE PANNEAU, PEINT DANS LE FORMULAIRE QUI L'A ENVOYÉ — il reste ouvert sur
// la saisie refusée, donc c'est là que la phrase doit se lire. Les quatre refus de `panel_update`
// arrivent entiers : les trois que `err_json` moule en JSON comme celui que `projetee` rend en texte brut
// (`phraseDuRefusDuDemon`, core.js). ET LE GESTE DE PARTAGE SE RETIRE quand la visibilité n'a pas été
// lue : le sélecteur revient à la valeur SERVIE, porte la marque accessible de l'inertie avec sa raison,
// et son changement DIT le refus au lieu de rester sans effet (grammaire de `P11.4-l`).
function avouerLeRefusDuPanneau(ef, p, e) {
  if (!ef) return;
  const ancien = ef.querySelector('[data-refus-de-panneau]');
  if (ancien) ancien.remove();
  const nonLue = visibiliteCouranteNonLue(e);
  const aveu = aveuDeRefusDEcriture(nonLue ? 'visibilite_de_panneau' : 'panneau_non_enregistre', e);
  aveu.dataset.refusDePanneau = '1';
  aveu.style.cssText = 'margin:4px 0;font-size:12px';
  const actions = ef.querySelector('.rf-actions');
  if (actions) ef.insertBefore(aveu, actions); else ef.appendChild(aveu);
  const vis = ef.querySelector('.pe-vis');
  if (!vis) return;
  // UN REFUS QUI NE DIT RIEN DE LA LECTURE NE RETIENT PAS LE PARTAGE, et il LÈVE la rétention d'avant :
  // le démon a jugé le geste cette fois-ci (il l'a refusé pour une autre raison), donc la visibilité a
  // été lue. Une marque qui resterait posée refuserait au nom d'une panne qui n'a plus lieu.
  if (!nonLue) { vis.removeAttribute('aria-disabled'); vis.onchange = null; vis.onclick = null; return; }
  const motif = motDuRefusDEcriture('partage_non_juge');
  // Le geste est DÉFAIT : rien ne reste armé pour le prochain envoi. La valeur rendue est celle que le formulaire a
  // offerte à l'ouverture — une visibilité non établie revient à « à choisir », jamais à `shared` (`P11.25-f`).
  vis.value = valeurDeVisibiliteAOffrir(p.visibility);
  vis.setAttribute('aria-disabled', 'true');
  vis.title = motif;
  vis.onchange = () => { vis.value = valeurDeVisibiliteAOffrir(p.visibility); toast(motif, 'bad', 9000); };
  vis.onclick = () => toast(motif, 'bad', 9000);
}
// L'AVEU NE SURVIT PAS À LA PANNE QU'IL DÉCRIT, ET LE GESTE RETENU SE ROUVRE. Une écriture qui passe
// prouve que la lecture se fait de nouveau : garder la marque d'inertie en ferait un piège.
function effacerLAveuDuPanneau(ef) {
  if (!ef) return;
  const ancien = ef.querySelector('[data-refus-de-panneau]');
  if (ancien) ancien.remove();
  const vis = ef.querySelector('.pe-vis');
  if (vis) { vis.removeAttribute('aria-disabled'); vis.onchange = null; vis.onclick = null; }
}
async function loadPanelsInto(grid, d) {
  try {
    const j = await api('/dashboard/' + d.id);
    // `P10.7-f` — DES PANNEAUX NON LUS NE SONT PAS UN TABLEAU DE BORD VIDE. Le démon sert, en 200,
    // `{id, name, owner, visibility, view_id, editable, panels: [], error: <cause>}` quand la lecture des
    // panneaux échoue (`corps_de_liste_illisible`, daemon/src/handlers/dashboards.rs) : la FORME est intacte,
    // les métadonnées viennent d'une AUTRE lecture et restent servies, et `api()` ne jette que sur `!r.ok`.
    // Ce module retombait sur `j.panels || []` et peignait « Dashboard vide. » avec « + Ajouter un panneau » :
    // c'est affirmer qu'aucun panneau n'existe, et inviter à en recréer un par-dessus ceux que cette lecture
    // n'a pas pu rendre. L'aveu PASSE AVANT, et aucun geste de création ne s'offre sous lui.
    if (j.error) {
      const { aveu, dit } = boiteDAveu();
      dit.textContent = 'Panneaux du tableau de bord NON LUS : le démon a refusé et en nomme la cause —';
      aveu.append(' « ' + String(j.error).trim() + ' »');
      grid.replaceChildren(aveu); return;
    }
    const panels = j.panels || [];
    if (!panels.length) {
      const es = document.createElement('div'); es.className = 'emptystate';
      es.append(Object.assign(document.createElement('div'), { textContent: 'Dashboard vide.' }));
      if (j.editable !== false) {
        // `P11.17-b` — un seul geste ici aussi. Un dashboard VIDE est l'endroit où l'on a le moins envie de
        // retaper une requête qui existe ailleurs, et c'est précisément pour cela que l'accès à l'existant
        // ne doit pas être un BOUTON VOISIN qu'on peut ne pas voir : il est dans la fenêtre qui s'ouvre.
        const b = document.createElement('button'); b.type = 'button'; b.className = 'btn'; b.textContent = '+ Ajouter un panneau'; b.onclick = () => createPanelModal(d.id, ($('#sql') && $('#sql').value.trim()) || ''); es.appendChild(b);
      }
      grid.replaceChildren(es); return;
    }
    const frag = document.createDocumentFragment();
    for (const p of panels) { const c = await renderPanel(p, j.editable !== false); S.panelCards.push(c); frag.appendChild(c); }
    grid.replaceChildren(frag);
  } catch (e) { grid.replaceChildren(noeudDuRefusDUneLecture(e, faceDansLaLangue({ fr: 'Panneaux du dashboard', en: 'Dashboard panels' }), 'bad')); }   // `P10.29-g`
}
// reordonne les dashboards (place `from` juste avant `target`) et persiste les positions
function reorderDash(fromId, targetId) {
  const arr = S.dashList.slice();
  const fi = arr.findIndex(x => x.id === fromId);
  if (fi < 0) return;
  const [m] = arr.splice(fi, 1);
  const ti = arr.findIndex(x => x.id === targetId);
  arr.splice(ti < 0 ? arr.length : ti, 0, m);
  // `P10.20-k` — UN RÉORDONNANCEMENT TOUCHE PLUSIEURS TUILES ET `renderView()` LES REFABRIQUE JUSTE
  // APRÈS : un aveu posé dans l'une d'elles serait effacé avant d'être lu. Le refus part donc à l'avis,
  // avec la phrase du démon entière — c'est le seul des six sites de persistance qui n'a pas de tuile
  // survivante où écrire, et `avouerLeRefusDuTableauDeBord` le dit lui-même quand la tuile manque.
  arr.forEach((x, i) => { if (x.position !== i) { x.position = i; Promise.resolve(patchDash(x.id, { position: i })).catch(err => avouerLeRefusDuTableauDeBord(null, err)); } });
  S.dashList = arr; renderView();
}
function patchPanel(id, body) { return roleSansEcriturePartagee() ? Promise.resolve(null) : apiSend('/panels/' + id, 'POST', body); }
// `P10.20-k` — LES QUATRE PERSISTANCES DE PANNEAU QUI NE PASSENT PAS PAR LE FORMULAIRE (visualisation,
// largeur, hauteur, position) PARTAIENT SANS `catch` : un refus s'y perdait en rejet non traité, la
// carte gardant l'aspect que le démon a refusé d'écrire. Elles n'ont pas de nœud survivant où peindre —
// un panneau se refabrique au moindre rechargement, et le réordonnancement en touche plusieurs —, donc
// la phrase du démon part ENTIÈRE à l'avis, jamais sous la forme d'un code ni d'un corps JSON.
function avisDuRefusDuPanneau(e) {
  const cle = visibiliteCouranteNonLue(e) ? 'visibilite_de_panneau' : 'panneau_non_enregistre';
  toast(phraseDuRefusDEcriture(cle, e), 'bad', 9000);
}
const persisterLePanneau = (id, corps) => Promise.resolve(patchPanel(id, corps)).catch(avisDuRefusDuPanneau);
// reordonne les PANNEAUX dans une grille de dashboard (place `from` avant `target`) et persiste position
function reorderPanels(grid, fromId, targetId, after) {
  const panels = () => [...grid.children].filter(c => c.classList && c.classList.contains('panel'));
  const cards = panels();
  const fromCard = cards.find(c => c._panelId === fromId), targetCard = cards.find(c => c._panelId === targetId);
  if (!fromCard || !targetCard || fromCard === targetCard) return;
  grid.insertBefore(fromCard, after ? targetCard.nextSibling : targetCard); // avant/apres selon le curseur
  panels().forEach((c, i) => persisterLePanneau(c._panelId, { position: i }));
}
// EXPORT PANNEAU : menu CSV/JSON sur les données courantes du panneau (result = {columns, rows}).
function panelExport(anchor, p, result) {
  if (!result || !result.rows || !result.rows.length) { toast('Aucune donnée à exporter', 'info'); return; }
  const columns = result.columns || [];
  const cols = columns.map(c => ({ key: c, label: c }));
  const objs = result.rows.map(row => { const o = {}; columns.forEach((c, i) => { o[c] = row[i]; }); return o; });
  const base = 'panneau-' + String(p.title || p.id).replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 40);
  miniMenu(anchor, [
    { label: 'CSV', fn: () => downloadText(`plume-${base}-${tsSlug()}.csv`, 'text/csv;charset=utf-8', toCSV(cols, objs)) },
    { label: 'JSON', fn: () => downloadText(`plume-${base}-${tsSlug()}.json`, 'application/json', JSON.stringify(objs, null, 2)) },
  ]);
}
async function renderPanel(p, editable = true) {
  const card = document.createElement('section'); card.className = 'card panel'; card._panelId = p.id;
  const head = document.createElement('div'); head.className = 'panelhead';
  const pgrip = document.createElement('span'); pgrip.className = 'pgrip editonly'; pgrip.innerHTML = ic('grip'); pgrip.title = 'Glisser pour deplacer le panneau'; pgrip.draggable = true;
  const t = document.createElement('h3'); t.textContent = p.title;
  const tools = document.createElement('div'); tools.className = 'paneltools';
  let curViz = p.viz;
  const seg = document.createElement('div'); seg.className = 'seg'; seg.setAttribute('role', 'group'); seg.setAttribute('aria-label', 'Visualisation');
  const btns = {};
  const VIZIC = ICONE_DE_REPRESENTATION;
  REPRESENTATIONS.map((r) => [r.value, r.label]).forEach(([m, lab]) => {
    const b = document.createElement('button'); b.innerHTML = ic(VIZIC[m]); b.title = lab; b.setAttribute('aria-label', lab);
    if (m === curViz) b.classList.add('on');
    b.onclick = () => {
      curViz = m; Object.values(btns).forEach(x => x.classList.remove('on')); b.classList.add('on'); draw();
      if (editable) persisterLePanneau(p.id, { viz: m });
    };
    btns[m] = b; seg.appendChild(b);
  });
  const open = document.createElement('button'); open.className = 'picon'; open.innerHTML = ic('ext'); open.title = 'Ouvrir dans Explore';
  open.onclick = () => { $('#sql').value = p.query; location.hash = 'explore'; runQuery(); };
  // `P11.4-m` — meme declaration qu'en tete de tuile : seuls les outils dont la route est bornee a `editor+`
  // (`/api/panels/{id}`) portent la marque ; ouvrir dans l'editeur, rafraichir, arreter et exporter restent
  // PERMIS a un lecteur, ce que la borne serveur dit deja (lecture, ou aucun appel du tout).
  const edit = document.createElement('button'); edit.className = 'picon editonly crud-btn'; edit.innerHTML = ic('pencil'); edit.title = 'Éditer le panneau';
  const del = document.createElement('button'); del.className = 'picon editonly crud-btn'; del.innerHTML = ic('x'); del.title = 'Supprimer le panneau';
  // `P10.23-t` — le retrait d'un panneau, même défaut, même forme (le panneau se refabrique au rechargement : le puits des
  // tableaux de bord, qui lui survit).
  del.onclick = async () => {
    if (!(await confirmModal('Supprimer ce panneau ?', { danger: true }))) return;
    const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
    try { await apiSend('/panels/' + p.id, 'DELETE'); } catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
    loadDashboards();
  };
  const wsel = document.createElement('select'); wsel.className = 'picon editonly crud-btn'; wsel.title = 'Largeur (colonnes)';
  [1, 2, 3, 4].forEach(n => { const o = document.createElement('option'); o.value = n; o.textContent = n + ' col'; wsel.appendChild(o); });
  wsel.value = String(p.cols || 1);
  wsel.onchange = () => { const n = Number(wsel.value); card.style.flexBasis = tileBasis(n); persisterLePanneau(p.id, { cols: n }); };
  tools.appendChild(seg);
  // refresh + STOP par panneau (non editonly : un viewer peut rafraîchir / arrêter SON chargement)
  const pref = document.createElement('button'); pref.type = 'button'; pref.className = 'picon'; pref.innerHTML = ic('refresh'); pref.title = 'Rafraîchir ce panneau'; pref.onclick = () => load('geste');   // `P10.32-m` : un geste explicite rouvre le délai de chauffe
  const pstop = stopBtn('Arrêter ce panneau', () => { if (card._loadCtrl) { try { card._loadCtrl.abort(); } catch (e) {} } }); pstop.hidden = true;
  // EXPORT panneau (CSV / JSON) : sérialise les données DÉJÀ chargées (panel_data, déjà caviardé/gated).
  const pexp = document.createElement('button'); pexp.type = 'button'; pexp.className = 'picon'; pexp.innerHTML = ic('download'); pexp.title = 'Exporter les données de ce panneau (CSV / JSON)';
  pexp.onclick = (e) => { e.stopPropagation(); panelExport(pexp, p, result); };
  tools.append(pref, pstop, pexp);
  if (p.query) tools.appendChild(open);          // pas d'ouverture si la requête est privée (texte masqué)
  if (editable) tools.append(wsel, edit, del);
  head.append(pgrip, t, tools); card.appendChild(head);
  // deplacer le panneau dans son dashboard (glisser la poignee ; mode Edition uniquement)
  if (editable) {
    pgrip.addEventListener('dragstart', e => { if (!S.editing) { e.preventDefault(); return; } e.dataTransfer.setData('text/plain', 'panel:' + p.id); e.dataTransfer.effectAllowed = 'move'; card.classList.add('dragging'); });
    pgrip.addEventListener('dragend', () => card.classList.remove('dragging'));
    card.addEventListener('dragover', e => { if (!S.editing) return; e.preventDefault(); e.stopPropagation(); card.classList.add('dragover'); });
    card.addEventListener('dragleave', () => card.classList.remove('dragover'));
    card.addEventListener('drop', e => {
      e.preventDefault(); e.stopPropagation(); card.classList.remove('dragover');
      if (!S.editing) return;
      const dt = e.dataTransfer.getData('text/plain');
      if (!dt.startsWith('panel:')) return; // ignore un drag de dashboard
      const fromId = Number(dt.slice(6));
      if (fromId && fromId !== p.id && card.parentElement) {
        const r = card.getBoundingClientRect();
        reorderPanels(card.parentElement, fromId, p.id, (e.clientX - r.left) > r.width / 2);
      }
    });
  }
  card.style.flexBasis = tileBasis(p.cols || 1);
  const etatVis = etatDeLaVisibilite(p.visibility);
  const vistag = etatVis === 'private' ? '  [privé]' : etatVis === 'shared' ? '' : faceDansLaLangue(MARQUE_DE_VISIBILITE_NON_ETABLIE_DU_PANNEAU);   // `P11.25-f`
  const qline = document.createElement('code'); qline.className = 'panelq';
  qline.textContent = (p.query || faceDansLaLangue({ fr: '(requête privée)', en: '(private query)' })) + (p.window_s ? faceDansLaLangue({ fr: '  - fenêtre fixe {s}s (épinglé)', en: '  - fixed window {s}s (pinned)' }, { s: p.window_s }) : '') + vistag;   // `P10.29-c`
  qline.title = (p.is_soql ? 'GXQL' : 'SQL') + (p.window_s ? faceDansLaLangue({ fr: " - fenêtre fixe : ignore l'intervalle/refresh global (édite, mets 0 pour resync)", en: ' - fixed window: ignores the global interval/refresh (edit, set 0 to resync)' }) : ''); card.appendChild(qline);
  // formulaire d'édition par panneau (titre / requête / viz / fenêtre)
  const ef = document.createElement('form'); ef.className = 'ruleform'; ef.hidden = true;
  ef.innerHTML = `<input class="pe-title" placeholder="titre"><textarea class="pe-query" rows="2" spellcheck="false"></textarea>`
    + `<div class="rf-row"><label>Viz <select class="pe-viz"></select></label>`
    + `<label>Fenêtre(s) (0 = globale) <input class="pe-win" type="number" value="0"></label></div>`
    + `<div class="rf-row"><label>Panneau <select class="pe-vis"><option value="shared">public</option><option value="private">privé</option></select></label>`
    + `<label><input class="pe-qpriv" type="checkbox"> requête privée (cacher le texte aux autres)</label></div>`
    + `<label class="pe-drill-l">Requête au clic / drill (vide = défaut) <textarea class="pe-drill" rows="2" spellcheck="false" placeholder="search source=$value | table ts,source,src_ip,message"></textarea></label>`
    + `<div class="rf-hint">Marqueurs au clic : $value (valeur cliquée, mise entre guillemets) ; $from / $to (bornes du bucket). Un clic temporel restreint déjà la fenêtre au bucket.</div>`
    + `<div class="rf-actions"><button type="submit">Enregistrer</button><button type="button" class="pe-cancel">Annuler</button></div>`;
  ef.querySelector('.pe-title').value = p.title; ef.querySelector('.pe-query').value = p.query; poserLesRepresentations(ef.querySelector('.pe-viz'), p.viz); ef.querySelector('.pe-win').value = p.window_s || 0;
  // `P11.25-f` — une visibilité non établie n'est pas offerte comme « public » : une option « à choisir » la tient, et
  // tant qu'elle reste choisie le champ ne part pas (voir l'envoi ci-dessous).
  const selVis = ef.querySelector('.pe-vis');
  if (etatDeLaVisibilite(p.visibility) === VISIBILITE_NON_ETABLIE) {
    const aChoisir = document.createElement('option'); aChoisir.value = ''; aChoisir.textContent = faceDansLaLangue(OPTION_DE_VISIBILITE_A_CHOISIR);
    selVis.insertBefore(aChoisir, selVis.firstChild);
  }
  selVis.value = valeurDeVisibiliteAOffrir(p.visibility); ef.querySelector('.pe-qpriv').checked = !!p.query_private;
  ef.querySelector('.pe-drill').value = p.drill || '';
  edit.onclick = () => { ef.hidden = !ef.hidden; };
  ef.querySelector('.pe-cancel').onclick = () => { ef.hidden = true; };
  ef.onsubmit = async (e) => {
    e.preventDefault();
    const q = ef.querySelector('.pe-query').value.trim();
    const isSoql = /^\s*search\b/i.test(q) || q.includes('|');
    // FAILLE B (UI) — éditer un panneau en SQL brut (saisie non-GXQL) est réservé admin (miroir serveur panel_update).
    if (!isSoql && !socIsAdmin()) { toast('SQL brut réservé à l\'administrateur (utilisez GXQL)', 'bad'); return; }
    const upd = { title: ef.querySelector('.pe-title').value.trim() || 'Panneau', query: q, viz: ef.querySelector('.pe-viz').value, is_soql: isSoql, window_s: Number(ef.querySelector('.pe-win').value) || 0, visibility: ef.querySelector('.pe-vis').value, query_private: ef.querySelector('.pe-qpriv').checked, drill: ef.querySelector('.pe-drill').value.trim() };
    // `P11.25-f` — « à choisir » laissé tel quel : le champ ne part pas. `panel_update` laisse la colonne inchangée
    // quand `visibility` est absent, et écrit `shared` pour toute valeur autre que `private`, la chaîne vide comprise
    // (daemon/src/handlers/dashboards.rs) : envoyer `''` fabriquerait une visibilité commune.
    if (!upd.visibility) delete upd.visibility;
    // Le refus du serveur doit être VU (P7.13-a) : depuis que la porte « SQL brut = admin » juge la
    // définition RÉELLEMENT EXÉCUTÉE, éditer un panneau qui exécute une définition de bibliothèque en
    // SQL brut répond 403 — sans ce catch, l'enregistrement se perdait en rejet non traité.
    // `P10.20-k` — LE REFUS DU DÉMON EST PEINT, ET SA PHRASE EST PEINTE ENTIÈRE. Cet avis rendait
    // `e.message`, c'est-à-dire « <code> <corps> » : depuis que les quatre refus de `panel_update`
    // portent leur phrase, trois d'entre eux arrivent moulés en JSON et le lecteur lisait la SYNTAXE
    // (`403 {"error":"dashboard non modifiable"}`). L'aveu à deux nœuds prend sa place, dans le
    // formulaire resté ouvert sur la saisie refusée — et le geste de partage se retire quand la
    // visibilité courante n'a pas été lue.
    try { await patchPanel(p.id, upd); } catch (err) { avouerLeRefusDuPanneau(ef, p, err); return; }
    effacerLAveuDuPanneau(ef);   // l'aveu ne survit pas à la panne qu'il décrit
    loadDashboards();
  };
  card.appendChild(ef);
  const prog = document.createElement('div'); prog.className = 'tableprog'; prog.hidden = true; prog.setAttribute('aria-hidden', 'true'); card.appendChild(prog);
  const body = document.createElement('div'); body.className = 'panelbody'; body.textContent = '...'; card.appendChild(body);
  if (p.height > 0) { body.style.height = p.height + 'px'; body.style.maxHeight = 'none'; }
  let lastH = p.height || 0;
  if (editable && 'ResizeObserver' in window) {
    new ResizeObserver(() => {
      if (!S.editing) return; // ne persiste qu'en mode édition
      const h = Math.round(body.clientHeight);
      if (h && Math.abs(h - lastH) > 8) { lastH = h; clearTimeout(body._t); body._t = setTimeout(() => persisterLePanneau(p.id, { height: h }), 500); }
    }).observe(body);
  }
  // P7 : poignee de coin -> resize LIBRE (hauteur en px + largeur calee sur la grille, 1-4 col)
  if (editable) {
    const corner = document.createElement('div'); corner.className = 'rcorner editonly'; corner.title = 'Redimensionner (glisser)';
    card.appendChild(corner);
    corner.onmousedown = e => {
      e.preventDefault();
      const y0 = e.clientY, h0 = body.clientHeight, grid = card.parentElement;
      const slot = grid ? grid.clientWidth / 4 : 240; // un quart de la largeur du dashboard
      const left = card.getBoundingClientRect().left;
      const mv = ev => {
        body.style.maxHeight = 'none';
        body.style.height = Math.max(120, h0 + ev.clientY - y0) + 'px';
        const ncols = Math.max(1, Math.min(4, Math.round((ev.clientX - left) / slot)));
        card.style.flexBasis = tileBasis(ncols); card.dataset.cols = ncols;
      };
      const up = () => {
        document.removeEventListener('mousemove', mv); document.removeEventListener('mouseup', up);
        const ncols = Number(card.dataset.cols) || (p.cols || 1);
        if (wsel) wsel.value = String(ncols);
        persisterLePanneau(p.id, { cols: ncols }); // hauteur sauvee par le ResizeObserver
      };
      document.addEventListener('mousemove', mv); document.addEventListener('mouseup', up);
    };
  }
  let result = null;
  let pFrom = 0, pTo = 0;                                            // bornes de la dernière requête -> count_only
  const drawCount = { total: null, capped: false, fired: false };   // vrai total (count_only) pour une table cliente tronquée
  // PAGINATION GÉNÉRIQUE — extension du modèle Explore aux panneaux. Décision par FORME (viz + agrégation),
  // jamais par nom de champ. isAgg = pipe d'agrégation. Un panneau TABLE non-agrégé = LISTE DE LIGNES ->
  // pagination SERVEUR (scale 1M via /api/query + count_only, exactement comme Explore). Un panneau TABLE
  // agrégé = groupes déjà en mémoire -> pagination CLIENT du DOM (tableEl opts) + vrai total (count_only si tronqué).
  const pIsSoql = !!p.is_soql || /^\s*search\b/i.test(p.query || '') || (p.query || '').includes('|');
  const pIsAgg = pIsSoql && /\|\s*(stats|timechart|top|rare|eventstats)\b/i.test(p.query || '');
  // PROJECTION `| table`/`| fields` : le web reste en OFFSET pour ces panneaux. CE N'EST PLUS UNE
  // CONTRAINTE DU DAEMON — il sait désormais servir le curseur sur un pipeline projeté (il restitue la
  // clé de tri dans la projection puis la retire de la réponse, cf `keyset_projection_augment` côté
  // daemon). C'est un choix WEB, encore non pris : passer ces panneaux au curseur changerait l'ORDRE
  // affiché (l'offset les rend dans l'ordre physique SQLite, non spécifié ; le curseur impose le plus
  // récent d'abord). Tant que ce choix n'est pas fait, le web NE DOIT PAS envoyer `keyset:true` ici,
  // sinon il mélangerait deux ordres entre les pages d'une même navigation.
  const pIsProjected = pIsSoql && /\|\s*(table|fields)\b/i.test(p.query || '');
  const PANEL_PAGE = 50;
  // état pager SERVEUR PAR-PANNEAU (isolé des autres panneaux — plusieurs panneaux paginent indépendamment).
  // ① KEYSET (MIRROIR d'Explore `evLoad`, modèle Splunk) : un browse brut GXQL (`search` nu, from_soql) pagine par
  // CURSEUR en SÉQUENTIEL (Préc/Suiv = récup INTÉGRALE sans cap) MAIS garde le pager NUMÉROTÉ « 1..N » du COUNT ; un
  // clic sur un numéro de page NON atteint séquentiellement fait un SAUT OFFSET ponctuel (capé pour les pages très
  // lointaines = follow-up offset-dans-le-colonnaire). `cursors[i]` = curseur {ts,id} pour ATTEINDRE la page i (page 0
  // = null = sommet), capturé depuis `next_cursor` de la page i-1. Le SQL brut (admin, non-from_soql) reste en OFFSET.
  const panelKeyset = pIsSoql && !pIsProjected; // le daemon: do_keyset = keyset && from_soql && !projection
  const spg = { page: 0, pageSize: PANEL_PAGE, total: 0, shown: 0, totalCapped: false, countFired: false, realTotal: false, cols: null, rows: null,
    keyset: panelKeyset, cursors: [null], ouvrir: true };   // `ouvrir` : la prochaine page RELIT l'horloge (cf. `P11.20-w`)
  // ne serveur-pagine QUE les listes de lignes (table + non-agrégé) ET seulement quand /api/query est autorisé
  // pour l'appelant (GXQL ouvert à tous ; SQL brut réservé admin) -> sinon repli sur la pagination CLIENT.
  const serverPaged = () => curViz === 'table' && !pIsAgg && (pIsSoql || socIsAdmin());
  // `P11.20-w` — L'HORLOGE EST LUE ICI, ET NULLE PART AILLEURS DANS LE PARCOURS. Les deux branches sont
  // GLISSANTES : `window_s > 0` rend `now - fenêtre`, et le repli `currentFrom()` (web/viz.js) rend
  // `now - #range` dès qu'aucun zoom absolu n'est posé. Deux appels séparés d'une seconde rendent donc
  // deux bornes basses différentes. Cette fonction reste celle qui LIT l'horloge — un rendu d'un seul
  // coup en a besoin ; c'est `fenetreDuParcours()` qui décide QUAND la lire.
  function panelWindow() {
    const from = p.window_s > 0 ? Math.floor(Date.now() / 1000) - p.window_s : (currentFrom() || 0);
    const to = p.window_s > 0 ? 0 : currentTo();
    return { from, to };
  }
  // `P11.20-w` — LA FENÊTRE D'UN PARCOURS PAGINÉ EST GELÉE À SON OUVERTURE. FORME REPRISE DE `P10.5-g`
  // (`web/viz.js`, `S.evState.win`), qui a corrigé exactement ce défaut dans l'Explore ; ce pager-ci se
  // décrit lui-même comme le « MIRROIR d'Explore `evLoad` » et n'avait pas repris le gel.
  //
  // CE QUI SE PASSAIT. `loadServerPage` appelait `panelWindow()` À CHAQUE PAGE. Sur un panneau à fenêtre
  // fixe, la borne basse avançait d'une seconde à l'autre ; la garde voisine COMPARE la fenêtre servie à
  // celle de la page précédente et, la trouvant différente, jetait les curseurs et ramenait le lecteur à
  // la page 0. Un parcours paginé glissait donc sous ses pieds. Pire sur une fenêtre froide : le démon
  // numérote les lignes par leur RANG dans l'ensemble hydraté, avancer la borne basse décale tous les
  // rangs, et le curseur de la page précédente ne désigne plus la même ligne (cf. `P10.5-g`).
  //
  // OÙ S'OUVRE UN PARCOURS, ET POURQUOI PAS AILLEURS. `load()` est le rendu du panneau (premier affichage,
  // rafraîchissement manuel, tick d'auto-rafraîchissement) : il OUVRE. Les clics du pager ne passent pas
  // par lui et REPRENNENT la fenêtre gelée. La garde voisine reste donc vivante — elle ne peut plus être
  // déclenchée par la seule horloge, mais un rafraîchissement qui déplace réellement la fenêtre la fait
  // toujours rougir, et jeter les curseurs y est le geste JUSTE.
  function fenetreDuParcours(ouvrir) {
    return (ouvrir || !spg.win) ? panelWindow() : spg.win;
  }
  // `P10.29-r` — UNE LECTURE LUE À LA MAIN (`fetch` direct) DIT SON REFUS PAR LA FACE NOMMÉE D'UNE LECTURE. MESURÉ AVANT CE LOT
  // (témoin 121rr) : « Erreur : » + le `{error}` servi, ou le code nu, ou la phrase de passerelle — qui REMPLAÇAIT la cause
  // d'un cinq cent trois nommé (« Service momentanément indisponible » là où le démon dit ce qui n'est pas servi).
  // `refusDUneLectureServie` (web/core.js) bâtit le refus par les règles d'`api()` ; la face le dit, cause entière.
  const lectureDuPanneauNonServie = (statut, corps) => body.replaceChildren(noeudDuRefusDUneLecture(refusDUneLectureServie(statut, corps), undefined, 'bad'));
  function renderServerPaged() {
    if (!spg.rows) return;
    const stats = result && result.stats;
    // `P10.5-i` — POSÉ AVANT LE RETOUR ANTICIPÉ. Ce chemin porte les LISTES DE LIGNES et ne passe jamais
    // par `draw()` : un aveu posé seulement là-bas ne l'atteindrait pas.
    if (!spg.rows.length && !spg.total) {
      body.replaceChildren(corpsSansLigne(stats, document.createTextNode('aucune donnée sur la fenêtre')));
      poserLesAveuxDuPanneau(body, stats, body.firstChild);   // la branche jumelle de `draw()` posait les deux ; celle-ci n'en posait aucun
      return;
    }
    body.replaceChildren();
    const go = pp => loadServerPage(pp);
    // `P10.25-n` — UNE PAGE DE RANG SUPÉRIEUR SERVIE VIDE DIT CE QU'ELLE EST, À LA PLACE D'UN TABLEAU D'EN-TÊTES : au-delà
    // du total compté (un rafraîchissement relit la MÊME page par décalage sur une fenêtre dont le compte a baissé), ou fin du
    // résultat quand aucun total n'est compté. Son retour est gardé ; les aveux du panneau se posent comme ailleurs.
    // `P10.26-m` — la PREMIÈRE page servie vide sous un total compté dit l'écart, elle aussi, au lieu d'un tableau d'en-têtes.
    const pageVide = spg.rows.length ? null : noeudDUnePageServieVide(spg.page, spg.total, spg.pageSize, spg.totalCapped);
    if (pageVide) {
      body.appendChild(pageVide);
      const retour = makePager(spg, go); if (retour) body.appendChild(retour);
      poserLesAveuxDuPanneau(body, stats, body.firstChild);
      return;
    }
    const top = makePager(spg, go); if (top) body.appendChild(top);
    body.appendChild(tableEl(spg.cols, spg.rows, p.query, p.drill || ''));
    const bot = makePager(spg, go); if (bot) body.appendChild(bot);
    poserLesAveuxDuPanneau(body, stats, body.firstChild);
  }
  // PAGE SERVEUR d'une liste de lignes : une seule page en mémoire (LIMIT/OFFSET) + total COUNT -> scale 1M.
  async function loadServerPage(page) {
    if (card._loadCtrl) { try { card._loadCtrl.abort(); } catch (e) {} }
    const ctrl = new AbortController(); card._loadCtrl = ctrl; panelInflight.add(ctrl);
    if (prog) prog.hidden = false; if (pstop) pstop.hidden = false;
    try {
      const { from, to } = fenetreDuParcours(spg.ouvrir); spg.ouvrir = false; pFrom = from; pTo = to;
      // ① : la fenêtre a changé -> les curseurs {ts,id} capturés pour l'ancienne fenêtre sont obsolètes -> on
      // repart de la page 0 (curseur sommet) et on recompte le total. (L'offset, lui, reste valide sur toute fenêtre.)
      if (spg.keyset && spg.win && (spg.win.from !== from || spg.win.to !== to)) { page = 0; spg.cursors = [null]; spg.countFired = false; spg.realTotal = false; }
      spg.win = { from, to };
      const pg = Math.max(0, page);
      const reqBody = pIsSoql ? { soql: p.query } : { sql: p.query };
      reqBody.from = from; reqBody.to = to; reqBody.limit = spg.pageSize;
      if (spg.keyset) {
        // ① (mirroir evLoad) : curseur {ts,id} pour atteindre pg en SÉQUENTIEL ; page non atteinte (clic numéro loin /
        // dernière) -> SAUT OFFSET ponctuel. Le serveur renvoie next_cursor/has_more (séquentiel sans cap) OU total (saut).
        reqBody.keyset = true;
        const cur = spg.cursors[pg];
        const jumpOff = (!cur && pg > 0) ? pg * spg.pageSize : 0;
        // LE CURSEUR EST RÉÉMIS TEL QUEL, jamais reconstruit : il portait `{ ts: cur.ts, id: cur.id }`,
        // ce qui perd tout champ que le démon y a posé — dont l'espace d'identifiant du browse froid,
        // sans lequel la page suivante est REFUSÉE (cf. `aucun_module_web_ne_reconstruit_le_curseur_keyset`).
        if (cur) reqBody.cursor = cur;
        else if (jumpOff) reqBody.offset = jumpOff;
      } else {
        reqBody.offset = pg * spg.pageSize;
      }
      const r = await fetch('/api/query', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(reqBody), signal: ctrl.signal });
      const txt = await r.text().catch(() => '');
      if (!r.ok) { lectureDuPanneauNonServie(r.status, txt); return; }
      let j;
      try { j = JSON.parse(txt); } catch { lectureDuPanneauNonServie(r.status, txt); return; }
      if (!j) { lectureDuPanneauNonServie(r.status, txt); return; }
      if (j.error != null) { lectureDuPanneauNonServie(r.status, txt); return; }
      spg.page = Math.max(0, page); spg.cols = j.columns || []; spg.rows = j.rows || []; spg.shown = spg.rows.length;
      // ① KEYSET : mémorise le curseur de continuation (Suivant SÉQUENTIEL rapide, sans cap). Le total reste celui du
      // COUNT (pager NUMÉROTÉ commun) — un saut OFFSET renvoie `total`, une page séquentielle non (on garde l'ancien).
      if (spg.keyset) {
        // LE CURSEUR EST MÉMORISÉ **TEL QUE LE SERVEUR L'A RENDU**, jamais reconstruit. Il portait
        // `{ ts: nc.ts, id: nc.id }` — deux champs recopiés à la main — et cette recopie PERD tout
        // champ que le serveur y ajoute. Le browse froid colonnaire en ajoute un : l'espace
        // d'identifiant de la ligne qui a produit le curseur (une ligne froide n'a pas d'`id`, chaque
        // voie lui en fabrique un, et pas le même). Sans lui, le démon ne peut plus savoir quelle voie
        // sait relire ce nombre, et il REFUSE la page plutôt que d'en servir une qui commence ailleurs.
        // La validation reste la même ; c'est la VALEUR conservée qui change.
        const nc = j.next_cursor;
        spg.cursors[spg.page + 1] = (nc && typeof nc.ts === 'number' && typeof nc.id === 'number') ? nc : null;
      }
      if (!spg.realTotal && typeof j.total === 'number') { spg.total = j.total; spg.totalCapped = !!j.total_capped; }
      else if (!spg.realTotal && !spg.keyset) { spg.total = spg.rows.length; }
      result = { columns: spg.cols, rows: spg.rows, stats: j.stats };   // export du panneau = page courante
      renderServerPaged();
      // VRAI total NON plafonné (une seule fois) quand le COUNT serveur est plafonné OU keyset séquentiel (pas
      // de `total` inline) -> pager numéroté juste + saut-à-la-page possible. Réutilise le count_only NON plafonné.
      if (!spg.countFired && (spg.totalCapped || (spg.keyset && !spg.realTotal))) {
        spg.countFired = true;
        queryCount(p.query, pIsSoql, from, to).then(tot => { if (typeof tot === 'number' && tot >= 0) { spg.total = tot; spg.totalCapped = false; spg.realTotal = true; renderServerPaged(); } });
      }
    } catch (e) {
      if (e && e.name === 'AbortError') { flashStopped(prog); return; }
      body.replaceChildren(noeudDuRefusDUneLecture(e, undefined, 'bad'));   // `P10.29-g` : la face nommée d'une lecture
    } finally {
      panelInflight.delete(ctrl); if (card._loadCtrl === ctrl) card._loadCtrl = null;
      if (prog && !prog.classList.contains('stopped')) prog.hidden = true;
      if (pstop) pstop.hidden = true; syncDashStop();
    }
  }
  function draw() {
    if (!result) return;
    // TABLE serveur-paginée (liste de lignes) : re-rendu de la page en mémoire, ou 1re page si pas encore chargée.
    if (serverPaged()) { if (spg.rows) renderServerPaged(); else loadServerPage(spg.page || 0); return; }
    // `P10.5-i` — LE CAS FONDATEUR EST ICI, ET IL SORT AVANT TOUT LE RESTE : une courbe vide sur une
    // fenêtre plus ancienne que l'horizon. L'aveu est donc posé AVANT ce retour, pas après.
    if (!result.rows.length) {
      body.replaceChildren(corpsSansLigne(result.stats, document.createTextNode('aucune donnée sur la fenêtre')));
      poserLesAveuxDuPanneau(body, result.stats, body.firstChild);
      return;
    }
    // TABLE (agrégation = groupes en mémoire ; OU liste de lignes SQL-brut vue par un viewer, non serveur-paginée) :
    // pagination CLIENT du DOM + vrai total = nb de lignes en mémoire, remplacé par un count_only NON plafonné si le
    // résultat a atteint le plafond run_query (aucune ligne/groupe caché en silence). Les autres viz (chart/stat) inchangées.
    if (curViz === 'table') {
      const total = drawCount.total != null ? drawCount.total : result.rows.length;
      body.replaceChildren(tableEl(result.columns, result.rows, p.query, p.drill || '', { pager: true, pageSize: PANEL_PAGE, total, totalCapped: drawCount.capped }));
      poserLesAveuxDuPanneau(body, result.stats, body.firstChild);
      if (!drawCount.fired && result.stats && result.stats.truncated) {
        drawCount.fired = true; drawCount.capped = true;
        queryCount(p.query, pIsSoql, pFrom, pTo).then(tot => { if (typeof tot === 'number' && tot >= 0) { drawCount.total = tot; drawCount.capped = false; draw(); } });
      }
      return;
    }
    // `P11.18-a` — LE RÉGLAGE DES AXES, remis au graphe par-dessus la règle positionnelle qu'il partage
    // avec toutes les représentations (mesurée le 2026-08-25 : 1re colonne = abscisse, dernière =
    // ordonnée). La clé de mémorisation est l'identité du PANNEAU, donc le réglage survit au
    // rechargement, au changement de fenêtre et au passage d'une représentation traçante à une autre.
    // Sans réglage mémorisé, `noeudsDeVizReglee` rend l'appel `vizElement` d'origine, inchangé — les
    // chemins TABLE ci-dessus n'y passent même pas. Le re-dessin est `draw` lui-même : le choix
    // s'applique sans repartir au démon (les lignes servies sont déjà là).
    body.replaceChildren(...noeudsDeVizReglee(curViz, result.columns, result.rows, p.query, p.drill || '', p.id, draw));
    poserLesAveuxDuPanneau(body, result.stats, body.firstChild);
  }
  // chargement NON bloquant -> carte rendue tout de suite, requetes EN PARALLELE (WAL).
  async function load(origine) {
    if (origine === 'geste') card._chauffe = null;   // `P10.32-m` : le rafraîchissement demandé repart d'un délai neuf
    // `P11.20-w` — UN RENDU DU PANNEAU OUVRE UN PARCOURS : c'est le seul endroit d'où l'horloge est relue.
    if (serverPaged()) { spg.ouvrir = true; return loadServerPage(spg.page || 0); }
    if (card._loadCtrl) { try { card._loadCtrl.abort(); } catch (e) {} }
    const ctrl = new AbortController(); card._loadCtrl = ctrl; panelInflight.add(ctrl);
    if (prog) prog.hidden = false;
    if (pstop) pstop.hidden = false;
    try {
      const from = p.window_s > 0 ? Math.floor(Date.now() / 1000) - p.window_s : (currentFrom() || 0);
      const to = p.window_s > 0 ? 0 : currentTo(); // un panneau a fenetre fixe ignore le zoom global
      pFrom = from; pTo = to;
      const r = await fetch(`/api/panels/${p.id}/data?from=${from}&to=${to}`, { signal: ctrl.signal });
      const txt = await r.text().catch(() => '');   // texte d'abord -> gère réponse vide/tronquée (timeout proxy)
      // `P10.29-r` — la face nommée d'une lecture non servie, bâtie par les règles d'`api()` (`refusDUneLectureServie`) : une
      // page de passerelle garde sa phrase (jamais le corps brut Traefik), un cinq cent trois nommé sa cause, un corps vide ou
      // non JSON la sienne ; plus de « Erreur : » collé devant.
      const nonServie = () => body.replaceChildren(noeudDuRefusDUneLecture(refusDUneLectureServie(r.status, txt), undefined, 'bad'));
      if (!r.ok) { nonServie(); return; }
      let j;
      try { j = JSON.parse(txt); } catch { nonServie(); return; }
      if (!j) { nonServie(); return; }
      if (j.error != null) { nonServie(); return; }
      // FROID : 1er affichage d'un panneau jamais mesuré -> le daemon renvoie {warming:true} sans bloquer.
      // On montre un placeholder « chargement… » et on re-poll (3s) jusqu'aux vraies données -> plus de
      // « aucune donnée » à tort au retour sur Dashboards.
      if (j.warming === true) {
        // `P10.32-m` — LA CHAUFFE A UNE FIN. Mesuré avant ce lot : la carte relançait toutes les 3 s SANS FIN et disait
        // « mesure en cours » pour toujours, alors qu'un calcul qui échoue côté démon n'y laisse aujourd'hui aucune
        // trace (`P10.32-o`) — la chauffe peut ne jamais finir, et le texte mentait. Les relances s'espacent
        // (`prochaineRelanceDeLaChauffe`) ; au-delà du délai borné, le panneau DIT que le calcul n'a pas abouti et
        // s'arrête. Le délai est porté par la carte et par la fenêtre demandée : l'auto-rafraîchissement ne le
        // remet pas à zéro (sinon la chauffe redeviendrait sans fin), un geste explicite ou une autre fenêtre, si.
        // Une fenêtre GLISSANTE (`to` nul) se reconnaît au réglage qui la produit (`#range`), pas à sa borne basse, qui
        // bouge avec l'horloge : sans quoi chaque relance ouvrirait une chauffe neuve, et la fin ne viendrait jamais.
        const fenetreDeChauffe = p.window_s > 0 ? 'w' + p.window_s : (to ? from + ':' + to : 'g' + (($('#range') && $('#range').value) || ''));
        if (!card._chauffe || card._chauffe.fenetre !== fenetreDeChauffe) card._chauffe = { fenetre: fenetreDeChauffe, depuis: Date.now(), essai: 0 };
        const ecoule = Date.now() - card._chauffe.depuis;
        const relance = prochaineRelanceDeLaChauffe(ecoule, card._chauffe.essai);
        clearTimeout(card._warmTimer); card._warmTimer = null;
        if (relance === null) {
          body.replaceChildren(corpsSansLigne(j.stats, noeudDeLaChauffeSansFin(ecoule, p.query ? open.onclick : null), false));
          poserLesAveuxDuPanneau(body, j.stats, body.firstChild);
          return;
        }
        // `P10.5-i` — CETTE BRANCHE JETTE LE CORPS ENTIER. Le démon publie pourtant l'horizon dans
        // l'objet synthétique : sans cette pose, un panneau en chauffe ne dirait rien de ce qu'il pourra
        // voir, alors même que c'est le premier écran que l'analyste regarde.
        body.replaceChildren(corpsSansLigne(j.stats, document.createTextNode('… chargement (mesure en cours)'), false));
        poserLesAveuxDuPanneau(body, j.stats, body.firstChild);
        card._chauffe.essai++;
        card._warmTimer = setTimeout(() => load('chauffe'), relance);
        return;
      }
      card._chauffe = null;
      clearTimeout(card._warmTimer); card._warmTimer = null;
      drawCount.total = null; drawCount.capped = false; drawCount.fired = false;   // ré-évalue la troncature à chaque (re)chargement
      result = { columns: j.columns, rows: j.rows, stats: j.stats }; draw();
    } catch (e) {
      if (e && e.name === 'AbortError') { flashStopped(prog); return; }   // STOP : feedback DISCRET via la barre (pas de texte)
      body.replaceChildren(noeudDuRefusDUneLecture(e, undefined, 'bad'));   // `P10.29-g` : la face nommée d'une lecture
    } finally {
      panelInflight.delete(ctrl); if (card._loadCtrl === ctrl) card._loadCtrl = null;
      if (prog && !prog.classList.contains('stopped')) prog.hidden = true;   // ne pas couper le flash STOP en cours
      if (pstop) pstop.hidden = true; syncDashStop();
    }
  }
  // P5 : refresh par panneau ; un panneau a fenetre MANUELLE (window_s>0) ignore l'intervalle/refresh global
  // LAZY : on n'appelle PAS load() ici ; l'IntersectionObserver déclenche le 1er fetch quand la carte
  // devient visible (anti-rafale). Fallback sans IO -> chargement immédiat (comportement historique).
  card._panel = { window_s: p.window_s || 0, reload: load, loaded: false, visible: false };
  const obs = getPanelObserver();
  if (obs) obs.observe(card);
  else { card._panel.loaded = true; card._panel.visible = true; load(); }
  return card;
}
// Ajouter un dashboard a la vue : soit en RATTACHER un existant (select), soit en CREER un nouveau.
// `P11.25-f` (console) — LE RATTACHEMENT COMPLÈTE LA VUE, IL NE DÉPLACE PLUS. Un tableau rejoint plusieurs vues
// (jointure v125) : le rattacher passe par `POST /api/views/{id}/dashboards`, qui n'ajoute que ce qui manque et ne
// touche pas sa vue principale ; l'écriture de `view_id` (qui DÉPLAÇAIT) n'est plus le geste. Le sélecteur garde la
// liste ENTIÈRE (`GET /api/dashboards` sans `limit` : le démon la sert sans borne), jamais une page.
async function addDashboardFlow() {
  const filtre = filtreDeVueChoisi(), view = vueChoisie();
  // `P10.7-z` — une liste NON LUE n'est pas une liste vide : le choix « rattacher » le dit au lieu de disparaître.
  let all = [], listeNonLue = false;
  try { const rep = await api('/dashboards'); all = rep.dashboards || []; listeNonLue = !!rep.error; } catch (e) { listeNonLue = true; }
  // dashboards editables pas encore RANGÉS dans cette vue (ni « toutes les vues », déjà partout)
  const attachable = view ? all.filter(d => d.editable !== false && d.all_views !== true && !dejaRangeDansLaVue(d, view)) : [];
  const fields = [];
  if (attachable.length) fields.push({ name: 'existing', label: 'Rattacher un dashboard existant', type: 'select', value: '', options: [{ value: '', label: '+ Creer un nouveau dashboard' }, ...attachable.map(d => { const vues = phraseDesVuesDuTableau(d); return { value: String(d.id), label: d.name + (vues ? ' (' + vues + ')' : '') }; })] });
  else if (listeNonLue) fields.push({ name: 'existing', label: 'Rattacher un dashboard existant', type: 'select', value: '', options: [{ value: '', label: LANG === 'en' ? '— list NOT READ (the read failed): creation only —' : '— liste NON LUE (la lecture a échoué) : création seulement —' }] });
  fields.push({ name: 'name', label: attachable.length ? 'Nom (si nouveau)' : 'Nom', placeholder: 'ex: Plume vue d ensemble', value: '' });
  fields.push({ name: 'visibility', label: 'Visibilité (si nouveau)', type: 'select', value: 'private', options: [{ value: 'private', label: 'Privé (vous + admin)' }, { value: 'shared', label: 'Partagé (groupe)' }] });
  // `P11.25-f` (console) — « toutes les vues » est un CHOIX, décoché par défaut : un tableau neuf n'apparaît partout que
  // si on le demande (le démon pose 0 sans le champ ; la console l'envoie toujours, en booléen).
  fields.push({ name: 'all_views', label: 'Ajouter à toutes les vues (si nouveau)', type: 'checkbox', value: false });
  // `P11.20-p` — OÙ ARRIVE CE QUI VIENT D'ÊTRE CRÉÉ, DIT PAR LA FENÊTRE QUI LE CRÉE. Le mécanisme que la clé
  // accusait est RÉFUTÉ : cette surface n'envoie AUCUN paramètre de vue quand aucune n'est choisie (voir
  // `loadDashboards`), donc rien n'est « ajouté à un filtre ». Le défaut réel est plus simple, et il subsiste :
  // « — Sans filtre de vue — » N'EST NI UNE VUE NI LE NON-RANGÉ — c'est l'ABSENCE de filtre, qui montre AUSSI
  // les tableaux de bord rangés ailleurs —, et créer pendant qu'il est actif range l'objet dans AUCUNE vue sans
  // qu'une phrase le dise. La destination est DÉRIVÉE de ce que la ligne d'envoi passe (`view_id`), jamais devinée.
  // La phrase est BILINGUE PAR CONSTRUCTION plutôt que française et confiée au lexique : le libellé de la
  // vue est INTERPOLÉ (une chaîne composée n'est jamais égale à une clé, elle ne serait donc jamais traduite).
  const nomDeVue = view ? ((((S.viewList || []).find(v => String(v.id) === String(view)) || {}).name) || view) : '';
  const destination = view
    ? (LANG === 'en' ? 'Destination: the view “' + nomDeVue + '”.' : 'Destination : la vue « ' + nomDeVue + ' ».')
    : filtre === FILTRE_SANS_VUE
      ? (LANG === 'en'
        ? 'Destination: NO view — a new dashboard is filed nowhere, and appears under “— No view —” unless “Add to all views” is checked.'
        : 'Destination : AUCUNE vue — un tableau de bord neuf n\'est rangé nulle part, et paraît sous « — Sans vue — » sauf si « Ajouter à toutes les vues » est cochée.')
      : (LANG === 'en'
        ? 'Destination: NO view — this dashboard will not be filed anywhere. “— No view filter —” is not a destination: it is the ABSENCE of a filter, and the list it shows ALSO contains the dashboards filed in a view.'
        : 'Destination : AUCUNE vue — ce tableau de bord ne sera rangé nulle part. « — Sans filtre de vue — » n\'est pas une destination : c\'est l\'ABSENCE de filtre, et la liste qu\'il montre contient AUSSI les tableaux de bord rangés dans une vue.');
  const r = await modal({
    title: 'Ajouter un dashboard', okText: 'Ajouter', fields, consequence: destination,
    validate: v => {
      if (v.existing) return null; // rattachement d'un existant
      if (!v.name || !v.name.trim()) return 'Donne un nom, ou choisis un dashboard existant.';
      if (all.some(d => d.name === v.name.trim())) return 'Un dashboard porte déjà ce nom.';
      return null;
    },
  });
  if (!r) return;
  // `P10.23-t` — LE RATTACHEMENT ET LA CRÉATION N'AVAIENT AUCUNE CAPTURE : un refus partait en promesse rejetée non traitée,
  // la fenêtre refermée sans un mot. La forme partagée, dans le puits des tableaux de bord ; l'avis de succès ne part qu'après
  // l'écriture. `P11.25-f` : la cause servie, puis ses pièces (identifiants en cause, identifiant d'un 503).
  const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
  if (r.existing) {
    let rep;
    try { rep = await apiSend('/views/' + view + '/dashboards', 'POST', { dashboard_ids: [Number(r.existing)] }); } catch (e) { peindreLeRefusEtSesPieces(puits, e); return; }
    toast(phraseDuResultatDesRattachements(rep, all), 'ok', 9000);
  } else {
    try { await apiSend('/dashboards', 'POST', { name: r.name.trim(), visibility: r.visibility, view_id: view ? Number(view) : null, all_views: r.all_views === true }); } catch (e) { peindreLeRefusEtSesPieces(puits, e); return; }
    toast('Dashboard créé', 'ok');
  }
  await loadDashboards(); await loadViews();
}
// Le tableau est-il déjà RANGÉ dans la vue ? Par `view_ids` (servi depuis v125), sinon par la vue principale d'avant.
function dejaRangeDansLaVue(d, view) {
  return Array.isArray(d.view_ids) ? d.view_ids.map(String).includes(String(view)) : String(d.view_id || '') === String(view);
}
// `P11.25-f` (console) — CE QUE LA COMPLÉTION A FAIT, DIT PAR CE QUE LE DÉMON SERT : `added` (rattachés par ce geste)
// et `already_present` (déjà rangés). Un corps qui ne les porte pas ne se lit pas comme un détail inventé.
function phraseDuResultatDesRattachements(rep, tous) {
  const ajoutes = rep && Array.isArray(rep.added) ? rep.added : null, deja = rep && Array.isArray(rep.already_present) ? rep.already_present : null;
  if (!ajoutes || !deja) return faceDansLaLangue({ fr: 'Rattachement accepté ; le démon n\'a pas dit lesquels ont été ajoutés.', en: 'Attachment accepted; the daemon did not say which ones were added.' });
  const nom = id => { const d = (tous || []).find(x => String(x.id) === String(id)); return d ? '« ' + d.name + ' »' : '#' + id; };
  const aucun = faceDansLaLangue({ fr: 'aucun', en: 'none' });
  return faceDansLaLangue({ fr: 'Ajoutés à la vue : {a}. Déjà présents : {p}.', en: 'Added to the view: {a}. Already present: {p}.' }, { a: ajoutes.length ? ajoutes.map(nom).join(', ') : aucun, p: deja.length ? deja.map(nom).join(', ') : aucun });
}
// `P11.25-f` (console) — RETIRER UN TABLEAU D'UNE VUE (`DELETE /api/views/{id}/dashboards/{dashboard_id}`). Le geste
// se confirme (route destructrice du rattachement), le tableau n'est pas supprimé. 204 : la liste se relit ; 404
// `RATTACHEMENT ABSENT` (ou vue inconnue) : la cause servie, telle quelle, dans le puits des tableaux de bord.
async function retirerLeTableauDeLaVue(d, viewId) {
  const nomDeVue = (((S.viewList || []).find(v => String(v.id) === String(viewId)) || {}).name) || ('#' + viewId);
  const geste = faceDansLaLangue({ fr: 'Retirer « {nom} » de la vue « {vue} » ?', en: 'Remove “{nom}” from the view “{vue}”?' }, { nom: d.name, vue: nomDeVue });
  const consequence = faceDansLaLangue({ fr: 'Le tableau de bord ne paraît plus dans cette vue (s\'il en était la vue principale, il n\'en a plus). Il n\'est PAS supprimé et reste dans ses autres vues.', en: 'The dashboard no longer shows in this view (if it was its main view, it has none any more). It is NOT deleted and stays in its other views.' });
  if (!await confirmWithConsequence(geste, consequence)) return;
  const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
  try { await apiSend('/views/' + viewId + '/dashboards/' + d.id, 'DELETE'); } catch (e) { peindreLeRefusEtSesPieces(puits, e); return; }
  toast(faceDansLaLangue({ fr: 'Dashboard retiré de la vue', en: 'Dashboard removed from the view' }), 'ok');
  await loadDashboards(); await loadViews();
}

// `P11.25-f` (console) — L'ADMINISTRATEUR RÉÉCRIT LE PROPRIÉTAIRE D'UN TABLEAU (`POST /api/dashboard/{id}/owner`, corps
// `{"owner": "<nom>"}`, `dash_owner_set`, daemon/src/handlers/dashboards.rs). Le nom saisi part TEL QUEL, à l'octet : le
// démon admet des blancs de bord (un nom d'identité SSO peut en porter), et un nom rogné serait un autre nom ; un nom vide
// ne part pas. La confirmation dit ce que le geste change avant l'envoi. La réponse est lue champ par champ : un `null`
// est « non établi » avec la cause servie, jamais une absence ; `changed: false` dit « inchangé ». Un refus (400, 403,
// 404, 503) est peint par la forme partagée du refus d'un geste et rien n'est dit écrit. Après une réponse, la liste se
// RELIT : la tuile montre le propriétaire que le démon sert, jamais le nom gardé ici.
const PHRASES_DU_PROPRIETAIRE = {
  geste: (valeurs) => faceDansLaLangue({ fr: 'Changer le propriétaire du dashboard', en: 'Change the dashboard owner' }, valeurs),
  servi: (valeurs) => faceDansLaLangue({ fr: 'propriétaire : {qui}', en: 'owner: {qui}' }, valeurs),
  non_etabli: (valeurs) => faceDansLaLangue({ fr: 'propriétaire non établi', en: 'owner not established' }, valeurs),
  titre: (valeurs) => faceDansLaLangue({ fr: 'Changer le propriétaire de « {nom} »', en: 'Change the owner of “{nom}”' }, valeurs),
  actuel: (valeurs) => faceDansLaLangue({ fr: 'Propriétaire actuel : « {qui} ». Le nom saisi est envoyé tel quel, blancs de bord compris.', en: 'Current owner: “{qui}”. The name typed is sent as is, leading and trailing blanks included.' }, valeurs),
  actuel_non_etabli: (valeurs) => faceDansLaLangue({ fr: 'Propriétaire actuel non établi : le démon sert une valeur vide ou illisible. Le nom saisi est envoyé tel quel, blancs de bord compris.', en: 'Current owner not established: the daemon serves an empty or unreadable value. The name typed is sent as is, leading and trailing blanks included.' }, valeurs),
  consequence: (valeurs) => faceDansLaLangue({ fr: 'Les panneaux privés et les requêtes privées de ce tableau de bord seront servis au nouveau propriétaire, et ne le seront plus à l\'ancien.', en: 'The private panels and private queries of this dashboard will be served to the new owner, and no longer to the previous one.' }, valeurs),
  champ: (valeurs) => faceDansLaLangue({ fr: 'Nouveau propriétaire', en: 'New owner' }, valeurs),
  ok: (valeurs) => faceDansLaLangue({ fr: 'Changer le propriétaire', en: 'Change the owner' }, valeurs),
  vide: (valeurs) => faceDansLaLangue({ fr: 'Nom vide : rien n\'est envoyé.', en: 'Empty name: nothing is sent.' }, valeurs),
  inchange: (valeurs) => faceDansLaLangue({ fr: 'Propriétaire INCHANGÉ du tableau « {nom} » : « {qui} » l\'était déjà — rien n\'est écrit.', en: 'Owner UNCHANGED for the dashboard “{nom}”: “{qui}” already was — nothing is written.' }, valeurs),
  change: (valeurs) => faceDansLaLangue({ fr: 'Propriétaire du tableau « {nom} » changé : {avant} → « {qui} ».', en: 'Owner of the dashboard “{nom}” changed: {avant} → “{qui}”.' }, valeurs),
  precedent: (valeurs) => faceDansLaLangue({ fr: '« {qui} »', en: '“{qui}”' }, valeurs),
  precedent_non_etabli: (valeurs) => faceDansLaLangue({ fr: 'ancien propriétaire non établi ({cause})', en: 'previous owner not established ({cause})' }, valeurs),
  compte_connu: (valeurs) => faceDansLaLangue({ fr: 'Compte connu du démon : {etat}', en: 'Account known to the daemon: {etat}' }, valeurs),
  oui: (valeurs) => faceDansLaLangue({ fr: 'oui', en: 'yes' }, valeurs),
  non: (valeurs) => faceDansLaLangue({ fr: 'non', en: 'no' }, valeurs),
  non_etabli_cause: (valeurs) => faceDansLaLangue({ fr: 'non établi ({cause})', en: 'not established ({cause})' }, valeurs),
  lecteurs: (valeurs) => faceDansLaLangue({ fr: 'Changent de lecteur : {p} panneau(x) privé(s), {q} requête(s) privée(s).', en: 'Change reader: {p} private panel(s), {q} private query(ies).' }, valeurs),
  tenu: (valeurs) => faceDansLaLangue({ fr: 'Ce que le nom tient sans compte : {etat}', en: 'What the name holds without an account: {etat}' }, valeurs),
  rien: (valeurs) => faceDansLaLangue({ fr: 'rien', en: 'nothing' }, valeurs),
  detail: (valeurs) => faceDansLaLangue({ fr: 'déjà présenté par l\'annuaire : {vu} ; lignes : {lignes}', en: 'already presented by the directory: {vu}; rows: {lignes}' }, valeurs),
  aucune: (valeurs) => faceDansLaLangue({ fr: 'aucune', en: 'none' }, valeurs),
  non_servi: (valeurs) => faceDansLaLangue({ fr: 'non servi', en: 'not served' }, valeurs),
  cause_non_servie: (valeurs) => faceDansLaLangue({ fr: 'cause non servie', en: 'cause not served' }, valeurs),
  forme_inconnue: (valeurs) => faceDansLaLangue({ fr: 'Réponse du démon d\'une forme que cette console ne sait pas lire : rien ici n\'établit que le propriétaire a changé. La liste est relue.', en: 'Daemon answer in a form this console cannot read: nothing here establishes that the owner changed. The list is read again.' }, valeurs),
};
// Le propriétaire que la liste sert : un texte non vide, ou `null` (vide, absent ou d'un autre type : la liste sert vide un
// propriétaire illisible à l'administrateur, `texte_servi_d_une_colonne_de_droit`).
function proprietaireServi(d) { return d && typeof d.owner === 'string' && d.owner !== '' ? d.owner : null; }
function phraseDuProprietaireDuTableau(d) {
  const qui = proprietaireServi(d);
  return qui === null ? PHRASES_DU_PROPRIETAIRE.non_etabli() : PHRASES_DU_PROPRIETAIRE.servi({ qui });
}
// Le bilan d'un changement de propriétaire : à côté du puits des refus, hors de ce que `loadDashboards` repeint (la liste
// se relit après une réponse, le bilan reste lisible).
function bilanDuProprietaire() {
  const grille = $('#dashview');
  if (!grille || !grille.parentNode) return null;
  const parent = grille.parentNode;
  let bilan = [...parent.children].find(n => n.getAttribute && n.getAttribute('data-bilan-du-proprietaire') !== null) || null;
  if (!bilan) {
    bilan = document.createElement('div'); bilan.hidden = true; bilan.setAttribute('role', 'status');
    bilan.style.cssText = 'margin:0 0 8px;font-size:12px';
    bilan.dataset.bilanDuProprietaire = '';
    parent.insertBefore(bilan, grille);
  }
  return bilan;
}
function effacerLeBilanDuProprietaire(bilan) {
  if (!bilan) return;
  bilan.hidden = true; bilan.replaceChildren(); bilan.dataset.bilanDuProprietaire = '';
}
const texteServi = v => typeof v === 'string' && v !== '';
// Un état à trois issues (oui / non / non établi avec sa cause) ; toute autre valeur est « non servi », jamais « non ».
function etatServi(v, cause) {
  const M = PHRASES_DU_PROPRIETAIRE;
  if (v === true) return M.oui();
  if (v === false) return M.non();
  if (v === null) return M.non_etabli_cause({ cause: texteServi(cause) ? cause : M.cause_non_servie() });
  return M.non_servi();
}
const compteServi = v => (Number.isInteger(v) && v >= 0 ? String(v) : PHRASES_DU_PROPRIETAIRE.non_servi());
// Ce que le nom tient sans compte : `false` rien ; un objet, le détail (`vu_par_l_annuaire`, `lignes`) ; `null`, non établi.
function tenueServie(rep) {
  const M = PHRASES_DU_PROPRIETAIRE, t = rep.name_held_without_account;
  if (t === false) return M.rien();
  if (t === null) return M.non_etabli_cause({ cause: texteServi(rep.name_held_without_account_cause) ? rep.name_held_without_account_cause : M.cause_non_servie() });
  if (!t || typeof t !== 'object' || Array.isArray(t)) return M.non_servi();
  const vu = t.vu_par_l_annuaire === true ? M.oui() : t.vu_par_l_annuaire === false ? M.non() : M.non_servi();
  const l = t.lignes;
  const lignes = l && typeof l === 'object' && !Array.isArray(l)
    ? (Object.keys(l).length ? Object.keys(l).map(k => k + ' (' + compteServi(l[k]) + ')').join(', ') : M.aucune())
    : M.non_servi();
  return M.detail({ vu, lignes });
}
// Les lignes du bilan d'une réponse de succès, ou `null` quand sa forme n'est pas lisible (pas un objet, `changed` qui
// n'est pas un booléen) : elle n'est alors jamais peinte comme un succès.
function lignesDuBilanDuProprietaire(d, rep) {
  const M = PHRASES_DU_PROPRIETAIRE;
  if (!rep || typeof rep !== 'object' || Array.isArray(rep) || typeof rep.changed !== 'boolean') return null;
  const qui = typeof rep.owner === 'string' ? rep.owner : M.non_servi();
  if (rep.changed === false) return [M.inchange({ nom: d.name, qui })];
  const p = rep.previous_owner;
  const avant = typeof p === 'string' ? M.precedent({ qui: p })
    : p === null ? M.precedent_non_etabli({ cause: texteServi(rep.previous_owner_cause) ? rep.previous_owner_cause : M.cause_non_servie() })
    : M.precedent_non_etabli({ cause: M.non_servi() });
  const lignes = [
    M.change({ nom: d.name, avant, qui }),
    M.compte_connu({ etat: etatServi(rep.owner_known, rep.owner_known_cause) }),
    M.lecteurs({ p: compteServi(rep.private_panels), q: compteServi(rep.private_query_panels) }),
  ];
  if (texteServi(rep.consequence)) lignes.push(rep.consequence);
  lignes.push(M.tenu({ etat: tenueServie(rep) }));
  if (texteServi(rep.account_consequence)) lignes.push(rep.account_consequence);
  return lignes;
}
async function changerLeProprietaireDuTableau(d) {
  const M = PHRASES_DU_PROPRIETAIRE;
  const qui = proprietaireServi(d);
  const geste = M.titre({ nom: d.name });
  const consequence = M.consequence();
  const r = await confirmWithConsequence(geste, consequence, {
    message: qui === null ? M.actuel_non_etabli() : M.actuel({ qui }),
    okText: M.ok(),
    fields: [{ name: 'owner', label: M.champ(), value: '' }],
    validate: v => (typeof v.owner !== 'string' || v.owner === '' ? M.vide() : null),
  });
  if (!r || typeof r.owner !== 'string' || r.owner === '') return;
  const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
  const bilan = bilanDuProprietaire(); effacerLeBilanDuProprietaire(bilan);
  let rep;
  try { rep = await apiSend(`/dashboard/${d.id}/owner`, 'POST', { owner: r.owner }); } catch (e) { peindreLeRefusEtSesPieces(puits, e); return; }
  const refusEnDeuxCents = unRefusServiEnDeuxCents(rep);
  if (refusEnDeuxCents) { peindreLeRefusDUnGeste(puits, refusEnDeuxCents); return; }
  const lignes = lignesDuBilanDuProprietaire(d, rep);
  if (bilan) {
    bilan.className = lignes ? 'muted' : 'bad';
    bilan.dataset.bilanDuProprietaire = lignes ? (rep.changed ? 'change' : 'inchange') : 'forme_inconnue';
    bilan.replaceChildren(...(lignes || [M.forme_inconnue()]).map(t => Object.assign(document.createElement('div'), { textContent: t })));
    bilan.hidden = false;
  }
  await loadDashboards();
}

// ===================== #54 — INSTANTANÉ (snapshot partageable, lecture seule) =====================
const MOTS_DE_L_INSTANTANE_DE_DASHBOARD = {
  titre: { fr: 'Instantané : {nom}', en: 'Snapshot: {nom}' },
  sans_jeton: { fr: "Instantané NON CONFIRMÉ : la réponse ne porte pas son jeton, rien ici n'établit qu'il a été créé.", en: 'Snapshot NOT CONFIRMED: the answer does not carry its token, nothing here establishes that it was created.' },
  // `P10.29-r` — UN PANNEAU QUE LA CAPTURE N'A PAS RENDU. `capture_dashboard_data` (daemon/src/handlers/dash_ergonomics.rs)
  // range la cause sous `error` quand la requête d'un panneau ne compile pas ou ne s'exécute pas : l'instantané n'en porte
  // aucune donnée. MESURÉ AVANT CE LOT (témoin 121rr) : « erreur : » + la cause, collés, français sous `LANG='en'`.
  panneau_non_capture: { fr: "Panneau NON CAPTURÉ : sa requête n'a pas été servie quand l'instantané a été pris — l'instantané ne porte rien de ce panneau. Le démon en nomme la cause —", en: 'Panel NOT CAPTURED: its query was not served when the snapshot was taken — the snapshot carries nothing of this panel. The daemon names the cause —' },
};
// La face dans un nœud texte ENTIER, la cause servie dans un second ; la marque de POSE sert au harnais.
function noeudDUnPanneauNonCapture(cause) {
  const noeud = document.createElement('div'); noeud.className = 'muted';
  const dit = document.createElement('span'); dit.textContent = faceDansLaLangue(MOTS_DE_L_INSTANTANE_DE_DASHBOARD.panneau_non_capture);
  noeud.append(dit, document.createTextNode(' « ' + String(cause).trim() + ' »'));
  noeud.dataset.panneauNonCapture = '1';
  return noeud;
}
// Capture les données rendues du dashboard via le chemin GXQL MASQUÉ côté serveur (au rôle de l'appelant) ->
// jamais un champ hors de sa portée. Renvoie {id, token}. On affiche un aperçu (rendu par les MÊMES
// vizElement) + un lien de partage read-only copiable (l'API renvoie le JSON figé au token).
// `P10.29-f` — MESURÉ AVANT CE LOT (témoin 120f) : le refus de la création n'avait AUCUNE capture — la promesse rejetée
// partait sans être traitée, rien n'était dit —, et un deux cents `{error}` se disait « Instantané : <cause> » (ou
// « Instantané : échec »), français sous `LANG='en'`. Le refus passe par la forme partagée d'un geste, dans le puits
// des tableaux de bord ; un deux cents sans corps lisible aussi (`apiSend` le nomme).
async function captureSnapshot(d) {
  const from = currentFrom() || 0, to = currentTo();
  const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
  let j;
  try { j = await apiSend('/dashboard-snapshots', 'POST', { dashboard_id: d.id, from, to, name: d.name }); }
  catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
  // La cause servie en deux cents est lue ICI, par un test séparé de celui du jeton absent : un refus n'est jamais une absence.
  if (j && j.error != null) { peindreLeRefusDUnGeste(puits, unRefusServiEnDeuxCents(j)); return; }
  if (!j || !j.token) { toast(faceDansLaLangue(MOTS_DE_L_INSTANTANE_DE_DASHBOARD.sans_jeton), 'bad', 9000); return; }
  const url = location.origin + '/api/dashboard-snapshots/' + encodeURIComponent(j.token);
  const ov = document.createElement('div'); ov.className = 'modal-ov';
  const box = document.createElement('div'); box.className = 'modal snapview';
  const close = () => { ov.classList.add('out'); setTimeout(() => ov.remove(), 160); };
  const h = document.createElement('h3'); h.textContent = faceDansLaLangue(MOTS_DE_L_INSTANTANE_DE_DASHBOARD.titre, { nom: d.name });   // `P10.29-c`
  const meta = document.createElement('div'); meta.className = 'muted'; meta.style.cssText = 'font-size:12px;margin:4px 0 8px';
  meta.textContent = 'Lecture seule, figé maintenant (données déjà masquées à votre rôle). Lien partageable :';
  const linkRow = document.createElement('div'); linkRow.className = 'rf-row';
  const inp = document.createElement('input'); inp.value = url; inp.readOnly = true; inp.style.flex = '1';
  // P11.4-h : LE geste de copie partagé remplace celui qui était écrit ici — même retour d'écran partout,
  // et l'échec du presse-papier se DIT au lieu de laisser croire que la valeur y est.
  const copy = boutonDeCopie(url, { titre: 'Copier le lien de partage de cet instantané' });
  linkRow.append(inp, copy);
  const prev = document.createElement('div'); prev.className = 'snapprev';
  const act = document.createElement('div'); act.className = 'modal-act';
  const cl = document.createElement('button'); cl.type = 'button'; cl.className = 'm-cancel'; cl.textContent = 'Fermer'; cl.onclick = close;
  act.appendChild(cl);
  box.append(h, meta, linkRow, prev, act);
  ov.onclick = e => { if (e.target === ov) close(); };
  ov.appendChild(box); document.body.appendChild(ov);
  // aperçu : relit le snapshot par token (read-only) et rend chaque panneau avec les vizElement natifs.
  try {
    const snap = await api('/dashboard-snapshots/' + encodeURIComponent(j.token));
    const panels = (snap && snap.data && snap.data.panels) || [];
    prev.replaceChildren(...panels.map(p => {
      const card = document.createElement('div'); card.className = 'snapcard';
      const t = document.createElement('div'); t.className = 'snaptitle'; t.textContent = p.title || '';
      card.appendChild(t);
      if (p.error) { card.appendChild(noeudDUnPanneauNonCapture(p.error)); }   // `P10.29-r`
      // `P10.5-i` — L'INSTANTANÉ EST L'ARTEFACT QUI VOYAGE : partageable par jeton, relu des semaines
      // plus tard, hors de tout contexte de fenêtre. C'est le point de pose le plus nécessaire des quatre.
      else if (!p.rows || !p.rows.length) { card.appendChild(corpsSansLigne(p.stats, document.createTextNode('aucune donnée'))); }
      else card.appendChild(vizElement(p.viz || 'table', p.columns || [], p.rows || [], '', ''));
      poserLesAveuxDuPanneau(card, p.stats, null);
      return card;
    }));
  } catch (e) { prev.appendChild(Object.assign(document.createElement('div'), { className: 'muted', textContent: 'aperçu indisponible' })); }
}

// ===================== #54 — DIAPORAMA (playlist / NOC wall-board) =====================
// Fait défiler les dashboards de la vue courante (S.dashList) un à un, sur un intervalle. Prev/next manuels.
// Autonome (aucune config serveur requise) ; la table `playlist` reste dispo pour persister des rotations nommées.
const PLAY = { on: false, idx: 0, timer: null };
function playTiles() { return [...($('#dashview') ? $('#dashview').querySelectorAll('.dashtile') : [])]; }
function playShow(i) {
  const tiles = playTiles(); if (!tiles.length) { playStop(); return; }
  PLAY.idx = ((i % tiles.length) + tiles.length) % tiles.length;
  tiles.forEach((t, k) => { t.style.display = k === PLAY.idx ? '' : 'none'; });
  const tile = tiles[PLAY.idx]; if (tile && tile._panel) {} // (le lazy-load des panneaux se déclenche à l'affichage)
  const pos = $('#dash-playpos'); if (pos) pos.textContent = (PLAY.idx + 1) + '/' + tiles.length;
  tiles[PLAY.idx].scrollIntoView({ block: 'nearest' });
}
function playTick() {
  const step = () => { playShow(PLAY.idx + 1); schedule(); };
  const schedule = () => { const s = Math.max(3, Math.min(3600, Number(($('#dash-playint') && $('#dash-playint').value) || 30))); PLAY.timer = setTimeout(step, s * 1000); };
  clearTimeout(PLAY.timer); schedule();
}
function playStart() {
  if (!playTiles().length) { toast('Aucun dashboard à faire défiler dans cette vue.', 'bad'); return; }
  PLAY.on = true; PLAY.idx = 0;
  const bar = $('#dash-playbar'); if (bar) bar.hidden = false;
  const btn = $('#dash-play'); if (btn) btn.classList.add('on');
  playShow(0); playTick();
}
function playStop() {
  PLAY.on = false; clearTimeout(PLAY.timer); PLAY.timer = null;
  playTiles().forEach(t => { t.style.display = ''; });
  const bar = $('#dash-playbar'); if (bar) bar.hidden = true;
  const btn = $('#dash-play'); if (btn) btn.classList.remove('on');
}
// "Sauver comme panneau" depuis Explore : choisit le dashboard cible dans la vue courante
// P11.9-a : « Panneau » a quitté la barre de recherche — un panneau se crée depuis son tableau de bord,
// pré-rempli avec la requête courante (voir les deux « Ajouter un panneau »).

// --- vues (ensembles de dashboards) ---
// `P10.7-f` — LE DRAPEAU EST POSÉ PAR LA CHARGE ET LU PAR LE GESTE DE CRÉATION, câblé par `initDashboards`
// hors d'elle : la marque d'inertie se VOIT, seul le point de clic EMPÊCHE l'écriture.
let VUES_NON_LUES = false;
async function loadViews() {
  const sel = $('#view'); if (!sel) return;
  try {
    // `P10.7-f` — LA RÉPONSE ENTIÈRE EST TENUE, PAS SEULEMENT LES TROIS CLÉS ATTENDUES. Le démon sert, en
    // 200, `{me, role, views: [], error: <cause>}` quand la lecture des vues échoue
    // (`corps_de_liste_illisible`, daemon/src/handlers/dashboards.rs). La déconstruction `{views, role, me}`
    // jetait la cause servie à côté, `views || []` en refaisait une absence, et le sélecteur ne portait plus
    // que « — Sans filtre de vue — » : un regroupement d'équipe qui EXISTE se lit alors « il n'y en a
    // aucun », et « + Vue » invite à en créer un homonyme.
    const reponse = await api('/views');
    const { views, role, me } = reponse;
    const aveuPrecedent = sel.parentNode && sel.parentNode.querySelector('[data-vue-non-lue]');
    if (aveuPrecedent) aveuPrecedent.remove();
    S.viewList = views || [];
    if (role) { applyRoleClass(role); S.viewsRole = role; }
    if (me != null) S.viewsMe = me;   // #17 team — identité pour la garde de partage (bascule scope)
    const cur = sel.value;
    sel.replaceChildren();
    const all = document.createElement('option'); all.value = ''; all.textContent = '— Sans filtre de vue —'; sel.appendChild(all);
    // `P11.25-f` (console) — les tableaux qui ne sont rangés dans AUCUNE vue visible (ni « toutes les vues ») : `?view=none`.
    // Pas sur une liste de vues NON LUE : « sans vue » se juge contre les vues, et le sélecteur n'offre alors que l'option neutre.
    if (!reponse.error) { const sansVue = document.createElement('option'); sansVue.value = FILTRE_SANS_VUE; sansVue.textContent = '— Sans vue —'; sel.appendChild(sansVue); }
    // #17 team — le label distingue explicitement une vue PARTAGÉE (équipe) d'une vue privée -> l'équipe
    // voit d'un coup d'œil quels regroupements de dashboards sont communs.
    (views || []).forEach(v => { const o = document.createElement('option'); o.value = v.id; o.textContent = `${v.name}${v.visibility === 'shared' ? ' (équipe)' : ' (privé)'} (${v.dashboards})`; sel.appendChild(o); });
    if (cur) sel.value = cur;
    // L'aveu se peint À CÔTÉ du sélecteur — il n'y a pas de nœud texte dans un `<select>` qui se traduise —
    // et « + Vue » porte la marque accessible de l'inertie avec sa raison (grammaire de `P11.4-l`). Les trois
    // voisins (renommer, partager, supprimer) sont DÉJÀ inertes par `refleterLesDroitsDeLaVue`, qui n'a
    // aucune vue à trouver ; c'est le seul geste que rien ne retenait.
    const neuve = $('#view-new');
    if (reponse.error) {
      VUES_NON_LUES = true;
      const { aveu, dit } = boiteDAveu();
      dit.textContent = 'Vues NON LUES : le démon a refusé et en nomme la cause —';
      aveu.append(' « ' + String(reponse.error).trim() + ' »');
      aveu.dataset.vueNonLue = '1';   // marque de POSE, pas de style : aucune règle CSS ne la vise
      if (sel.parentNode) sel.parentNode.appendChild(aveu);
      if (neuve) { neuve.setAttribute('aria-disabled', 'true'); neuve.title = "Les vues n'ont PAS été lues : en créer une ici, c'est peut-être en créer une homonyme de celle que cette lecture n'a pas pu rendre, et le filtre ci-contre ne porte sur rien."; }
    } else {
      VUES_NON_LUES = false;
      // `P10.20-k` — LA LISTE DES VUES VIENT DE LA MÊME TABLE QUE LA VISIBILITÉ COURANTE. Qu'elle RENDE
      // est la preuve fraîche que la lecture qui avait manqué se fait de nouveau : le geste retenu se
      // rouvre. Sans cette levée, la marque d'inertie posée sur une panne RÉESSAYABLE serait un piège —
      // le démon dit « Réessayez » et la console interdirait d'essayer.
      if (VISIBILITE_DE_VUE_NON_LUE) { VISIBILITE_DE_VUE_NON_LUE = ''; peindreLAveuDeVisibiliteDeVue(); }
      if (neuve) { neuve.removeAttribute('aria-disabled'); neuve.title = 'Créer une vue : un regroupement indépendant et vide'; }
    }
  } catch (e) {}
  refleterLesDroitsDeLaVue();
}
// #17 team — SAVED-VIEW SHARING : bascule du scope d'une vue partagée<->privée. Backend prêt (view_update
// accepte {visibility} ; views_list renvoie owner/visibility/me/role). Garde MIROIR de view_update (admin,
// propriétaire, ou vue sans owner legacy) ; le daemon refait foi (défense en profondeur).
//
// `P11.20-o` — LE VU DE CETTE CLÉ EST RÉFUTÉ, ET LE DÉFAUT RÉEL EST AILLEURS (mesuré le 2026-09-03).
// La clé accusait le geste de partage d'être « offert là où les droits ne le permettent pas ». Il ne
// l'était pas : la garde miroir ci-dessous lui est ANTÉRIEURE, et le refus du démon est rendu au clic.
// LA DATATION DE LA CELLULE EST ELLE AUSSI TROP COURTE, mesurée : « antérieure de cinq jours » date le
// DÉPLACEMENT de ce bloc depuis `app.js` (2026-08-22) ; le prédicat, lui, vit sans interruption depuis la
// publication initiale (2026-07-25), soit trente-trois jours avant que le VU ne soit écrit. Ce qui était en défaut est la FORME du refus — le contrôle était CACHÉ (`hidden`), ce
// qui laisse l'exploitant sans explication et contredit la grammaire que ce dépôt a livrée ailleurs :
// un geste d'écriture refusé RESTE, inerte, AVEC sa raison (`core.js`, `P11.4-l`). La feuille de style
// avait déjà payé exactement cette erreur sur les boutons d'écriture, et elle est reproduite ici.
// POURQUOI `aria-disabled` ET NON `disabled` : le choix est celui de `P11.4-l`, et il est mesuré — un
// contrôle désactivé ne reçoit plus le survol, son infobulle ne s'afficherait jamais, et la raison
// serait écrite sans pouvoir être lue. L'inertie vient d'ailleurs : le gestionnaire du bouton DIT le
// refus au lieu de laisser un geste sans effet, ce qu'il faisait déjà.
// ET DEUX BOUTONS VOISINS N'AVAIENT NI GARDE NI RATTRAPAGE : renommer et supprimer une vue passent par
// `view_update` et `view_delete`, qui portent la MÊME clause d'appartenance que le partage — un lecteur
// non propriétaire recevait un 403 que personne ne lisait, l'envoi n'étant pas même entouré. Les trois
// contrôles miroitent donc le MÊME prédicat, écrit une fois, et chacun entoure son envoi.
// CE QUE CE MIROIR NE FAIT PAS : il n'AUTORISE rien. La garde qui lie est le démon ; celle-ci ne fait
// que dire, avant le geste, ce qu'il répondra — et le dire est tout ce qui manquait.
const REFUS_DE_VUE_MOTS = {
  aucune_vue: { fr: "Aucune vue choisie : ce geste porte sur UNE vue, et « — Sans filtre de vue — » n'en est pas une — choisissez-en une dans la liste.", en: 'No view selected: this gesture applies to ONE view, and “— No view filter —” is not one — pick one from the list.' },
  // `P11.25-f` (console) — « — Sans vue — » est un FILTRE (les tableaux rangés dans aucune vue), pas une vue : le refus nomme
  // le choix réellement fait, jamais l'autre option du sélecteur.
  sans_vue_choisie: { fr: "Aucune vue choisie : ce geste porte sur UNE vue, et « — Sans vue — » n'en est pas une (c'est le filtre des tableaux de bord rangés dans aucune vue) — choisissez-en une dans la liste.", en: 'No view selected: this gesture applies to ONE view, and “— No view —” is not one (it filters the dashboards filed in no view) — pick one from the list.' },
  pas_proprietaire: { fr: "Vue d'un autre : seuls son propriétaire et un administrateur peuvent la partager, la renommer ou la supprimer (le serveur le refuse aussi).", en: 'Someone else’s view: only its owner and an administrator may share, rename or delete it (the server refuses it too).' },
};
const motDuRefusDeVue = (cause) => (LANG === 'en' ? REFUS_DE_VUE_MOTS[cause].en : REFUS_DE_VUE_MOTS[cause].fr);
// `P10.20-k` — LA CAUSE SERVIE PAR LE DERNIER `view_update` QUI N'A PAS PU LIRE LA VISIBILITÉ COURANTE,
// ou '' quand la dernière écriture a eu lieu. Elle est portée ici, hors des fabriques de rendu, parce
// qu'elle survit au repeint du bandeau : `refleterLesDroitsDeLaVue` est rappelé à chaque changement de
// sélection, et un aveu qu'il effacerait serait un aveu qu'on ne lit jamais.
// ELLE RETIENT DEUX GESTES, PAS TROIS. Partager et renommer passent tous deux par `view_update`, donc par
// la lecture qui a échoué ; SUPPRIMER passe par `view_delete`, un autre handler, qui ne la fait pas —
// l'inerter serait refuser au nom d'une panne qui ne le concerne pas.
let VISIBILITE_DE_VUE_NON_LUE = '';
const GESTES_DE_VUE_QUI_LISENT_LA_VISIBILITE = new Set(['partage', 'renommage']);
// LE REFUS DU SERVEUR, RENDU AU LIEU D'ÊTRE AVALÉ — le geste est nommé ici, la cause vient du démon telle
// qu'il l'a écrite. Le bouton de partage entourait déjà son envoi ; ses deux voisins ne le faisaient pas.
const GESTE_DE_VUE_MOTS = {
  suppression: { fr: 'Suppression de la vue refusée par le serveur', en: 'View deletion refused by the server' },
  renommage: { fr: 'Renommage de la vue refusé par le serveur', en: 'View rename refused by the server' },
};
// `P10.20-k` — LA PHRASE DU DÉMON, PAS SON ENVELOPPE. `e.message` vaut « <code> <corps> » : depuis que
// les refus portent leur phrase dans un corps JSON, ce libellé rendait de la syntaxe à l'écran.
// `P10.23-q` — « … refusée par le serveur » n'entoure plus une réponse qui ne vient pas de lui : sa propre phrase.
const motDuRefusServeurDeVue = (geste, e) => phraseDUneReponseQuiNeVientPasDuDemon(e) || ((LANG === 'en' ? GESTE_DE_VUE_MOTS[geste].en : GESTE_DE_VUE_MOTS[geste].fr) + ' (' + phraseDuRefusDuDemon(e) + ')');
function viewCanShare(v) { return !!v && (S.viewsRole === 'admin' || !v.owner || v.owner === S.viewsMe); }
// La raison de refuser CETTE vue, ou '' si rien ne la refuse. UN SEUL LECTEUR pour les trois contrôles :
// deux formulations du même refus divergeraient, et le démon n'en porte qu'une.
// `P10.20-k` — LA LECTURE QUI N'A PAS EU LIEU PASSE AVANT LE DROIT. Un compte peut être propriétaire de
// la vue ET recevoir ce 503 : le refus qui s'applique est celui que le démon vient d'écrire, pas celui
// qu'on aurait deviné. La phrase du démon est collée à la nôtre — l'infobulle est le seul endroit où ce
// contrôle peut la porter, un bouton d'icône n'ayant pas de nœud texte.
function motDuRefusDeLaVue(v, geste) {
  if (VISIBILITE_DE_VUE_NON_LUE && GESTES_DE_VUE_QUI_LISENT_LA_VISIBILITE.has(geste || 'partage')) {
    return motDuRefusDEcriture('partage_non_juge') + ' « ' + VISIBILITE_DE_VUE_NON_LUE + ' »';
  }
  if (!v) return motDuRefusDeVue(filtreDeVueChoisi() === FILTRE_SANS_VUE ? 'sans_vue_choisie' : 'aucune_vue');
  if (!viewCanShare(v)) return motDuRefusDeVue('pas_proprietaire');
  return '';
}
// L'AVEU DE LA VUE, PEINT À CÔTÉ DU SÉLECTEUR — au même endroit que celui de `loadViews`, parce qu'il
// parle du même objet et qu'un lecteur ne doit pas avoir deux endroits à surveiller. Posé sur un refus,
// retiré dès qu'une écriture passe : il ne survit jamais à la panne qu'il décrit.
function peindreLAveuDeVisibiliteDeVue() {
  const sel = $('#view'); if (!sel || !sel.parentNode) return;
  const ancien = sel.parentNode.querySelector('[data-visibilite-de-vue-non-lue]');
  if (ancien) ancien.remove();
  if (!VISIBILITE_DE_VUE_NON_LUE) return;
  const { aveu, dit } = boiteDAveu();
  dit.textContent = motDuRefusDEcriture('visibilite_de_vue');
  aveu.append(' « ' + VISIBILITE_DE_VUE_NON_LUE + ' »');
  aveu.dataset.visibiliteDeVueNonLue = '1';   // marque de POSE, pas de style : aucune règle CSS ne la vise
  sel.parentNode.appendChild(aveu);
}
// Le geste est-il retenu par une LECTURE manquante — et non par un droit ? Les deux se rendent pareil à
// l'écran (inerte, avec sa raison) et ne se traitent pas pareil au clic : un droit manquant ne se
// réessaie pas, une lecture manquante ne fait que ça.
function refusDeVueRetenuParUneLectureManquante(geste) {
  return !!VISIBILITE_DE_VUE_NON_LUE && GESTES_DE_VUE_QUI_LISENT_LA_VISIBILITE.has(geste);
}
// L'ISSUE D'UN `view_update` : la cause est retenue quand la visibilité n'a pas été lue, effacée quand
// l'écriture a eu lieu. Un refus d'une AUTRE nature (droit manquant, vue absente) ne touche pas cette
// mémoire — il ne dit rien de la lecture.
function noterLIssueDUnViewUpdate(e) {
  if (e === null) { VISIBILITE_DE_VUE_NON_LUE = ''; }
  else if (visibiliteCouranteNonLue(e)) { VISIBILITE_DE_VUE_NON_LUE = phraseDuRefusDuDemon(e); }
  peindreLAveuDeVisibiliteDeVue();
  refleterLesDroitsDeLaVue();
}
// Pose le refus SUR le contrôle (grammaire de `P11.4-l`) : il reste VISIBLE, il porte la marque
// accessible, et son infobulle DIT pourquoi. Idempotent. Rend true si un refus a été posé.
function rendreInerteAvecSonMotif(btn, motif, survolPermis) {
  if (!btn) return false;
  btn.hidden = false;
  if (motif) { btn.setAttribute('aria-disabled', 'true'); btn.title = motif; return true; }
  btn.removeAttribute('aria-disabled');
  if (survolPermis) btn.title = survolPermis;
  return false;
}
function updateViewShareBtn() {
  const btn = $('#view-share'), sel = $('#view'); if (!btn || !sel) return;
  const v = S.viewList.find(x => String(x.id) === String(sel.value));
  btn.innerHTML = ic('users');
  const motif = motDuRefusDeLaVue(v, 'partage');
  if (rendreInerteAvecSonMotif(btn, motif)) { btn.classList.remove('on'); btn.removeAttribute('aria-pressed'); return; }
  const shared = v.visibility === 'shared';
  btn.classList.toggle('on', shared);
  btn.setAttribute('aria-pressed', shared ? 'true' : 'false');
  // `P10.29-c` — les deux infobulles du partage d'une vue, dans les deux langues (témoin 120c).
  const owner = v.owner ? faceDansLaLangue({ fr: ' (propriétaire : {qui})', en: ' (owner: {qui})' }, { qui: v.owner }) : '';
  btn.title = shared ? faceDansLaLangue({ fr: "Vue partagée avec l'équipe{proprietaire} — cliquer pour la rendre privée", en: 'View shared with the team{proprietaire} — click to make it private' }, { proprietaire: owner })
                     : faceDansLaLangue({ fr: "Vue privée{proprietaire} — cliquer pour la partager avec l'équipe", en: 'Private view{proprietaire} — click to share it with the team' }, { proprietaire: owner });
}
// LES DEUX VOISINS, PAR LE MÊME PRÉDICAT ET LA MÊME GRAMMAIRE. Leur survol PERMIS est celui que la page
// leur a écrit : le reposer ici efface la raison du refus quand elle cesse de s'appliquer, sans quoi une
// vue redevenue accessible garderait le motif d'une autre.
// `P10.20-k` — CHAQUE VOISIN DIT PAR QUEL HANDLER IL PASSE : le renommage par `view_update` (donc par la
// lecture de visibilité qui peut manquer), la suppression par `view_delete` (qui ne la fait pas).
const SURVOL_PERMIS_DE_VUE = {
  'view-rename': { geste: 'renommage', fr: 'Renommer la vue', en: 'Rename the view' },
  'view-del': { geste: 'suppression', fr: 'Supprimer la vue (les dashboards sont conservés)', en: 'Delete the view (its dashboards are kept)' },
};
function refleterLesDroitsDeLaVue() {
  updateViewShareBtn();
  const sel = $('#view'); if (!sel) return;
  const v = S.viewList.find(x => String(x.id) === String(sel.value));
  Object.keys(SURVOL_PERMIS_DE_VUE).forEach(id => {
    const permis = SURVOL_PERMIS_DE_VUE[id];
    rendreInerteAvecSonMotif($('#' + id), motDuRefusDeLaVue(v, permis.geste), LANG === 'en' ? permis.en : permis.fr);
  });
}

// `P11.25-f` (console) — CRÉER UNE VUE SOUS UN NOM DÉJÀ PRIS COMPLÈTE L'EXISTANTE. Le doublon se juge au démon (409
// `VUE DÉJÀ EXISTANTE` + `view_id`, sous son verrou d'écriture) et plus dans la console, dont la liste peut être
// périmée : le refus est peint, puis la console propose les tableaux de bord qui MANQUENT à la vue existante et les y
// rattache par `POST /api/views/{id}/dashboards` (tout ou rien par demande, en tranches sous la borne du démon), en disant `added` et `already_present`.
async function creerUneVue() {
  // La MÊME phrase qu'au survol, jamais deux formulations du même refus.
  if (VUES_NON_LUES) { toast("Les vues n'ont PAS été lues : en créer une ici, c'est peut-être en créer une homonyme de celle que cette lecture n'a pas pu rendre, et le filtre ci-contre ne porte sur rien.", 'bad', 9000); return; }
  const r = await modal({
    title: 'Nouvelle vue', okText: 'Créer', fields: [
      { name: 'name', label: 'Nom', required: true, placeholder: 'ex: Production' },
      { name: 'visibility', label: 'Visibilité', type: 'select', value: 'private', options: [{ value: 'private', label: 'Privé (vous + admin)' }, { value: 'shared', label: 'Partagé (groupe)' }] },
    ],
  });
  if (!r) return;
  // `P10.23-t` — la création d'une vue n'avait AUCUNE capture (promesse rejetée non traitée, rien de dit) ; un corps de succès
  // vide (`apiSend` rend `null`) faisait jeter `cr.id`. La forme partagée, dans le puits des tableaux de bord.
  const puits = puitsDesTableauxDeBord(); effacerLeRefusDUnGeste(puits);
  let cr;
  try { cr = await apiSend('/views', 'POST', { name: r.name.trim(), visibility: r.visibility }); }
  catch (e) {
    peindreLeRefusEtSesPieces(puits, e);
    const existante = vueExistanteServie(e);
    if (existante !== null) await completerLaVueExistante(existante, puits);
    return;
  }
  await loadViews(); if (cr && cr.id) $('#view').value = cr.id; loadDashboards(); toast('Vue créée', 'ok');
}
// L'identifiant de la vue existante qu'un 409 sert (`view_id`), ou null.
function vueExistanteServie(e) {
  const o = e && e.statutDuRefus === 409 ? e.objetDuRefus : null;
  return o && Number.isInteger(o.view_id) ? o.view_id : null;
}
function nomDeLaVue(id) { const v = (S.viewList || []).find(x => String(x.id) === String(id)); return v ? v.name : ''; }
// `P11.25-f` (console) — LA COMPLÉTION PART PAR TRANCHES SOUS LA BORNE DU DÉMON. `POST /api/views/{id}/dashboards`
// refuse une demande de plus de `LIMITE_DE_PAGE_DES_TABLEAUX_DE_BORD` identifiants (`cause_trop_de_rattachements`,
// daemon/src/handlers/dashboards.rs : « envoyez la suite dans une autre demande ») ; le harnais confronte cette borne au
// source. Chaque demande est tout ou rien côté démon : les tranches partent l'une après l'autre, la première refusée
// arrête la suite, et ce que les précédentes ont rattaché est dit avec ce qui ne l'est pas. Jusqu'à la borne, une seule
// demande, au corps d'avant.
const RATTACHEMENTS_PAR_DEMANDE = 100;
function tranchesDeRattachements(ids) {
  const tranches = [];
  for (let i = 0; i < ids.length; i += RATTACHEMENTS_PAR_DEMANDE) tranches.push(ids.slice(i, i + RATTACHEMENTS_PAR_DEMANDE));
  return tranches;
}
// Propose les tableaux de bord qui manquent à la vue `viewId` (lus ENTIERS : `GET /api/dashboards` sans borne), puis
// les y rattache. Une liste non lue ne se lit pas « rien ne manque » : elle se dit.
async function completerLaVueExistante(viewId, puits) {
  await loadViews();
  const nom = nomDeLaVue(viewId) || ('#' + viewId);
  let tous = [], nonLue = '';
  try { const rep = await api('/dashboards'); tous = rep.dashboards || []; nonLue = rep.error ? String(rep.error).trim() : ''; } catch (e) { nonLue = phraseDUneReponseQuiNeVientPasDuDemon(e) || phraseDuRefusDuDemon(e); }
  if (nonLue) {
    toast(faceDansLaLangue({ fr: 'La vue « {vue} » existe déjà, mais les tableaux de bord NE SONT PAS LUS : rien ne peut être proposé pour la compléter — « {cause} »', en: 'The view “{vue}” already exists, but the dashboards are NOT READ: nothing can be offered to complete it — “{cause}”' }, { vue: nom, cause: nonLue }), 'bad', 9000);
    return;
  }
  const manquants = tous.filter(d => d.editable !== false && d.all_views !== true && !dejaRangeDansLaVue(d, viewId));
  if (!manquants.length) {
    toast(faceDansLaLangue({ fr: 'La vue « {vue} » existe déjà et porte déjà tous les tableaux de bord que vous pouvez y ranger.', en: 'The view “{vue}” already exists and already carries every dashboard you can file in it.' }, { vue: nom }), 'ok', 9000);
    return;
  }
  const r = await modal({
    title: faceDansLaLangue({ fr: 'Compléter la vue existante « {vue} »', en: 'Complete the existing view “{vue}”' }, { vue: nom }),
    message: faceDansLaLangue({ fr: 'Une vue de ce nom existe déjà : rien n\'a été créé. Cochez les tableaux de bord à y ajouter — seuls ceux qui y manquent sont proposés.', en: 'A view with that name already exists: nothing was created. Tick the dashboards to add to it — only the missing ones are offered.' }),
    okText: faceDansLaLangue({ fr: 'Compléter', en: 'Complete' }),
    fields: manquants.map(d => ({ name: 'tdb-' + d.id, label: d.name, type: 'checkbox', value: false })),
  });
  if (!r) return;
  const choisis = manquants.filter(d => r['tdb-' + d.id] === true).map(d => d.id);
  if (!choisis.length) return;
  const tranches = tranchesDeRattachements(choisis);
  const ajoutes = [], deja = [];
  let detailsServis = true;
  for (let k = 0; k < tranches.length; k++) {
    let rep;
    try { rep = await apiSend('/views/' + viewId + '/dashboards', 'POST', { dashboard_ids: tranches[k] }); }
    catch (e) {
      peindreLeRefusEtSesPieces(puits, e);
      if (k === 0) return;   // rien n'a été rattaché par ce geste
      const nonRattaches = tranches.slice(k).reduce((n, t) => n + t.length, 0);
      const bilan = phraseDuResultatDesRattachements(detailsServis ? { added: ajoutes, already_present: deja } : null, tous);
      if (puits) puits.append(document.createTextNode(' ' + faceDansLaLangue({
        fr: 'Complétion INTERROMPUE à la demande {k} sur {n} : les précédentes ont été acceptées — {bilan} Les {r} tableau(x) de bord de cette demande et des suivantes ne sont PAS rattachés.',
        en: 'Completion INTERRUPTED at request {k} of {n}: the earlier ones were accepted — {bilan} The {r} dashboard(s) of this request and the following ones are NOT attached.',
      }, { k: k + 1, n: tranches.length, bilan, r: nonRattaches })));
      await loadViews(); loadDashboards();   // les demandes acceptées ont écrit : l'écran se relit
      return;
    }
    if (rep && Array.isArray(rep.added) && Array.isArray(rep.already_present)) { ajoutes.push(...rep.added); deja.push(...rep.already_present); }
    else detailsServis = false;
  }
  const rep = detailsServis ? { added: ajoutes, already_present: deja } : null;
  effacerLeRefusDUnGeste(puits);
  const sel = $('#view'); if (sel) sel.value = String(viewId);
  await loadViews(); if (sel) sel.value = String(viewId);
  loadDashboards();
  toast(phraseDuResultatDesRattachements(rep, tous), 'ok', 9000);
}
// Le renommage d'une vue. `P11.25-f` (console) : un nom déjà pris est jugé par le démon (409 + `view_id`), et l'avis
// NOMME la vue existante au lieu de dire seulement le refus.
async function renommerLaVue() {
  const sel = $('#view'); const id = sel && sel.value;
  const v = S.viewList.find(x => String(x.id) === String(id));
  // `P11.20-o` — `view_update` sert le renommage ET le partage, et porte pour les deux la MÊME clause
  // d'appartenance. Ce bouton ne miroitait que l'absence de choix, jamais le droit.
  const motif = motDuRefusDeLaVue(v, 'renommage');
  if (motif) { toast(motif, 'bad', 9000); if (refusDeVueRetenuParUneLectureManquante('renommage')) loadViews(); return; }
  const r = await modal({ title: 'Renommer la vue', okText: 'Enregistrer', fields: [{ name: 'name', label: 'Nom', required: true, value: v ? v.name : '' }] });
  if (!r) return;
  // `P10.20-k` — MÊME HANDLER, MÊME LECTURE, MÊME MÉMOIRE : `view_update` lit la visibilité courante
  // AVANT de juger quoi que ce soit, y compris un simple renommage. La phrase du démon est rendue
  // entière (elle partait derrière `e.message`, donc en JSON brut quand le corps est moulé par
  // `err_json`), et la cause est retenue pour retirer le geste.
  try { await apiSend('/views/' + id, 'POST', { name: r.name.trim() }); }
  catch (e) {
    noterLIssueDUnViewUpdate(e);
    const existante = vueExistanteServie(e);
    const laquelle = existante === null ? '' : ' ' + faceDansLaLangue({ fr: 'Vue existante : « {vue} » (#{id}).', en: 'Existing view: “{vue}” (#{id}).' }, { vue: nomDeLaVue(existante) || r.name.trim(), id: existante });
    toast(motDuRefusServeurDeVue('renommage', e) + laquelle, 'bad', 9000); return;
  }
  noterLIssueDUnViewUpdate(null);
  await loadViews(); $('#view').value = id; toast('Vue renommée', 'ok');
}

function initDashboards() {
  if ($('#dash-new')) $('#dash-new').addEventListener('click', addDashboardFlow);
  if ($('#dash-refresh')) $('#dash-refresh').addEventListener('click', refreshDashboards);
  if ($('#dash-stop')) $('#dash-stop').addEventListener('click', stopDashboards);
  if ($('#dash-edit')) $('#dash-edit').addEventListener('click', () => {
    S.editing = !S.editing;
    const v = $('#dashview'); if (v) v.classList.toggle('editing', S.editing);
    $('#dash-edit').classList.toggle('on', S.editing);
  });
  if ($('#dash-play')) $('#dash-play').addEventListener('click', () => { PLAY.on ? playStop() : playStart(); });
  if ($('#dash-playstop')) $('#dash-playstop').addEventListener('click', playStop);
  if ($('#dash-prev')) $('#dash-prev').addEventListener('click', () => { if (PLAY.on) { playShow(PLAY.idx - 1); playTick(); } });
  if ($('#dash-next')) $('#dash-next').addEventListener('click', () => { if (PLAY.on) { playShow(PLAY.idx + 1); playTick(); } });
  if ($('#dash-playint')) $('#dash-playint').addEventListener('change', () => { if (PLAY.on) playTick(); });
  if ($('#view')) { $('#view').addEventListener('change', loadDashboards); $('#view').addEventListener('change', refleterLesDroitsDeLaVue); }
  if ($('#view-share')) $('#view-share').addEventListener('click', async () => {
    const sel = $('#view'); const id = sel && sel.value;
    const v = S.viewList.find(x => String(x.id) === String(id));
    // `P11.20-o` — LE CLIC DIT EXACTEMENT CE QUE LE SURVOL ANNONÇAIT : une seule écriture des deux
    // refus, pour qu'ils ne puissent pas diverger. Le rendu du refus, lui, existait déjà.
    const motif = motDuRefusDeLaVue(v, 'partage');
    // `P10.20-k` — LE CLIC RETENU PAR UNE LECTURE MANQUANTE DIT LE REFUS **ET** REDEMANDE LA LECTURE :
    // c'est la seule sortie qu'un exploitant ait, et elle est celle que le démon prescrit (« Réessayez »).
    if (motif) { toast(motif, 'bad', 9000); if (refusDeVueRetenuParUneLectureManquante('partage')) loadViews(); return; }
    const next = v.visibility === 'shared' ? 'private' : 'shared';
    // `P11.13-b` — CE GESTE CHANGE QUI PEUT LIRE, ET IL PARTAIT SANS RIEN DEMANDER. Un clic sur une
    // icône basculait une vue privée en vue d'équipe (et l'inverse) : aucune conséquence n'était
    // montrée avant l'écriture, alors que le voisin destructif du même bandeau, lui, confirmait.
    // MESURÉ le 2026-08-26 : `check_sensitive_routes_are_confirmed.py` déclarait pourtant cet appel
    // « confirmé » — non par une confirmation à lui, mais parce que son ancêtre `initDashboards`
    // CONTIENT le `confirmModal(` du bouton « supprimer la vue », dont la fonction ne contient pas cet
    // appel. Une confirmation de VOISIN. La garde regarde plus large qu'elle ne le peut ; ce qui se
    // corrige ici est le CÔTÉ CONSOLE, celui qui manquait pour de bon.
    // LA CONSÉQUENCE EST NOMMÉE, ET ELLE EST LUE DANS LE DÉMON, pas devinée (2026-08-26) : `views_list`
    // sert une vue à tous dès qu'elle est `shared`, tandis que `dash_list` filtre chaque tableau de bord
    // sur SA PROPRE visibilité. Partager la vue ne partage donc pas les tableaux de bord privés qu'elle
    // porte, et la phrase le dit plutôt que de promettre plus que ce qui se produit.
    const versPartage = next === 'shared';
    const geste = LANG === 'en'
      ? (versPartage ? 'Share this view with the team?' : 'Make this view private?')
      : (versPartage ? 'Partager cette vue avec l’équipe ?' : 'Rendre cette vue privée ?');
    const consequence = LANG === 'en'
      ? (versPartage
        ? 'The view “' + v.name + '” will show up in everyone’s list, and the SHARED dashboards it carries become reachable from it. Private dashboards stay private.'
        : 'The view “' + v.name + '” disappears from everyone else’s list — only you and an administrator keep it. The dashboards it carries do not change visibility.')
      : (versPartage
        ? 'La vue « ' + v.name + ' » apparaîtra dans la liste de tout le monde, et les tableaux de bord PARTAGÉS qu’elle porte se lisent alors depuis elle. Les tableaux de bord privés restent privés.'
        : 'La vue « ' + v.name + ' » disparaît de la liste des autres — seuls vous et un administrateur la gardez. Les tableaux de bord qu’elle porte ne changent pas de visibilité.');
    if (!await confirmWithConsequence(geste, consequence)) return;
    // `P10.20-k` — LE 503 QUI NOMME SA CAUSE EST LU, PEINT, ET IL RETIENT LE GESTE. Cet avis rendait
    // `e.message` — « 503 {"error": …} », de la syntaxe —, et le bouton restait offert comme si rien
    // n'avait été refusé : le clic suivant repartait vers la même lecture manquante. La cause du démon
    // est retenue, l'aveu est peint à côté du sélecteur, et partager comme renommer deviennent inertes
    // AVEC leur raison jusqu'à ce qu'une écriture passe.
    try { await apiSend('/views/' + id, 'POST', { visibility: next }); }
    // `P10.30-m` — MESURÉ AVANT CE LOT (témoin 122 m) : TOUT refus nommé se disait « Visibilité courante de la vue NON LUE » —
    // un 403 de droit ou un 404 aussi. La face de la visibilité non lue est réservée à sa cause (`visibiliteCouranteNonLue`).
    catch (e) { noterLIssueDUnViewUpdate(e); toast(phraseDuRefusDuPartageDeVue(e), 'bad', 9000); return; }
    noterLIssueDUnViewUpdate(null);
    await loadViews(); sel.value = id; refleterLesDroitsDeLaVue();
    toast(next === 'shared' ? 'Vue partagée avec l\'équipe' : 'Vue rendue privée', 'ok');
  });
  if ($('#view-new')) $('#view-new').addEventListener('click', creerUneVue);
  if ($('#view-del')) $('#view-del').addEventListener('click', async () => {
    const sel = $('#view');
    // `P11.20-o` — MÊME PRÉDICAT, MÊME PHRASE que le partage : `view_delete` porte la MÊME clause
    // d'appartenance que `view_update`, et ce bouton n'en miroitait aucune.
    const motif = motDuRefusDeLaVue(S.viewList.find(x => String(x.id) === String(sel && sel.value)), 'suppression');
    if (motif) { toast(motif, 'bad', 6000); return; }
    if (!await confirmModal('Supprimer cette vue ? Les dashboards sont conservés (détachés de la vue).', { danger: true })) return;
    // ... ET L'ENVOI EST ENTOURÉ : un refus du démon partait dans un rejet que personne ne traitait, si
    // bien que la vue restait à l'écran sans un mot — le défaut même que ce dépôt refuse ailleurs.
    try { await apiSend('/views/' + sel.value, 'DELETE'); }
    catch (e) { toast(motDuRefusServeurDeVue('suppression', e), 'bad', 6000); return; }
    sel.value = ''; await loadViews(); loadDashboards();
  });
  if ($('#view-rename')) {
    $('#view-rename').innerHTML = ic('pencil');
    $('#view-rename').addEventListener('click', renommerLaVue);
  }
  loadViews();
  loadDashboards();
}

// `corpsSansLigne` est exporté POUR LE HARNAIS, comme `renderDashboard` : la règle qu'il porte — un corps
// sans ligne n'établit une absence que si le lecteur sait jusqu'où le panneau a regardé — se prouve en
// l'EXÉCUTANT, pas en relisant le module.
// `loadPanelsInto` et `loadViews` sont exposées pour le harnais ESM (témoin 95) : l'aveu des panneaux et
// celui des vues ne se prouvent qu'en les RENDANT. Aucun usage applicatif hors de ce module.
// `P10.20-k` — `visibiliteCouranteNonLue` est exposée pour le témoin 100 : le discriminant qui sépare la
// visibilité NON LUE des phrases voisines du démon (« définition de bibliothèque NON LUE », le refus de
// partage de `P11.20-m`) doit être CONFRONTÉ aux littéraux de l'arbre du démon, dans les deux sens. Le
// relire dans le texte du module prouverait qu'il est écrit, pas qu'il discrimine. Aucun usage applicatif
// hors de ce module.
// `P10.23-q` — les phrases et l'aveu d'un refus d'écriture et d'un geste de vue, joués par le témoin 121 hors du démon.
export { aveuDeRefusDEcriture, phraseDuRefusDEcriture, phraseDuRefusDuPartageDeVue, motDuRefusServeurDeVue, avouerLeRefusDuTableauDeBord };
export { prochaineRelanceDeLaChauffe, noeudDeLaChauffeSansFin };   // `P10.32-m` : jugés par le témoin 146
export { noeudDuRafraichissementEnEchec };   // `P10.32-o` : jugé par les témoins 159 et 160
export { addDashboardFlow, corpsSansLigne, initDashboards, loadDashboard, loadDashboards, loadPanelsInto, loadViews, refreshPanels, renderDashboard, visibiliteCouranteNonLue };
export { creerUneVue, renommerLaVue, retirerLeTableauDeLaVue, phraseDesVuesDuTableau };   // `P11.25-f` (console) : jouées par les témoins 177 à 182
export { changerLeProprietaireDuTableau, phraseDuProprietaireDuTableau };   // `P11.25-f` (console) : jouées par les témoins 186 à 188
