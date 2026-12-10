// detection_admin.js — administration de la detection : couverture ATT&CK + regles / canaux /
// parsers / actions / mode global / playbooks (CRUD UI). Contient les cablages DOM + charges initiales.
// Extrait d'app.js (decoupe par concern — meme patron que freshness.js).
// PURE MOVE : corps de fonctions IDENTIQUES au monolithe, seuls les import/export sont ajoutes.
// Le cycle app<->module est benin : les fonctions importees d'app.js ne sont appelees qu'a
// l'EXECUTION (handlers/async apres await), jamais a l'evaluation du module.
import { $, LANG, esc, sev, fmtTs, ic, muted, api, apiSend, unDeuxCentsSansCorpsLisible, confirmModal, toast, pagedList, managedBadge, gateDeleteBtn, contentSubmit, contentDelete, fetchInto, formMsg, phraseDuRefusDuDemon, aveuDeLaCreationDeRiposte, aveuDeLaTraceManquante, causeDeLaTraceManquante, cleDeLIdentifiantDeRiposte, motDeLaRiposteSansIdentifiant, socIsAdmin, lsSet, collapsibleGroup, disclosure, effacerLeRefusDUnGeste, peindreLeRefusDUnGeste, puitsDuRefusDUnGeste, unRefusServiEnDeuxCents, peindreLeRefusDUnEssai, effacerLeRefusDUnEssai, faceDansLaLangue, cadreDUneReponseQuiNeVientPasDuDemon, unEssaiSansResultat,
  avecLeSecretDesGestes, natureDuRefusDuSecretDesGestes, motDuRefusDuSecretDesGestes, leRefusEstCeluiDuRole, aveuDUneTraceManquante, noeudDuRefusDUneLecture, confirmWithConsequence } from './core.js';
import { libelleDeTechnique, nomDeTechnique } from './catalogue_attack.js'; // `P11.6-c` : nom dérivé du catalogue servi, ou motif de son absence
import { S, lireLeStockageDuSite, ecrireDansLeStockageDuSite, ecrireSansDireLeRefus, RAISONS_DE_SILENCE } from './state.js';
import { initSigmaImport } from './sigmaimport.js';
import { loadAttackMatrix, poserLesPortesDeTechnique } from './attack.js';
import { setAlertMitreFilter } from './alerts.js';
// P11.2-a/b + P11.1-e : ligne, interrupteur et destination PARTAGÉS (règles, playbooks, runbooks, détection avancée).
import { producerRow, rowButton, enabledSwitch, announceCreated, takePendingNote, detectionDestination, destinationNote, DESTINATIONS, suiteDUnProducteurCree } from './producer_ui.js';
// P11.12-a : LE champ de recherche partagé des listes (voir `recherche_de_liste.js` pour la mesure
// des trois filtres existants et la raison pour laquelle aucun n'était reprenable).
import { champDeRecherche, filtrerParRecherche, resumeDeRecherche, texteCherchable } from './recherche_de_liste.js';

// PURPLE — panneau couverture ATT&CK (onglet Détection) : agrège alert.mitre par technique via
// /api/coverage/detections (count + 1re détection), trié count DESC. Chaque chip pivote vers les
// alertes filtrées par cette technique (setAlertMitreFilter). Lecture seule, idempotent.
// `P11.21-j` — LA LIGNE D'UNE TECHNIQUE, DANS LA LANGUE DE L'ÉCRAN. Chacun de ses mots est COMPOSÉ (un nombre, une
// date ou un identifiant s'y colle) : le lexique, qui ne traduit qu'un nœud ENTIER, ne pouvait pas les rattraper, et
// la ligne restait française sous l'instance anglaise. Les faces sont rangées ici côte à côte ; le français est celui
// d'avant, à l'octet.
const MOTS_DE_LA_LIGNE_DE_COUVERTURE = {
  voir: { fr: 'Voir les alertes {tid}', en: 'Show the alerts of {tid}' },
  premiere: { fr: '1re détection {date}', en: 'first detection {date}' },
  compte: { fr: '{n} détection(s)', en: '{n} detection(s)' },
  depuis: { fr: '· depuis {date}', en: '· since {date}' },
};
async function renderCoverage() {
  const b = $('#cov-body'); if (!b) return;
  // `P10.7-d` — LA RÉPONSE N'EST PLUS DÉCONSTRUITE, PARCE QUE LA DÉCONSTRUCTION JETAIT L'AVEU.
  //
  // CE QUE LA MESURE DU 2026-08-29 A MONTRÉ, EN EXERÇANT `renderCoverage` SUR LE CORPS EXACT DU DÉMON.
  // `daemon/src/handlers/alerts.rs` rend, portillon de concurrence CLOS,
  // `portillon::corps_de_refus(json!({ "detections": [] }))` — soit `{detections: [], error: <la cause>}`,
  // en 200 : `api()` ne jette que sur `!r.ok`, sur un corps vide ou non-JSON, donc pas ici.
  // `({ detections } = await api(…))` ne retenait QUE la clé nommée : `error` arrivait et repartait dans la
  // même expression, sans qu'aucun nom ne le porte. La vue sortait alors « aucune technique détectée ».
  //
  // POURQUOI CELLE-CI EST UNE DES PIRES DE LA CONSOLE. Sur une matrice de couverture purple, « aucune
  // technique détectée » n'est pas un vide : c'est un VERDICT DE COUVERTURE. Il se lit « rien ne nous a
  // touchés » — ou pire, « nos règles ne détectent rien » — et c'est le genre de phrase dont on tire une
  // décision (créer des règles, rouvrir un angle mort, déclarer une campagne infructueuse). Elle était
  // rendue par une lecture QUI N'A PAS EU LIEU.
  //
  // LE CORPS EST LIÉ, PUIS LU — le test du refus AVANT celui du vide, et non fondu avec lui : les fondre
  // est exactement ce que `check_a_refusal_is_not_rendered_as_an_absence.py` rend non-écrivable sous
  // `web/`. La cause n'est pas recopiée ici ; elle est écrite une seule fois dans
  // `daemon/src/handlers/portillon.rs` et rendue telle quelle.
  //
  // `P11.21-i` — IL Y A TROIS ÉTATS, PAS DEUX, ET LE TROISIÈME EST NÉ LE 2026-08-30.
  //
  // CE QUE CE BLOC TENAIT POUR ACQUIS ET QUI EST DEVENU FAUX : que toute cause servie sur cette route
  // vienne d'un corps SANS détection. Depuis `P10.7-f`, `corps_de_couverture_des_detections`
  // (`daemon/src/handlers/alerts.rs`) ajoute une cause à une liste qui porte des TECHNIQUES RÉELLES dès
  // que le parcours a été coupé : la liste servie est un PRÉFIXE. Prendre la branche du refus jetait
  // alors les techniques reçues et annonçait que rien n'avait été lu — MOINS que ce qui est su.
  //
  // LES TROIS ÉTATS SONT DÉRIVÉS DU CORPS, JAMAIS DE LA ROUTE. Une cause SANS détection est un REFUS
  // (rien n'a été lu) ; une cause AVEC des détections est une lecture PARTIELLE (un préfixe a été lu) ;
  // pas de cause est une lecture entière. LE TEST DU REFUS RESTE SÉPARÉ DE CELUI DU VIDE — les fondre
  // est ce que `check_a_refusal_is_not_rendered_as_an_absence.py` rend non-écrivable sous `web/`.
  //
  // UN SEUL LECTEUR DU CHAMP SERVI, ICI MÊME, À UN CRAN DE L'APPEL. Interposer une fonction de plus
  // entre l'appel et `.error` AVEUGLERAIT la jambe B de cette garde, qui dérive ses lecteurs des
  // fonctions du MÊME module et ne suit aucune indirection (mesuré le 2026-08-30 : zéro à trois
  // accusations sur `alerts.js`). C'est aussi ce qui INTERDIT de factoriser cette dérivation vers le
  // point commun ; chaque vue porte donc sa copie, et c'est un coût connu, pas un oubli.
  let rep;
  try { rep = await api('/coverage/detections'); } catch (e) { b.innerHTML = '<div class="muted">couverture indisponible</div>'; return; }
  const causeServie = (rep && rep.error != null) ? String(rep.error).trim() : '';
  const detections = (rep && rep.detections) || [];
  const servies = (detections && detections.length) ? detections.length : 0;
  const refus = !!causeServie && servies === 0;
  const incomplet = !!causeServie && servies > 0;
  // `P11.21-j` — CETTE PHRASE ÉTAIT FRANÇAISE SEULE, ET ELLE L'ÉTAIT DÉJÀ AVANT `P11.21-i`. Le lot
  // précédent a posé À CÔTÉ un aveu de lecture partielle bilingue par construction : sous `LANG='en'`,
  // le MÊME panneau rendait donc l'un ou l'autre selon l'issue, et l'issue la plus grave — le refus, la
  // seule qui interdise toute conclusion — était celle qui restait en français. Le lexique ne pouvait pas
  // la rattraper : `i18nWalk` n'égale qu'un nœud ENTIER, et cette phrase est composée avec la cause du
  // démon, donc jamais égale à une clé. Bilingue par construction, comme sa voisine ; la cause servie
  // reste collée telle quelle, écrite une seule fois côté démon.
  if (refus) {
    b.innerHTML = '<div class="bad">' + esc(LANG === 'en'
      ? 'ATT&CK coverage NOT READ: the daemon declined and names the cause — "' + causeServie
        + '" This is NOT an absence: no technique was read, so nothing here establishes that none was '
        + 'detected, nor that coverage is nil.'
      : "Couverture ATT&CK NON LUE : le démon a refusé et en nomme la cause — « " + causeServie
        + " » Ce n'est PAS une absence : aucune technique n'a été lue, donc rien ici n'établit qu'aucune n'a "
        + "été détectée, ni que la couverture soit nulle.") + '</div>';
    return;
  }
  if (!servies) { b.innerHTML = '<div class="muted">aucune technique détectée (les alertes taguées MITRE apparaîtront ici)</div>'; return; }
  // L'AVEU PRÉCÈDE LES LIGNES. Un démenti posé SOUS la liste serait rencontré APRÈS elle par un lecteur
  // qui va de haut en bas. Bilingue par construction ; la cause du démon est collée telle quelle, elle
  // n'est écrite qu'UNE fois, côté démon, et la redire ici en ferait un porteur qui vieillirait.
  // Vide — donc byte-neutre — sur une lecture entière.
  const aveuPartiel = incomplet
    ? '<div class="bad">' + esc(LANG === 'en'
      ? 'ATT&CK coverage PARTIALLY READ — the daemon served techniques AND names a cause: "' + causeServie
        + '" What is displayed below is that partial read, and nothing more.'
      : "Couverture ATT&CK PARTIELLEMENT LUE — le démon a servi des techniques ET en nomme la cause : « " + causeServie
        + " » Ce qui est affiché ci-dessous est cette lecture partielle, et rien de plus.") + '</div>'
    : '';
  // `P11.21-j` — LE COMPTE D'UNE TECHNIQUE EST UN MINORANT SOUS UNE LECTURE PARTIELLE, ET IL LE DIT LÀ OÙ IL SE LIT.
  // `d.count` n'est pas une ligne SQL : le démon somme, par technique, les comptes de PLUSIEURS lignes agrégées par
  // tag (`explode_detection_rows`, `daemon/src/handlers/alerts.rs`), un tag Sigma portant plusieurs techniques. Un
  // parcours coupé saute des lignes de tag (`parcourir`, `daemon/src/query_exec.rs`) : une technique servie peut donc
  // avoir perdu une part de sa somme, et sa « 1re détection » n'être que la plus ancienne LUE. Le décideur est celui
  // de l'aveu ci-dessus, `incomplet`, et aucun autre : le signe « au moins » se colle au nombre, la raison va dans le
  // survol du même nœud, bilingue par construction. Sur une lecture entière, la ligne est celle d'avant à l'octet
  // (en français ; le reste de la ligne passe par `MOTS_DE_LA_LIGNE_DE_COUVERTURE`).
  const signeDuCompte = incomplet ? '≥' : '';
  const raisonDuCompte = incomplet
    ? esc(LANG === 'en'
      ? 'INCOMPLETE READ: this detection count is a LOWER BOUND, and this first detection is the earliest one READ, not necessarily the first.'
      : "LECTURE INCOMPLÈTE : ce nombre de détections est un MINORANT, et cette 1re détection est la plus ancienne LUE, pas forcément la première.") + ' — '
    : '';
  b.innerHTML = aveuPartiel + detections.map(d => {
    const nm = nomDeTechnique(d.mitre);
    const mot = (cle, valeurs) => faceDansLaLangue(MOTS_DE_LA_LIGNE_DE_COUVERTURE[cle], valeurs);
    return `<div class="kv"><span><span class="mitrechip mitrepivot" data-m="${esc(d.mitre)}" title="${esc(mot('voir', { tid: d.mitre }))}">${esc(d.mitre)}</span> <span class="muted${nm.nom ? '' : ' attack-tname-inconnu'}">— ${esc(nm.nom || nm.motif)}</span></span>` +
    `<b title="${raisonDuCompte}${esc(mot('premiere', { date: fmtTs(d.first_ts) }))}">${signeDuCompte}${esc(mot('compte', { n: d.count }))} <span class="muted">${esc(mot('depuis', { date: fmtTs(d.first_ts) }))}</span></b></div>`;
  }).join('');
  b.querySelectorAll('.mitrepivot').forEach(el => el.onclick = () => setAlertMitreFilter(el.dataset.m));
}

// `P11.20-j` — LE DERNIER DÉPLI ÉCRIT À LA MAIN DANS LA CONSOLE, RALLIÉ AU DÉPLI PARTAGÉ.
//
// CE QUE LE CONSTAT DE LA CLÉ DISAIT, ET CE QUE LA MESURE DU 2026-08-29 EN RÉFUTE. Il annonçait UN bouton
// (`#rule-collapse`) câblé DEUX fois, aux lignes 350 et 532. C'est faux : `#rule-collapse` n'apparaît
// qu'UNE seule fois dans ce module (et une fois dans `index.html`). Le second site pilotait
// `#parser-collapse` — un AUTRE bouton, un AUTRE panneau (`#parser-list`), une AUTRE clé de stockage
// (`soc_parser_open`). Ce n'était donc pas un double câblage (qui serait un bug : deux gestionnaires se
// contredisant sur un même bouton) mais un PATRON RECOPIÉ sur deux panneaux — moins grave, et qui se
// corrige autrement : en retirant le patron, pas en dédoublonnant un câblage.
//
// LE PRIX RÉEL, MESURÉ PLUTÔT QUE SUPPOSÉ. La question posée était « le bouton annonce-t-il son état à
// l'assistance technique ? ». La réponse est OUI, et elle l'était déjà : les deux `apply()` posaient
// `aria-expanded` à chaque bascule, et `index.html` le porte au repos sur les deux boutons. Le défaut
// d'accessibilité que la clé laissait craindre N'EXISTAIT PAS. Ce qui manquait vraiment est plus petit et
// se mesure : `aria-controls`. `disclosure` le pose depuis le panneau (`core.js`), la version écrite à la
// main non — `index.html` n'en porte aucun. Les deux boutons ne nommaient donc pas la région qu'ils
// commandent.
//
// POURQUOI LE RALLIEMENT EST SÛR ICI, ET LES DEUX OBSTACLES QUI ONT ÉTÉ VÉRIFIÉS AVANT :
//   * `disclosure` juge l'ouverture sur `!panel.hidden && !panel.classList.contains('hidden')`. Mesuré :
//     ni `#rule-list` ni `#parser-list` ne portent la classe `hidden` dans `index.html` — le verdict par
//     défaut est donc juste, et aucun `isOpen` sur mesure n'est nécessaire.
//   * `disclosure` pose `.on` sur le bouton. Mesuré sur la feuille : AUCUNE règle ne vise `.picon.on` (les
//     règles `.on` sont toutes portées par un ancêtre : `.sidebar a`, `.subtab`, `.agseg`, `.srctoggle`,
//     `.evnum`, `.plmore`). La marque est donc inerte visuellement sur ces deux boutons : elle ajoute un
//     état lisible par le programme sans rien changer à l'écran.
// Le chevron, lui, reste peint ici : `disclosure` ne connaît pas d'icône, et c'est le seul signal d'état
// que ces boutons donnent à l'œil.
//
// UN GAIN QUI N'ÉTAIT PAS DEMANDÉ, ET QU'IL FAUT DIRE. L'ordre a changé : l'ancien clic ÉCRIVAIT dans le
// stockage AVANT de repeindre, si bien qu'un navigateur refusant le stockage jetait et le panneau ne
// bougeait pas du tout. Ici l'état visible est posé d'abord, la persistance ensuite : un stockage refusé
// coûte la MÉMOIRE du pli, plus le pli lui-même.
//
// CE QUE CE RALLIEMENT NE TIENT PAS : `disclosure` installe un observateur qui resynchronise le bouton si
// le panneau est replié AILLEURS. Mesuré : rien d'autre dans `web/` n'écrit `hidden` sur ces deux
// panneaux — l'observateur garde donc une porte que personne n'ouvre aujourd'hui, et le chevron, lui,
// n'est pas repeint par lui (il ne l'était pas davantage avant).
function deplierUnPanneauPersiste(bouton, liste, cle) {
  if (!bouton || !liste) return;
  const peindreLeChevron = () => { bouton.innerHTML = ic(liste.hidden ? 'chevright' : 'chevdown'); };
  // `P4.13-a` (reprise) — LECTURE FAITE À L'ÉVALUATION DU MODULE, donc gardée : un navigateur qui refuse
  // le stockage de site JETTE à l'ACCÈS, et le graphe ES entier cessait de se lier (mesuré par le
  // sous-banc « stockage refusé » de `web_esm_harnais.mjs`). Refus -> `null` -> le panneau s'ouvre, ce
  // qui est déjà le défaut d'une première visite.
  liste.hidden = lireLeStockageDuSite(cle) === '0';
  // `P4.13-c` — LE SILENCE EST TENU ICI PAR UNE DÉCLARATION, PLUS PAR UNE CAPTURE VIDE. Plier un panneau
  // est un geste de NAVIGATION : il repart à chaque clic sur le chevron, et DEUX panneaux partagent cette
  // fonction (`soc_rule_open` en bas de la liste des règles, `soc_parser_open` en bas de celle des
  // parsers). Un avis par pli serait le BRUIT que cette clé refuse. La perte reste MUETTE, mais elle est
  // nulle à l'œil : au chargement suivant le panneau s'OUVRE — le défaut de la première visite, déjà
  // écrit six lignes plus haut. Ce que la capture vide ne disait pas, cette porte le dit ; et c'était la
  // DERNIÈRE mutation directe du stockage de site dans ce module.
  const persister = v => ecrireSansDireLeRefus(cle, v, RAISONS_DE_SILENCE.CONVENANCE_PAR_NAVIGATEUR);
  disclosure(bouton, liste, {
    open: () => { liste.hidden = false; peindreLeChevron(); persister('1'); },
    close: () => { liste.hidden = true; peindreLeChevron(); persister('0'); },
  });
  peindreLeChevron();
}

// --- page admin : règles de détection (P4) ---
const RF = { name: '#rf-name', query: '#rf-query', issoql: '#rf-issoql', op: '#rf-op', threshold: '#rf-threshold', sev: '#rf-sev', interval: '#rf-interval', window: '#rf-window', enabled: '#rf-enabled', mitre: '#rf-mitre', compliance: '#rf-compliance' };
// #38 : un tag de conformité = `cadre[:contrôle]`, virgules ; cadre ∈ vocab (le serveur tranche/valide).
// Hint client indicatif : signale un format grossièrement invalide sans dupliquer le vocab (source = serveur).
const COMPLIANCE_ENTRY_RE = /^[a-z0-9_]+(:[A-Za-z0-9._\-/() ]+)?$/;
function refreshComplianceHint() {
  const inp = $(RF.compliance), hint = $('#rf-compliance-hint'); if (!inp || !hint) return;
  const v = (inp.value || '').trim();
  if (!v) { hint.textContent = ''; hint.className = 'rf-hint'; return; }
  const parts = v.split(',').map(s => s.trim()).filter(Boolean);
  const bad = parts.filter(p => !COMPLIANCE_ENTRY_RE.test(p));
  if (bad.length) { hint.textContent = 'format attendu : cadre[:contrôle] séparés par des virgules (ex pci_dss:8.7,hipaa:164.312)'; hint.className = 'rf-hint bad'; return; }
  hint.textContent = faceDansLaLangue({ fr: 'couverture (posture) : {cadres} — le serveur valide le vocabulaire des cadres', en: 'coverage (posture): {cadres} — the server validates the framework vocabulary' }, { cadres: parts.join(', ') }); hint.className = 'rf-hint ok';
}
if ($('#rf-compliance')) $('#rf-compliance').addEventListener('input', refreshComplianceHint);
// PURPLE — technique MITRE ATT&CK : T + 4 chiffres, sous-technique optionnelle .yyy (ex T1110 / T1190.001)
const MITRE_RE = /^T\d{4}(\.\d{3})?$/;
function normMitre(s) { return (s || '').trim().toUpperCase(); }
// hint live sous le champ MITRE : vide -> rien ; valide -> reconnu ; invalide -> format attendu
function refreshMitreHint() {
  const inp = $(RF.mitre), hint = $('#rf-mitre-hint'); if (!inp || !hint) return;
  const v = normMitre(inp.value);
  if (!v) { hint.textContent = ''; hint.className = 'rf-hint'; return; }
  const ok = MITRE_RE.test(v);
  hint.textContent = ok ? faceDansLaLangue({ fr: 'technique reconnue : {id}', en: 'technique recognised: {id}' }, { id: v }) : 'format attendu : Txxxx ou Txxxx.yyy (ex T1110)';   // `P10.29-c`
  hint.className = 'rf-hint ' + (ok ? 'ok' : 'bad');
}
if ($(RF.mitre)) $(RF.mitre).addEventListener('input', refreshMitreHint);
/* state: editingRule -> S (state.js) */
/* state: ruleSort -> S (state.js) */
// P11.12-a — CE QU'UNE RÈGLE OFFRE À LA RECHERCHE : ce qu'un analyste connaît d'elle. Son NOM, sa REQUÊTE
// (« où est la règle qui compte les échecs SSH ? » se répond par le texte de la requête, pas par le nom),
// et la TECHNIQUE couverte — son identifiant ET son nom, parce que « brute force » est ce qu'on retient,
// pas « T1110 ». Rien d'autre : la gravité a déjà son tri et son groupement, les y remettre ferait
// remonter tout le catalogue sur le mot « high ».
// La sous-technique tombe d'elle-même : chercher « T1110 » trouve la règle taguée « T1110.003 », par
// inclusion de chaîne — c'est aussi ce qui fait qu'une cellule de la matrice ATT&CK (`P11.6-b`), dont
// l'identifiant est la technique PARENTE, ouvre bien les règles qui la couvrent.
function texteCherchableDUneRegle(r) {
  return texteCherchable([r && r.name, r && r.query, r && r.mitre, nomDeTechnique((r && r.mitre) || '').nom || '']);
}
// La recherche courante du panneau. Remplacée au câblage du champ ; sans champ dans le document (test,
// rendu partiel), elle vaut la chaîne vide et la liste rend exactement comme avant.
let rechercheDesRegles = () => '';
// L'autre bout de la même poignée : POSER la recherche depuis ailleurs. Une surface qui sait déjà quelle
// règle intéresse l'analyste (une cellule de la matrice ATT&CK, un chip de technique) ouvre ce panneau
// SUR ce critère au lieu de le laisser recommencer. Exportée pour cela, et pour que le harnais juge la
// composition du tri et de la recherche par le même chemin que l'interface.
let poserLaRechercheDesRegles = () => {};
// Dernier catalogue servi par `/api/rules`. La frappe REDESSINE, elle ne recharge pas : filtrer est une
// comparaison de chaînes sur des lignes déjà en mémoire, et une requête HTTP par caractère serait un coût
// réseau pour un travail local (même partage `charger`/`rendre` que le panneau des indicateurs).
let reglesChargees = [];
// P11.5-d — CE QU'UNE MODIFICATION D'OVERLAY NE DIT PAS D'ELLE-MÊME, DIT PAR LE SERVEUR. Cette console
// portait sa PROPRE copie française de la phrase ; les deux avaient déjà divergé, et c'est la copie d'ici
// qui affirmait « Seule la bascule actif/inactif survit » alors que la case du formulaire, elle, ne
// survivait pas. `/api/rules` la sert désormais UNE fois pour toute la liste, dérivée côté serveur des
// colonnes que la réimposition écrase réellement — il n'y a plus qu'un seul endroit où elle s'écrit.
let avertissementOverlayRegle = '';
// `P10.27-d` / `P10.27-e` — LES PUITS DES GESTES DE CE MODULE, un par surface, juste avant sa liste (hors de ce qu'elle
// repeint) : règles, parseurs, canaux de notification, playbooks — bascule, retrait, et pour les canaux leur formulaire.
// Les formulaires de contenu (règle, parseur, playbook) disent leur refus DANS le formulaire (`contentSubmit`, core.js).
// La forme est celle du point commun (`peindreLeRefusDUnGeste`). MESURÉ AVANT CE LOT (témoin 118) : « Bascule refusée :
// 503 {… », « SUPPRESSION NON FAITE… » coupé dans un avis ; le retrait et le formulaire d'un canal n'avaient AUCUNE
// capture (promesse rejetée non traitée), et la création d'un canal refusée en deux cents fermait le formulaire comme
// si le canal existait.
const puitsAvantLaListe = (sel, surface) => { const liste = $(sel); return liste && liste.parentNode ? puitsDuRefusDUnGeste(liste.parentNode, surface, liste) : null; };
const puitsDesRegles = () => puitsAvantLaListe('#rule-list', 'regles');
const puitsDesParseurs = () => puitsAvantLaListe('#parser-list', 'parseurs');
const puitsDesCanaux = () => puitsAvantLaListe('#notif-list', 'canaux');
const puitsDesPlaybooks = () => puitsAvantLaListe('#pb-list', 'playbooks');
// P11.14-a — UN PANNEAU VIDE DISAIT « AUCUNE RÈGLE » ALORS QU'IL N'AVAIT RIEN PU LIRE. Le chargement
// avalait son erreur (`catch { return; }`) et sortait SANS TOUCHER À `#rule-list` : la div reste celle
// d'`index.html`, c'est-à-dire vide, et rien ne distingue « le serveur n'a pas répondu » de « il n'y a
// pas de règle ». Pour un outil de sécurité c'est le pire malentendu : l'exploitant a cru ses règles
// perdues. `fetchInto` (core) est le mécanisme PARTAGÉ créé pour exactement ce motif — il écrit la cause
// DANS l'hôte et rend `null` — et quatre panneaux de ce module le contournaient de la même façon.
async function loadRules() {
  const wrap = $('#rule-list'); if (!wrap) return;
  const d = await fetchInto(wrap, '/rules'); if (!d) return;
  // `P10.7-f` — UN CATALOGUE DE RÈGLES NON LU N'EST PAS « AUCUNE RÈGLE ». `fetchInto` ne capte qu'une
  // EXCEPTION ; l'aveu du démon, lui, arrive en 200 avec la forme intacte : `{rules: [], error: <cause>,
  // avertissement_overlay}` (`corps_de_liste_illisible`, daemon/src/handlers/detection.rs). `d.rules || []`
  // peignait alors « aucune règle - clique " + Nouvelle règle " » : sur le catalogue de DÉTECTION, c'est
  // dire à l'exploitant que rien ne le surveille, et l'inviter à réécrire ce qui existe déjà.
  // L'AVEU EST LU AVANT `reglesChargees` : une lecture ratée n'écrase pas les règles réellement lues
  // au chargement précédent — le sélecteur de tri, qui rappelle `renderRules()` seul, les garde.
  if (d.error) {
    const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px';
    const dit = document.createElement('span');
    dit.textContent = 'Règles de détection NON LUES : le démon a refusé et en nomme la cause —';
    aveu.append(dit, ' « ' + String(d.error).trim() + ' »');
    wrap.replaceChildren(aveu);
    return;
  }
  reglesChargees = d.rules || [];
  avertissementOverlayRegle = d.avertissement_overlay || '';
  renderRules();
}
function renderRules() {
  const wrap = $('#rule-list'); if (!wrap) return;
  const rules = reglesChargees.slice();
  if (S.ruleSort === 'sev') rules.sort((a, b) => b.severity - a.severity || a.id - b.id);
  wrap.replaceChildren();
  const note = takePendingNote('rules'); if (note) wrap.appendChild(note); // P11.1-e : où arrive ce qui vient d'être créé
  if (!rules.length) { wrap.appendChild(muted('aucune règle - clique " + Nouvelle règle "')); return; }
  // P11.12-a — RECHERCHE ACTIVE : liste de RÉSULTATS, plate, dans l'ordre du sélecteur de tri.
  // POURQUOI PLATE ET NON GROUPÉE. Le groupement par gravité est REPLIABLE et son pliage est PERSISTÉ
  // (`soc_rule_collapsed`) : une correspondance tombée dans une section repliée serait invisible, et
  // forcer l'ouverture pendant la recherche écraserait le pliage choisi par l'exploitant dès le premier
  // clic. Une recherche répond par ses résultats ; le classement par gravité revient dès qu'elle est vidée.
  // Le tri, lui, n'est PAS remplacé : il s'applique avant le filtre et ordonne les résultats.
  const requete = rechercheDesRegles();
  if (requete) {
    const trouvees = filtrerParRecherche(rules, requete, texteCherchableDUneRegle);
    wrap.appendChild(resumeDeRecherche(trouvees.length, rules.length, {
      filtre: document.createTextNode('règle(s) — la recherche cache le reste ; le tri reste celui du sélecteur'),
      vide: document.createTextNode('Aucune règle ne porte ces mots dans son nom, sa requête ou sa technique ATT&CK. Échap efface la recherche.'),
    }));
    if (!trouvees.length) return;
    const host = document.createElement('div');
    pagedList(host, { mode: 'client', pageSize: 50, rows: trouvees, renderRow: ruleRow });
    wrap.appendChild(host);
    return;
  }
  // `P11.15-b` — LE REGROUPEMENT VIENT DE LA FABRIQUE, ET SA CLÉ EST DÉRIVÉE. Ce panneau écrivait sa
  // propre partition par gravité : la boucle, la `Map`, la clé de pliage, la pastille et le libellé. La
  // fabrique partagée mesure ce que les LIGNES portent — une règle porte `severity`, donc elle se groupe
  // par gravité, exactement comme avant, sans qu'un mot le lui dise. Elle porte aussi `mitre`, donc la
  // technique ATT&CK devient un second axe offert, sans qu'une ligne lui soit écrite ici.
  // CE QUI CHANGE VRAIMENT : chacun des groupes construisait sa page de lignes MÊME REPLIÉ ; la feuille les
  // masquait ensuite. Le corps d'un groupe replié n'est plus bâti du tout.
  const host = document.createElement('div');
  pagedList(host, { mode: 'client', pageSize: 50, rows: rules, renderRow: ruleRow, group: { storeKey: 'soc_rule_collapsed' } });
  wrap.appendChild(host);
}
// P11.12-a — UNE RÈGLE QU'ON VIENT D'ENREGISTRER DOIT SE VOIR. Une recherche active n'a aucune raison de
// contenir la règle qu'on vient d'écrire : le geste réussirait et la liste n'en montrerait rien — un succès
// invisible, la famille de défauts que cette campagne poursuit. La recherche est donc VIDÉE au retour d'un
// enregistrement (et d'elle seule : supprimer depuis une recherche la conserve, on est en train de faire le
// ménage dans un sous-ensemble). Le classement par gravité revient, la règle est là où on l'attend.
function apresEnregistrementDUneRegle() {
  poserLaRechercheDesRegles('');
  return loadRules();
}
// Modèle de ligne d'une règle (forme UNIQUE partagée avec playbooks/runbooks — `producer_ui.js`).
// Conséquence de l'interrupteur : lever des alertes (ou du risque) ; pas de confirmation (rien ne touche le
// réseau). Bascule ADMIN-only via /enabled (audité, persistant — overlays config.d compris) ; un non-admin voit
// la case en lecture seule, le serveur re-gate (403).
// P4.12-g — UNE POPULATION NEUVE SOUS UNE RÈGLE EST DITE là où la règle se lit : le démon écrit au tir les
// sources imputées hors de la population de calibrage déclarée ; la console les montre, sans les deviner.
const POPULATION_MOTS = {
  neuve: { fr: 'population neuve :', en: 'new population:' },
  titre: {
    fr: "Les seuils de cette règle ont été calibrés sur la population « {pop} » ; ses dernières contributions viennent aussi de « {vue} », qui n'en fait pas partie — le seuil n'a pas été calibré pour elle.",
    en: "This rule's thresholds were calibrated on the population “{pop}”; its latest contributions also come from “{vue}”, which is not part of it — the threshold was not calibrated for it.",
  },
};
function chipDePopulationNeuve(r) {
  if (!r.population_vue) return null;
  const c = document.createElement('span'); c.className = 'mitrechip bad';
  c.textContent = `${LANG === 'en' ? POPULATION_MOTS.neuve.en : POPULATION_MOTS.neuve.fr} ${r.population_vue}`;
  c.title = (LANG === 'en' ? POPULATION_MOTS.titre.en : POPULATION_MOTS.titre.fr).replace('{pop}', r.population || '?').replace('{vue}', r.population_vue);
  return c;
}
// `P10.29-c` — LA CONSÉQUENCE D'UNE RÈGLE ET LES NOTES DE DESTINATION, DANS LES DEUX LANGUES. MESURÉ AVANT CE LOT (témoin
// 120c) : « lève une alerte haut (Alertes) à chaque évaluation où le seuil est franchi » et « première évaluation dans
// 300 s » étaient composées en français et le restaient sous `LANG='en'`. Les faces françaises sont celles d'avant.
const MOTS_DES_NOTES_DE_DETECTION = {
  consequence_risque: { fr: 'ajoute {score} au score de risque des entités ({onglet}) à chaque évaluation où le seuil est franchi', en: 'adds {score} to the entities risk score ({onglet}) at every evaluation where the threshold is crossed' },
  consequence_alerte: { fr: 'lève une alerte {sev} ({onglet}) à chaque évaluation où le seuil est franchi', en: 'raises a {sev} alert ({onglet}) at every evaluation where the threshold is crossed' },
  des_la_premiere_evaluation: { fr: 'dès la première évaluation (Intervalle)', en: 'from the first evaluation (Interval)' },
  regle_off: { fr: 'OFF : activez-la dans la liste', en: 'OFF: enable it in the list' },
  playbook_off: { fr: 'OFF : activez-le dans la liste (confirmation demandée)', en: 'OFF: enable it in the list (confirmation asked)' },
};
function ruleRowModel(r) {
  const dest = DESTINATIONS[detectionDestination(r.risk_score)];
  const chips = [];
  const populationNeuve = chipDePopulationNeuve(r); if (populationNeuve) chips.push(populationNeuve);
  // tag MITRE ATT&CK (purple) : technique que la règle DÉTECTE — clé de jointure avec Forge (red).
  if (r.mitre) { const mt = document.createElement('span'); mt.className = 'mitrechip'; mt.textContent = r.mitre; mt.title = faceDansLaLangue({ fr: '{libelle} · technique MITRE ATT&CK détectée par cette règle', en: '{libelle} · MITRE ATT&CK technique detected by this rule' }, { libelle: libelleDeTechnique(r.mitre) }); chips.push(mt); }
  // #38 : cadres de conformité couverts (posture/couverture, pas certification) — un chip par cadre distinct.
  if (r.compliance) {
    const seen = new Set();
    r.compliance.split(',').map(s => s.trim()).filter(Boolean).forEach(p => {
      const fw = p.split(':')[0]; if (!fw || seen.has(fw)) return; seen.add(fw);
      const c = document.createElement('span'); c.className = 'mitrechip'; c.textContent = fw.toUpperCase();
      c.title = faceDansLaLangue({ fr: 'cadre de conformité couvert : {cadre} (posture / couverture — pas une certification)', en: 'compliance framework covered: {cadre} (posture / coverage — not a certification)' }, { cadre: r.compliance });
      chips.push(c);
    });
  }
  return {
    family: 'rule', extraClass: 'sev-' + r.severity, name: r.name, origin: r.managed, chips,
    enabled: !!r.enabled,
    consequence: faceDansLaLangue(Number(r.risk_score) > 0 ? MOTS_DES_NOTES_DE_DETECTION.consequence_risque : MOTS_DES_NOTES_DE_DETECTION.consequence_alerte, { score: r.risk_score, sev: sev(r.severity), onglet: faceDansLaLangue(dest.label) }),
    toggleAllowed: socIsAdmin(), toggleDeniedReason: "l'activation/désactivation d'une règle est réservée à l'administrateur",
    confirmOnEnable: false,
    onToggle: next => (effacerLeRefusDUnGeste(puitsDesRegles()), apiSend('/rules/' + r.id + '/enabled', 'POST', { enabled: next })),
    onRefus: (e) => peindreLeRefusDUnGeste(puitsDesRegles(), e),
    summary: `${r.op} ${r.threshold}`, summaryTitle: `${r.is_soql ? 'GXQL' : 'SQL'} : ${r.query}`,
    meta: `${sev(r.severity)} - ${r.last_value == null ? 'pas encore évaluée' : 'dernier ' + r.last_value}${r.last_fired ? ' - ' + fmtTs(r.last_fired) : ''}`,
  };
}
// `P10.23-t` — LES TROIS ESSAIS D'UNE LIGNE (une règle, un canal, un playbook), DITS PAR LA FACE NOMMÉE D'UN ESSAI. Aucun n'avait
// de capture : leur refus partait en promesse rejetée non traitée, la ligne restait sur « ... ». Leur route répond en deux cents
// `{error}` à ses refus (`rule_test`, `notifier_test`, `playbook_test`) : lu par un test séparé de celui du résultat, peint par
// la même forme, cause entière ; la ligne reprend ce qu'elle disait avant l'essai. Chaque essai garde son envoi LITTÉRAL, dans
// son propre `try`, dans la ligne qui l'offre (la garde des routes sensibles dérive le chemin à son site, et la portée qui le
// contient reste celle d'avant) ; le début, le refus et la conclusion sont partagés ici.
// `P10.20-j` — CES REFUS PORTENT DÉSORMAIS LEUR STATUT : l'absence en 404, la définition inexploitable en 422, le rôle d'un
// canal en 403 (la phrase TEXTE du rôle), la tâche interrompue en 500 — des REJETS, que `refuserLEssaiDUneLigne` peint par la
// même face. Seul l'essai d'une règle sert encore un deux cents portant `error`, et c'est un corps FORMÉ (« évaluation
// échouée » à côté du SQL compilé) : c'est lui que `conclureLEssaiDUneLigne` lit, par le test séparé du résultat.
// `P11.25-g` (console) — LA REQUÊTE DE PREUVES D'UNE RÈGLE, LUE SUR LA LIGNE SERVIE PAR `/api/rules` (`rules_list`,
// daemon/src/handlers/detection.rs) : la clé `evidence_query` n'est servie que pour une règle qui en déclare une ;
// `null` accompagné de `evidence_query_non_lu` dit une valeur écrite mais illisible. QUATRE ÉTATS :
//   * `presente` — son texte, en lecture seule, posé par `textContent` (jamais du balisage) ;
//   * `aucune` — clé absente ou texte vide : rien n'est peint, pas de bloc vide ;
//   * `non_lue` — `null` : la cause servie, ou « non servie » ; jamais lue comme une absence ;
//   * `inconnue` — tout autre type : dit avec son type, rien de la valeur n'est montré.
// Aucune route n'écrit ce champ (`rule_create` l'ignore, `rule_update` le garde tant que la requête et le type envoyés
// égalent ceux de la règle, le retire sinon) : le bloc dit d'où il vient et le formulaire n'offre aucun champ pour lui.
const MOTS_DE_LA_REQUETE_DE_PREUVES = {
  titre: { fr: 'Requête de preuves', en: 'Evidence query' },
  presente: { fr: 'lecture seule', en: 'read-only' },
  non_lue: { fr: 'NON LUE', en: 'NOT READ' },
  inconnue: { fr: 'forme inconnue', en: 'unknown form' },
  phrase_non_lue: { fr: "Requête de preuves NON LUE : la règle en déclare une, mais le démon n'a pas pu la lire ; ce n'est pas une absence de requête de preuves. Cause :", en: 'Evidence query NOT READ: the rule declares one, but the daemon could not read it; this is not a missing evidence query. Cause:' },
  cause_non_servie: { fr: 'non servie', en: 'not served' },
  phrase_inconnue: { fr: "Requête de preuves servie sous une forme que cette console ne sait pas lire ; rien n'en est montré. Type servi :", en: 'Evidence query served in a form this console cannot read; none of it is shown. Served type:' },
  origine: { fr: "Lecture seule : ni ce formulaire ni l'API n'écrivent la requête de preuves, que le démon pose sur la règle livrée qui en porte une. Enregistrer la règle la garde tant que sa requête et son type restent les mêmes ; les changer la retire.", en: 'Read-only: neither this form nor the API writes the evidence query, which the daemon sets on the delivered rule that carries one. Saving the rule keeps it as long as its query and its type stay the same; changing either removes it.' },
};
function etatDeLaRequeteDePreuves(r) {
  if (!r || !Object.prototype.hasOwnProperty.call(r, 'evidence_query') || r.evidence_query === undefined) return { etat: 'aucune' };
  const v = r.evidence_query;
  if (v === null) {
    const cause = typeof r.evidence_query_non_lu === 'string' ? r.evidence_query_non_lu.trim() : '';
    return { etat: 'non_lue', cause: cause || faceDansLaLangue(MOTS_DE_LA_REQUETE_DE_PREUVES.cause_non_servie) };
  }
  if (typeof v === 'string') return v.trim() ? { etat: 'presente', texte: v } : { etat: 'aucune' };
  return { etat: 'inconnue', type: Array.isArray(v) ? 'array' : typeof v };
}
// Le bloc replié d'une règle, ou `null` quand elle n'a pas de requête de preuves.
function blocDeLaRequeteDePreuves(r) {
  const e = etatDeLaRequeteDePreuves(r);
  if (e.etat === 'aucune') return null;
  const mot = (cle) => faceDansLaLangue(MOTS_DE_LA_REQUETE_DE_PREUVES[cle]);
  const bloc = document.createElement('details'); bloc.className = 'rulepreuves'; bloc.style.flexBasis = '100%';
  bloc.setAttribute('data-requete-de-preuves', e.etat);
  const resume = document.createElement('summary'); resume.textContent = `${mot('titre')} · ${mot(e.etat)}`;
  bloc.appendChild(resume);
  if (e.etat === 'presente') {
    const texte = document.createElement('code'); texte.style.cssText = 'display:block;white-space:pre-wrap;word-break:break-word';
    texte.textContent = e.texte;
    bloc.appendChild(texte);
  } else {
    const dit = document.createElement('p'); dit.className = 'bad';
    dit.textContent = e.etat === 'non_lue' ? `${mot('phrase_non_lue')} ${e.cause}` : `${mot('phrase_inconnue')} « ${e.type} »`;
    bloc.appendChild(dit);
  }
  if (e.etat !== 'inconnue') { const origine = document.createElement('p'); origine.className = 'muted'; origine.textContent = mot('origine'); bloc.appendChild(origine); }
  return bloc;
}
function commencerLEssaiDUneLigne(puits, meta) {
  const avant = meta.textContent;
  effacerLeRefusDUnGeste(puits);
  meta.textContent = '...';
  return avant;
}
function refuserLEssaiDUneLigne(puits, meta, avant, e) { meta.textContent = avant; peindreLeRefusDUnEssai(puits, e); }
function conclureLEssaiDUneLigne(puits, meta, avant, j, aUnResultat, peindreLeResultat) {
  const refuse = j && j.error != null ? unRefusServiEnDeuxCents(j) : null;
  if (refuse) { refuserLEssaiDUneLigne(puits, meta, avant, refuse); return; }
  if (!j || !aUnResultat(j)) { refuserLEssaiDUneLigne(puits, meta, avant, unEssaiSansResultat()); return; }
  peindreLeResultat(j);
}

function ruleRow(r) {
  const m = ruleRowModel(r);
  const row = producerRow(m);
  const meta = row.metaEl;
  // `P10.23-t` — L'ESSAI D'UNE RÈGLE EN PLACE N'AVAIT AUCUNE CAPTURE : un refus (rôle, passerelle, demande non aboutie) partait
  // en promesse rejetée non traitée, la ligne figée sur « ... » ; et le `{error}` servi en deux cents (`rule_test`,
  // daemon/src/handlers/detection.rs : règle introuvable, évaluation échouée, porte de compilation) se collait derrière
  // « erreur : ». Un ESSAI, pas un geste : la face nommée d'un essai (`peindreLeRefusDUnEssai`), dans le puits des règles, et la
  // ligne reprend ce qu'elle disait ; un corps sans résultat se dit aussi.
  const test = rowButton('Tester', { title: 'Évalue la requête maintenant, sans lever d\'alerte', onClick: async () => {
    const puits = puitsDesRegles(), avant = commencerLEssaiDUneLigne(puits, meta);   // `P10.23-t`
    let j;
    try { j = await apiSend('/rules/' + r.id + '/test'); } catch (e) { refuserLEssaiDUneLigne(puits, meta, avant, e); return; }
    conclureLEssaiDUneLigne(puits, meta, avant, j, (x) => x.value !== undefined, (x) => {
      meta.textContent = faceDansLaLangue({ fr: 'test : {valeur} -> {verdict}', en: 'test: {valeur} -> {verdict}' }, { valeur: x.value, verdict: x.fired ? faceDansLaLangue({ fr: 'déclenche', en: 'fires' }) : 'ok' });
      meta.title = x.sql || '';
    });
  } });
  // MIROIR UX : éditer une règle BASELINE (seed/builtin managed=0) est réservé admin (le serveur 403 sinon) —
  // bouton grisé pour un non-admin plutôt qu'une action qui échoue. Overlay (1) et perso (2) restent éditables.
  const baselineLocked = !socIsAdmin() && r.managed === 0;
  const edit = rowButton('Éditer', { cls: 'crud-btn', disabled: baselineLocked, title: baselineLocked ? 'détection baseline (seed/builtin) : édition réservée à l\'administrateur ; créez plutôt votre propre règle' : '', onClick: baselineLocked ? null : () => openRuleForm(r) });
  const del = rowButton('', { cls: 'crud-btn', icon: ic('x'), title: 'Supprimer' });
  if (gateDeleteBtn(del, r.managed)) del.onclick = async () => { if (await confirmModal(faceDansLaLangue({ fr: 'Supprimer la règle "{nom}" ?', en: 'Delete the rule "{nom}"?' }, { nom: r.name }), { danger: true })) { if (await contentDelete('/rules/' + r.id, 'regle', puitsDesRegles())) loadRules(); } };
  row.append(test, edit, del);
  const preuves = blocDeLaRequeteDePreuves(r); if (preuves) row.appendChild(preuves);   // `P11.25-g`
  return row;
}
// P11.14-a — LE FORMULAIRE DE RÈGLE EST UN ÉLÉMENT DE LA PAGE, PAS LE CONTENU D'UNE MODALE JETABLE.
// Il est écrit dans `index.html`, à l'intérieur de la section « Règles de détection ». La présentation
// en modale le DÉPLAÇAIT à demeure dans un calque `.modal-ov` fabriqué une seule fois — et `closeModals()`
// (core) retire du document TOUS les `.modal-ov`. Or toute ouverture de modale de la console commence par
// là (`modal()` l'appelle en premier : confirmation de suppression, menu d'une cellule ATT&CK, lien de
// retour d'un import Sigma). Le formulaire partait avec le calque : `$('#rule-form')` valait `null`,
// « + Nouvelle règle » levait une TypeError et ne faisait plus rien, et SEUL un rechargement de la page
// rendait le balisage — ce qui se lit comme une perte.
// LE CALQUE EST DONC JETABLE, LE FORMULAIRE NON : refait à chaque ouverture, défait à chaque fermeture, et
// le formulaire est REMIS DANS SA SECTION avant chaque ouverture comme après chaque fermeture. Le module
// garde la référence de l'élément et de sa section : même si un `closeModals()` étranger détache le calque
// pendant que la modale est ouverte, l'élément est retrouvé et réancré au geste suivant, sans rechargement.
const FORMULAIRE_DE_REGLE = $('#rule-form');
const SECTION_DES_REGLES = FORMULAIRE_DE_REGLE && FORMULAIRE_DE_REGLE.parentNode;
let calqueDuFormulaireDeRegle = null;   // le calque, tant que la modale est ouverte ; null sinon
// Remet le formulaire là où `index.html` le pose (dans sa section, avant la liste), et lui rend les classes
// qu'il y porte. Idempotent : s'il y est déjà, rien ne bouge.
function rendreLeFormulaireASaSection() {
  const form = FORMULAIRE_DE_REGLE; if (!form) return null;
  form.classList.remove('rulemodal'); form.classList.add('hidden');
  const hote = SECTION_DES_REGLES;
  if (hote && form.parentNode !== hote) {
    const liste = $('#rule-list');
    if (liste && liste.parentNode === hote) hote.insertBefore(form, liste); else hote.appendChild(form);
  }
  return form;
}
// Échap ferme la modale — posé UNE fois sur le document, sur l'état du module et non sur un calque donné
// (le calque, lui, est refait à chaque ouverture ; un écouteur par ouverture en laisserait un par geste).
document.addEventListener('keydown', e => { if (e.key === 'Escape' && calqueDuFormulaireDeRegle) closeRuleForm(); });
function openRuleForm(r) {
  S.editingRule = r ? r.id : null;
  const form = rendreLeFormulaireASaSection();   // réancre : le calque de l'ouverture précédente a pu être retiré
  if (!form) return;
  // présenter en MODAL (overlay centré) au lieu d'un formulaire inline constant
  if (form.parentNode) {
    const ov = document.createElement('div'); ov.id = 'rule-form-ov'; ov.className = 'modal-ov';
    ov.addEventListener('click', e => { if (e.target === ov) closeRuleForm(); });
    form.parentNode.insertBefore(ov, form); ov.appendChild(form);
    ov.style.display = 'flex';
    calqueDuFormulaireDeRegle = ov;
  }
  form.classList.remove('hidden'); form.classList.add('rulemodal');
  $(RF.name).value = r ? r.name : '';
  $(RF.query).value = r ? r.query : '';
  $(RF.issoql).value = r ? (r.is_soql ? '1' : '0') : '1';
  if (!socIsAdmin()) $(RF.issoql).value = '1'; // SQL brut = admin only (toggle masqué côté non-admin)
  $(RF.op).value = r ? r.op : '>';
  $(RF.threshold).value = r ? r.threshold : 0;
  $(RF.sev).value = r ? r.severity : 2;
  $(RF.interval).value = r ? r.interval_s : 300;
  $(RF.window).value = r ? r.window_s : 3600;
  $(RF.enabled).checked = r ? r.enabled : true;
  if ($(RF.mitre)) $(RF.mitre).value = r ? (r.mitre || '') : '';
  if ($(RF.compliance)) $(RF.compliance).value = r ? (r.compliance || '') : '';
  refreshMitreHint();
  refreshComplianceHint();
  // P11.1-e : la destination est dite AVANT d'enregistrer (le span de résultat porte le lien).
  const res = $('#rf-result'); if (res) { res.className = 'muted'; res.replaceChildren(destinationNote(detectionDestination(r && r.risk_score), '', faceDansLaLangue(MOTS_DES_NOTES_DE_DETECTION.des_la_premiere_evaluation))); }
  // P11.5-c : DIT AVANT L'ÉDITION, pas après. Une règle d'overlay config.d se modifie ici (le serveur
  // accepte, 200) mais le fichier versionné réimpose au prochain démarrage les champs qu'il porte — un
  // succès partiel qui se défait tout seul, que rien n'annonçait. P11.5-d : la phrase vient du serveur
  // (`/api/rules`), qui la DÉRIVE de ce que la réimposition écrase vraiment ; il la redit à l'identique
  // dans la réponse d'une modification acceptée (`avertissement`).
  if (res && r && Number(r.managed) === 1 && avertissementOverlayRegle) {
    const av = document.createElement('div');
    av.textContent = avertissementOverlayRegle;
    res.appendChild(av);
  }
  peindreLaRequeteDePreuvesDuFormulaire(form, r);
  $(RF.name).focus();
}
// `P11.25-g` — LA RÈGLE OUVERTE ET SA REQUÊTE DE PREUVES DANS LE FORMULAIRE. Le bloc est en lecture seule (aucune route ne
// l'enregistre) ; son hôte `#rf-preuves` est posé une fois, avant la ligne d'actions, et vidé pour une règle qui n'en a pas.
let regleDuFormulaire = null;
function peindreLaRequeteDePreuvesDuFormulaire(form, r) {
  regleDuFormulaire = r || null;
  let hote = $('#rf-preuves');
  if (!hote) {
    hote = document.createElement('div'); hote.id = 'rf-preuves'; hote.className = 'rf-hint';
    const actions = Array.from(form.children || []).find(c => c.classList && c.classList.contains('rf-actions'));
    form.insertBefore(hote, actions || null);
  }
  const bloc = blocDeLaRequeteDePreuves(r);
  if (bloc) { bloc.open = true; bloc.setAttribute('open', ''); hote.replaceChildren(bloc); } else hote.replaceChildren();
}
// La requête envoyée à l'enregistrement : celle de la règle À L'OCTET quand la saisie ne la change pas (blancs de bord
// compris), sinon la saisie rognée. `rule_update` compare la requête et le type envoyés à ceux de la règle pour garder sa
// requête de preuves : une requête rognée par la console serait une requête changée, et la retirerait.
function requeteAEnvoyer(saisie) {
  const r = regleDuFormulaire;
  return r && S.editingRule === r.id && typeof r.query === 'string' && r.query.trim() === saisie ? r.query : saisie;
}
// P11.6-b — CE PANNEAU EST LA DESTINATION DES PORTES DE LA MATRICE ATT&CK. Lui seul sait ouvrir sa
// recherche et son formulaire ; il les POSE sur la matrice au chargement plutôt que d'être importé par
// elle (l'import inverse existe déjà, le refermer ferait un cycle).
// Ouvrir les règles d'une technique = poser la recherche partagée sur son identifiant : c'est le même
// chemin que la frappe d'un analyste, donc rien de neuf à maintenir, et l'inclusion de chaîne y retrouve
// les règles taguées par une sous-technique de celle-ci.
function ouvrirLesReglesDeLaTechnique(tid) {
  location.hash = 'detection';
  poserLaRechercheDesRegles(tid || '');
}
// Créer la règle qui couvrira une technique : le formulaire de création ordinaire, la technique déjà
// renseignée (et son indice de format rafraîchi, comme après une frappe).
function ouvrirLaCreationPourLaTechnique(tid) {
  location.hash = 'detection';
  openRuleForm(null);
  if ($(RF.mitre)) { $(RF.mitre).value = normMitre(tid); refreshMitreHint(); }
}
poserLesPortesDeTechnique({ regles: ouvrirLesReglesDeLaTechnique, creer: ouvrirLaCreationPourLaTechnique });

function closeRuleForm() {
  rendreLeFormulaireASaSection();                  // le formulaire rentre chez lui AVANT que le calque parte
  const ov = calqueDuFormulaireDeRegle; calqueDuFormulaireDeRegle = null;
  if (ov && ov.parentNode) ov.remove();            // rien de jetable ne survit à la fermeture
}
if ($('#rule-new')) $('#rule-new').onclick = () => openRuleForm(null);
if ($('#rf-cancel')) $('#rf-cancel').onclick = closeRuleForm;
// `P10.27-d` / `P10.28-t` — L'ESSAI D'UNE RÈGLE ET CELUI D'UN PARSEUR N'ÉCRIVENT RIEN (`rule_test_adhoc`, `parser_test`,
// daemon/src/handlers/detection.rs) : leur refus se dit par la face nommée d'un essai (`peindreLeRefusDUnEssai`,
// core.js) dans leur ligne de résultat, et leur résultat dans les deux langues. MESURÉ AVANT CE LOT (témoin 119d) : la
// ligne recevait `e.message` — « 403 lecture seule (rôle viewer) », « Failed to fetch » nu — ou le `{error}` servi en
// deux cents, collé sans un mot ; le résultat (« valeur = 3 -> déclencherait », « OK → … ») restait français sous
// `LANG='en'`. Le `{error}` servi en deux cents (motif vide, regex invalide, requête qui ne compile pas, SQL brut
// réservé) est un refus de l'essai, dit comme tel, cause entière.
// Les résultats COMPOSÉS (une valeur s'y colle) ont leurs faces ici ; les phrases entières (« écris une requête d'abord »,
// « aucune correspondance ») restent au lexique, posées par `textContent`.
const MOTS_DES_ESSAIS_DE_CONTENU = {
  regle_declencherait: { fr: 'valeur = {valeur} -> déclencherait', en: 'value = {valeur} -> would fire' },
  regle_ne_declenche_pas: { fr: 'valeur = {valeur} -> ne déclenche pas (seuil non franchi)', en: 'value = {valeur} -> does not fire (threshold not crossed)' },
  parseur_correspond: { fr: 'OK → {champs}', en: 'match → {champs}' },
};
const motDUnEssaiDeContenu = (cle, valeurs) => faceDansLaLangue(MOTS_DES_ESSAIS_DE_CONTENU[cle], valeurs);
// Nommés et exportés pour le harnais (témoin 119) : deux instances du module (une par langue) partagent le même bouton,
// et la dernière chargée prend son `onclick` — l'essai se joue donc sous SA langue par la fonction, pas par le nœud.
async function essayerLaRegleDuFormulaire() {
  const q = $(RF.query).value.trim(), res = $('#rf-result');
  effacerLeRefusDUnEssai(res);
  if (!q) { res.textContent = "écris une requête d'abord"; return; }
  res.textContent = '...';
  const body = { query: q, is_soql: $(RF.issoql).value === '1', op: $(RF.op).value, threshold: Number($(RF.threshold).value) || 0, window_s: Number($(RF.window).value) || 3600 };
  let j;
  try { j = await apiSend('/rule-test', 'POST', body); }
  catch (e) { peindreLeRefusDUnEssai(res, e); return; }
  res.title = (j && j.sql) || '';
  // Le `{error}` servi en deux cents est lu ICI, par un test séparé de celui du résultat (la garde des refus rendus comme
  // une absence le cherche dans le module) ; la forme partagée le peint, cause entière.
  const refuse = j && j.error != null ? unRefusServiEnDeuxCents(j) : null;
  if (refuse) { peindreLeRefusDUnEssai(res, refuse); return; }
  effacerLeRefusDUnEssai(res);
  res.textContent = motDUnEssaiDeContenu(j && j.fired ? 'regle_declencherait' : 'regle_ne_declenche_pas', { valeur: j ? j.value : '' });
}
if ($('#rf-test')) $('#rf-test').onclick = essayerLaRegleDuFormulaire;
// Nommé et exporté pour le harnais (témoin 185), comme l'essai : l'enregistrement se joue sous la langue de son instance.
async function enregistrerLaRegleDuFormulaire(e) {
  e.preventDefault();
  // normalise le tag MITRE (trim+upper) ; vide autorisé ; sinon doit matcher Txxxx[.yyy]
  const mitre = $(RF.mitre) ? normMitre($(RF.mitre).value) : '';
  if (mitre && !MITRE_RE.test(mitre)) { formMsg('#rf-result', 'MITRE invalide : format attendu Txxxx[.yyy] (ex T1110)', true); toast('MITRE invalide : format attendu Txxxx[.yyy] (ex T1110)', 'bad'); return; }
  const body = {
    name: $(RF.name).value.trim() || 'Règle',
    query: requeteAEnvoyer($(RF.query).value.trim()),   // `P11.25-g`
    // SQL brut réservé admin (garde-fou #2) : un non-admin envoie toujours GXQL (le serveur 403 sinon).
    is_soql: socIsAdmin() ? ($(RF.issoql).value === '1') : true,
    op: $(RF.op).value,
    threshold: Number($(RF.threshold).value) || 0,
    severity: Number($(RF.sev).value),
    interval_s: Number($(RF.interval).value) || 300,
    window_s: Number($(RF.window).value) || 3600,
    enabled: $(RF.enabled).checked,
    mitre,
    // #38 : tags de conformité (cadre[:contrôle], CSV) — le serveur normalise/valide le vocabulaire des cadres.
    compliance: $(RF.compliance) ? $(RF.compliance).value.trim() : '',
  };
  if (!body.query) { formMsg('#rf-result', 'Écris une requête (qui renvoie un nombre).', true); toast('Écris une requête (qui renvoie un nombre).', 'bad'); return; }
  // garde-fou #1 : le serveur VALIDE (GXQL compile / MITRE / …). Sur erreur -> {error} affiché, MODALE OUVERTE.
  if (!await contentSubmit(S.editingRule ? '/rules/' + S.editingRule : '/rules', body, '#rf-result')) return;
  closeRuleForm();
  announceCreated('rules', 'alerts', body.name, suiteDUnProducteurCree(body.enabled, body.interval_s, MOTS_DES_NOTES_DE_DETECTION.regle_off)); // P11.1-e, `P10.29-c`
  apresEnregistrementDUneRegle();
  renderCoverage(); // re-render la couverture après création/édition (le tag MITRE peut avoir changé)
}
if ($('#rule-form')) $('#rule-form').addEventListener('submit', enregistrerLaRegleDuFormulaire);
loadRules();
renderCoverage();
// Import Sigma en masse (admin) : câble le bouton « Importer un ruleset Sigma » + rafraîchisseur post-import
// (recharge la liste des règles, la couverture et la matrice ATT&CK -> la boucle « fermer les angles morts »).
initSigmaImport({ onImported: () => { loadRules(); renderCoverage(); loadAttackMatrix(); } });
// tri + pliage du panneau Règles (persistés)
(() => {
  const sortSel = $('#rule-sort'), collapse = $('#rule-collapse'), list = $('#rule-list');
  // P11.12-a : le champ de recherche partagé. Il REDESSINE (pas de rechargement) et se compose avec le tri.
  const champ = $('#rule-search');
  if (champ) { const poignee = champDeRecherche(champ, { auChangement: () => renderRules() }); rechercheDesRegles = poignee.valeur; poserLaRechercheDesRegles = poignee.poser; }
  // `P4.13-b` — LE TRI S'APPLIQUE, LA PERSISTANCE EST SEULEMENT TENTÉE, ET SON REFUS SE DIT. Nue,
  // l'écriture jetait `SecurityError` ENTRE la pose de `S.ruleSort` et `renderRules()` : mesuré le
  // 2026-08-30 sous `PLUME_HARNAIS_STOCKAGE_REFUSE=1`, `S.ruleSort` passait bien de `id` à `sev` mais
  // `#rule-list` n'était JAMAIS repeinte — le sélecteur annonçait « Sévérité ↓ » au-dessus d'une liste
  // restée dans l'ordre des identifiants. Le tri, lui, vit dans `S` : il s'applique donc sans stockage,
  // et seule sa mémoire d'un chargement à l'autre est perdue. L'avis vient EN DERNIER pour qu'il ne
  // s'interpose pas dans la chaîne, et il est dit parce qu'une capture vide ferait croire le choix retenu.
  if (sortSel) { sortSel.value = S.ruleSort; sortSel.onchange = () => { S.ruleSort = sortSel.value; const retenu = ecrireDansLeStockageDuSite('soc_rule_sort', S.ruleSort); renderRules(); if (!retenu) toast(LANG === 'en' ? 'Rule sort applied for this session only: this browser refuses site storage, so it will not be kept on the next load.' : "Tri des règles appliqué pour cette session seulement : ce navigateur refuse le stockage de site, il ne sera pas retenu au prochain chargement.", 'info', 5000); }; }
  deplierUnPanneauPersiste(collapse, list, 'soc_rule_open');
})();

// --- notifications multi-canal ---
const NFK = { name: '#nf-name', kind: '#nf-kind', url: '#nf-url', sev: '#nf-sev', config: '#nf-config', enabled: '#nf-enabled' };
// `P10.7-f` — LE DRAPEAU EST POSÉ PAR LA CHARGE ET LU PAR LE FORMULAIRE : la marque accessible de l'inertie
// se VOIT sur « + Nouveau canal », seul le point d'ouverture EMPÊCHE l'écriture.
let CANAUX_NON_LUS = false;
/* state: editingNotif -> S (state.js) */
async function loadNotifiers() {
  const wrap = $('#notif-list'); if (!wrap) return;
  // /api/notifiers est désormais admin-only (le token/mdp du canal n'est plus exposé). Un non-admin reçoit
  // 403 {error} -> la cause est ÉCRITE dans le panneau (P11.14-a) et la liste n'est pas remplacée par
  // `undefined` ; un refus ne se lit plus comme « aucun canal ».
  const d = await fetchInto(wrap, '/notifiers'); if (!d) return;
  // `P10.7-f` (rang 4) — UNE LISTE DE CANAUX NON LUE N'EST PAS « AUCUN CANAL ». Le démon sert, en 200,
  // `{notifiers: [], error: <cause>}` quand la lecture échoue (`corps_de_liste_illisible`,
  // daemon/src/handlers/notifiers.rs — ce site PANIQUAIT avant la vague b du rang quatre) : `fetchInto` ne
  // capte qu'une EXCEPTION, ce corps-là le traverse et `Array.isArray([])` est VRAI. Le texte de vide rendu
  // plus bas — « aucun canal - les alertes ne sont envoyées nulle part » — affirme que RIEN ne sort, alors
  // qu'un canal invisible continue d'émettre vers son webhook ; et il invite à en créer un second, qui
  // doublera les notifications de chaque alerte au lieu de les rétablir.
  if (d.error) {
    CANAUX_NON_LUS = true;
    const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px';
    const dit = document.createElement('span');
    dit.textContent = 'Canaux de notification NON LUS : le démon a refusé et en nomme la cause —';
    aveu.append(dit, ' « ' + String(d.error).trim() + ' »');
    wrap.replaceChildren(aveu);
    const neuf = $('#notif-new');
    if (neuf) { neuf.setAttribute('aria-disabled', 'true'); neuf.title = "Les canaux n'ont PAS été lus : en créer un ici, c'est peut-être en doubler un qui émet DÉJÀ et que cette lecture n'a pas pu rendre — chaque alerte partirait alors deux fois."; }
    return;
  }
  CANAUX_NON_LUS = false;
  const neuf = $('#notif-new');
  if (neuf) { neuf.removeAttribute('aria-disabled'); neuf.removeAttribute('title'); }
  const notifiers = Array.isArray(d.notifiers) ? d.notifiers : [];
  wrap.replaceChildren();
  if (!notifiers.length) { wrap.appendChild(muted('aucun canal - les alertes ne sont envoyées nulle part. Clique " + Nouveau canal ".')); return; }
  notifiers.forEach(n => wrap.appendChild(notifRow(n)));
}
// `P10.33-n` (reste console) — CE QU'UN ESSAI DE CANAL ÉTABLIT, DIT TEL QUEL. Depuis le démon de `P10.33-n` (`notifier_test`,
// daemon/src/handlers/notifiers.rs), l'essai sert `remis_au_service` (vrai SEULEMENT sur un succès réseau) et
// `accuse_de_lecture` (`inconnu`, `local`, `sans_objet` : jamais « lu ») à côté de `ok`, et la liste porte l'accusé.
// La console disait « envoyé » sur `ok` seul : un sujet sans abonné « réussit » pareil. Elle dit désormais la remise au
// service — ou l'échec — puis l'accusé, sans jamais dire que quelqu'un a lu ni reçu. Un canal LOCAL (`lookup`) n'a pas
// d'essai : `notify_send` n'y fait rien et le démon sert `{ok: false, remis_au_service: false, accuse_de_lecture: 'local'}` —
// la console le dit (« aucun essai »), sans fabriquer un échec d'URL ou de curl ni une remise qui n'a pas eu lieu. Un genre
// que le démon ne connaît pas (`notify_send` : `_ => false`, et la création l'accepte) est servi `sans_objet` : la console
// dit « genre de canal inconnu du démon », pas un échec d'URL ou de curl. La remise se lit sur `remis_au_service` SEUL,
// jamais sur `ok` : `ok` vrai sans remise n'est servi par aucun genre (le démon pose `remis = ok && genre réseau`), il
// tombe sur l'échec. Une réponse d'un démon ANTÉRIEUR
// (sans ces champs) garde l'affichage d'avant. Tout texte servi passe par `textContent` / `title`, jamais par du balisage.
const MOTS_DE_L_ACCUSE_D_UN_CANAL = {
  inconnu: { fr: 'lecture non vérifiable', en: 'read not verifiable' },
  local: { fr: 'local, vérifiable sur place', en: 'local, checkable on site' },
  sans_objet: { fr: 'sans objet', en: 'not applicable' },
};
const MOTS_DE_L_ESSAI_D_UN_CANAL = {
  remis: { fr: 'remis au service', en: 'handed to the service' },
  local: { fr: "aucun essai : un canal local n'émet rien, il écrit l'alerte dans sa table lookup", en: 'no test run: a local channel emits nothing, it writes the alert to its lookup table' },
  genre_inconnu: { fr: 'aucun essai : genre de canal inconnu du démon', en: 'no test run: channel kind unknown to the daemon' },
  echec: { fr: 'échec (vérifie URL / curl / config)', en: 'failed (check URL / curl / config)' },
  accuse: { fr: 'accusé : {accuse}', en: 'acknowledgement: {accuse}' },
};
// L'accusé servi, dans la langue : un code connu par son libellé, un code inconnu TEL QUEL (texte), rien s'il manque.
function motDeLAccuseDUnCanal(code) {
  if (typeof code !== 'string' || !code.trim()) return '';
  const connu = Object.prototype.hasOwnProperty.call(MOTS_DE_L_ACCUSE_D_UN_CANAL, code);
  return faceDansLaLangue(MOTS_DE_L_ESSAI_D_UN_CANAL.accuse, { accuse: connu ? faceDansLaLangue(MOTS_DE_L_ACCUSE_D_UN_CANAL[code]) : code.trim() });
}
// `P10.33-t` — LA PHRASE DE REMISE, DANS LA LANGUE DE L'ÉCRAN. Le démon sert sous `remise` une SEULE phrase, en français
// (`PHRASE_REMIS_AU_SERVICE_SANS_ACCUSE_DE_LECTURE`, daemon/src/handlers/notifiers.rs) ; l'infobulle la posait telle quelle
// sous l'anglais. Elle est reconnue ici par ÉGALITÉ EXACTE (le harnais relit la constante dans le démon et rougit si les
// deux textes divergent) et rendue dans la langue ; tout autre texte servi — démon plus récent, phrase modifiée — est
// rendu TEL QUEL, jamais deviné. Comme la phrase du démon, la face anglaise ne dit jamais que le message a été lu.
const MOTS_DE_LA_PHRASE_DE_REMISE_DU_DEMON = {
  fr: "Remis au service : il a accepté l'envoi. Aucun accusé de lecture n'existe pour ce canal — Plume ne sait pas si quelqu'un reçoit ou consulte ce message (un sujet sans abonné accepte une publication comme un autre).",
  en: 'Handed to the service: it accepted the sending. No read receipt exists for this channel — Plume does not know whether anyone receives or consults this message (a topic with no subscriber accepts a publication like any other).',
};
function phraseDeRemiseDansLaLangue(servie) {
  if (typeof servie !== 'string') return '';
  return servie === MOTS_DE_LA_PHRASE_DE_REMISE_DU_DEMON.fr ? faceDansLaLangue(MOTS_DE_LA_PHRASE_DE_REMISE_DU_DEMON) : servie;
}
// Le résultat d'un essai d'un démon qui sert `remis_au_service` (l'appelant garde la forme d'avant sinon).
function phraseDeLEssaiDUnCanal(x) {
  if (!x.remis_au_service && x.accuse_de_lecture === 'local') return faceDansLaLangue(MOTS_DE_L_ESSAI_D_UN_CANAL.local);
  if (!x.remis_au_service && x.accuse_de_lecture === 'sans_objet') return faceDansLaLangue(MOTS_DE_L_ESSAI_D_UN_CANAL.genre_inconnu);
  const verdict = faceDansLaLangue(x.remis_au_service ? MOTS_DE_L_ESSAI_D_UN_CANAL.remis : MOTS_DE_L_ESSAI_D_UN_CANAL.echec);
  const accuse = motDeLAccuseDUnCanal(x.accuse_de_lecture);
  return accuse ? verdict + ' — ' + accuse : verdict;
}
function notifRow(n) {
  const row = document.createElement('div'); row.className = 'rulerow';
  // COMMUTATEUR PARTAGÉ (`P11.13-c`) : ce que la bascule arme, c'est un ENVOI SORTANT à chaque alerte ; la
  // case nue ne disait ni le canal ni le seuil. `enabledSwitch` l'écrit à côté de l'interrupteur, dans les
  // deux états, et rétablit la case si le serveur refuse.
  const en = enabledSwitch({
    enabled: !!n.enabled, name: n.name, allowed: true, confirmOnEnable: false,
    consequence: 'chaque alerte de sévérité ' + sev(n.min_severity) + ' ou plus part vers ' + n.kind + (n.url ? ' (' + n.url + ')' : '') + ' ; OFF, plus aucune notification ne sort par ce canal',
    onToggle: (next) => (effacerLeRefusDUnGeste(puitsDesCanaux()), apiSend('/notifiers/' + n.id, 'POST', { enabled: next })),
    onRefus: (e) => peindreLeRefusDUnGeste(puitsDesCanaux(), e),
  });
  const name = document.createElement('span'); name.className = 'rulename'; name.textContent = n.name;
  const kind = document.createElement('code'); kind.className = 'rulecond'; kind.textContent = `${n.kind} >= ${sev(n.min_severity)}`;
  const meta = document.createElement('span'); meta.className = 'rulemeta muted'; meta.textContent = n.url || '(pas d\'URL)';
  // has_auth (miroir du has_secret des connecteurs) : le token/mdp n'est JAMAIS renvoyé -> simple indicateur.
  const auth = document.createElement('span'); auth.className = 'rulemeta muted';
  auth.textContent = n.has_auth ? '• auth' : '';
  if (n.has_auth) auth.title = 'credential enregistré (token ntfy / user:pass SMTP) — jamais réaffiché';
  const accuse = document.createElement('span'); accuse.className = 'rulemeta muted';   // `P10.33-n` (reste console) : l'accusé servi par la liste
  accuse.textContent = motDeLAccuseDUnCanal(n.accuse_de_lecture);
  // `P10.33-n` (reste console) : l'essai dit la remise et l'accusé ; un démon ANTÉRIEUR (sans `remis_au_service`) garde l'affichage d'avant.
  const test = document.createElement('button'); test.textContent = 'Tester';
  test.onclick = async () => {   // `P10.23-t` : la face nommée d'un essai, dans le puits des canaux
    const puits = puitsDesCanaux(), avant = commencerLEssaiDUneLigne(puits, meta);
    let j;
    try { j = await apiSend('/notifiers/' + n.id + '/test'); } catch (e) { refuserLEssaiDUneLigne(puits, meta, avant, e); return; }
    conclureLEssaiDUneLigne(puits, meta, avant, j, (x) => typeof x.ok === 'boolean', (x) => { if (typeof x.remis_au_service !== 'boolean') meta.textContent = x.ok ? 'envoyé' : 'échec (vérifie URL / curl / config)'; else meta.textContent = phraseDeLEssaiDUnCanal(x); meta.title = phraseDeRemiseDansLaLangue(x.remise); });
  };
  const edit = document.createElement('button'); edit.textContent = 'Éditer'; edit.onclick = () => openNotifForm(n);
  const del = document.createElement('button'); del.innerHTML = ic('x'); del.title = 'Supprimer le canal';
  del.onclick = async () => {
    if (!await confirmModal(faceDansLaLangue({ fr: 'Supprimer le canal "{nom}" ?', en: 'Delete the channel "{nom}"?' }, { nom: n.name }), { danger: true })) return;
    const puits = puitsDesCanaux(); effacerLeRefusDUnGeste(puits);
    try { await apiSend('/notifiers/' + n.id, 'DELETE'); } catch (e) { peindreLeRefusDUnGeste(puits, e); return; }
    loadNotifiers();
  };
  row.append(en, name, kind, meta, auth, accuse, test, edit, del);
  return row;
}
function openNotifForm(n) {
  // La MÊME phrase qu'au survol du bouton, jamais deux formulations du même refus. Éditer un canal SERVI
  // reste permis : cette ligne-là a été lue.
  if (CANAUX_NON_LUS && !n) { toast("Les canaux n'ont PAS été lus : en créer un ici, c'est peut-être en doubler un qui émet DÉJÀ et que cette lecture n'a pas pu rendre — chaque alerte partirait alors deux fois.", 'bad', 9000); return; }
  S.editingNotif = n ? n.id : null;
  $('#notif-form').classList.remove('hidden');
  $(NFK.name).value = n ? n.name : '';
  $(NFK.kind).value = n ? n.kind : 'ntfy';
  $(NFK.url).value = n ? n.url : '';
  $(NFK.sev).value = n ? n.min_severity : 2;
  // Le blob `config` (token ntfy / user:pass SMTP) n'est JAMAIS renvoyé par l'API (has_auth booléen seul).
  // À l'ÉDITION : champ vide -> laisser vide CONSERVE le credential existant ; saisir un JSON complet le REMPLACE.
  $(NFK.config).value = '';
  const cfgEl = $(NFK.config);
  if (cfgEl) cfgEl.placeholder = n
    ? (n.has_auth
        ? 'credential enregistré — laisse vide pour le conserver, ou saisis un JSON complet pour le remplacer'
        : '{"token":"..."} (ntfy) ou {"user":"...","pass":"..."} (SMTP) — aucun credential enregistré')
    : '{"token":"..."} (ntfy) ou {"user":"...","pass":"..."} (SMTP) — optionnel';
  $(NFK.enabled).checked = n ? n.enabled : true;
  $('#nf-result').textContent = '';
  $(NFK.name).focus();
}
if ($('#notif-new')) $('#notif-new').onclick = () => openNotifForm(null);
if ($('#nf-cancel')) $('#nf-cancel').onclick = () => $('#notif-form').classList.add('hidden');
// `P10.27-d` — LE GESTE DU FORMULAIRE D'UN CANAL, NOMMÉ ET EXPORTÉ (il était l'écouteur anonyme ci-dessous, sans capture).
// Un refus s'écrit dans le puits des canaux ; le formulaire reste ouvert, sa saisie (secret compris) gardée. `P10.29-k` —
// depuis `P10.28-q`, la création et la modification servent leurs refus en cinq cent trois NOMMÉ (le `BEGIN` refusé,
// `…_TRANSACTION_NON_OUVERTE`, puis le `COMMIT` refusé, « CANAL DE NOTIFICATION NON CRÉÉ / INCHANGÉ ») ; la création ne
// rend plus de deux cents `{error}`, dont la lecture reste ci-dessous : un refus servi ainsi n'est jamais un succès.
async function enregistrerLeCanalDuFormulaire(e) {
  if (e && typeof e.preventDefault === 'function') e.preventDefault();
  const cfgRaw = $(NFK.config).value.trim();
  if (cfgRaw) { try { JSON.parse(cfgRaw); } catch (_) { $('#nf-result').textContent = 'config JSON invalide'; return; } }
  const body = { name: $(NFK.name).value.trim() || 'Canal', kind: $(NFK.kind).value, url: $(NFK.url).value.trim(), min_severity: Number($(NFK.sev).value), enabled: $(NFK.enabled).checked };
  // config (secret) ré-envoyée UNIQUEMENT si (re)saisie -> omise = conserver l'existant côté serveur (comme les connecteurs).
  if (cfgRaw) body.config = cfgRaw;
  const puits = puitsDesCanaux(); effacerLeRefusDUnGeste(puits);
  let j;
  try { j = await apiSend(S.editingNotif ? '/notifiers/' + S.editingNotif : '/notifiers', 'POST', body); }
  catch (err) { peindreLeRefusDUnGeste(puits, err); return; }
  if (j && j.error) { peindreLeRefusDUnGeste(puits, unRefusServiEnDeuxCents(j)); return; }
  $('#notif-form').classList.add('hidden');
  loadNotifiers();
}
if ($('#notif-form')) $('#notif-form').addEventListener('submit', enregistrerLeCanalDuFormulaire);
loadNotifiers();

// --- parsers (registre modulaire d'extraction de champs à l'ingestion) ---
const PF = { name: '#pf-name', source: '#pf-source', pattern: '#pf-pattern', enabled: '#pf-enabled' };
/* state: editingParser -> S (state.js) */
// ouvre le formulaire parser : p = parser à modifier (édition), null = nouveau. Défauts modifiables, pas supprimables.
function openParserForm(p) {
  S.editingParser = p ? p.id : null;
  $('#parser-form').classList.remove('hidden');
  $(PF.name).value = p ? p.name : '';
  $(PF.source).value = p ? p.source : '*';
  $(PF.pattern).value = p ? p.pattern : '';
  $(PF.enabled).checked = p ? !!p.enabled : true;
  $('#pf-sample').value = ''; $('#pf-result').textContent = ''; $(PF.name).focus();
}
/* state: parserSort -> S (state.js) */
async function loadParsers() {
  const wrap = $('#parser-list'); if (!wrap) return;
  const d = await fetchInto(wrap, '/parsers'); if (!d) return;   // P11.14-a : la cause est écrite dans le panneau
  // `P10.7-f` — MÊME AVEU, MÊME GESTE, SUR LES PARSEURS. Le démon sert `{parsers: [], error: <cause>}` en
  // 200 (`corps_de_liste_illisible`, daemon/src/handlers/detection.rs) : `muted('aucun parser')` affirmerait
  // qu'aucune source n'est découpée en champs, donc que les recherches par champ sont vides PARCE QU'IL N'Y
  // A RIEN — alors que l'extraction, elle, tourne côté démon quoi que cette liste ait pu lire.
  if (d.error) {
    const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px';
    const dit = document.createElement('span');
    dit.textContent = 'Parseurs NON LUS : le démon a refusé et en nomme la cause —';
    aveu.append(dit, ' « ' + String(d.error).trim() + ' »');
    wrap.replaceChildren(aveu);
    return;
  }
  const parsers = d.parsers || [];
  if (S.parserSort === 'source') parsers.sort((a, b) => (a.source || '').localeCompare(b.source || '') || a.id - b.id);
  wrap.replaceChildren();
  if (!parsers.length) { wrap.appendChild(muted('aucun parser')); return; }
  // `P11.15-b` — MÊME FABRIQUE, MÊME DÉRIVATION : un parseur porte `source`, il se groupe par source. La
  // partition écrite à la main ici était la seconde copie de celle des règles ; le parseur sans source
  // n'est plus rangé sous un libellé écrit sur place, mais sous le groupe « sans source » que la fabrique
  // nomme pour toutes les vues, et il reste compté.
  const host = document.createElement('div');
  // `P11.18-m` — LA RECHERCHE PORTE SUR TOUT LE REGISTRE : `/api/parsers` rend la table entière, sans borne
  // ni pagination. Elle se compose avec le groupement par source — la partition est refaite sur les lignes
  // trouvées — et le texte cherché est celui de la ligne RENDUE (nom, source, motif d'extraction).
  pagedList(host, { mode: 'client', pageSize: 50, rows: parsers, renderRow: parserRow, group: { storeKey: 'soc_parser_collapsed' }, recherche: true });
  wrap.appendChild(host);
}
function parserRow(p) {
  const row = document.createElement('div'); row.className = 'rulerow';
  // #1c-toggle : (dés)activation ADMIN-only via /enabled (audité + persistant pour les overlays config.d).
  // COMMUTATEUR PARTAGÉ (`P11.13-c`) : ce que la bascule arme, c'est l'EXTRACTION DE CHAMPS sur une source ;
  // la case nue ne disait pas quels events perdent leurs champs quand elle retombe. Le refus au lecteur passe
  // par le même commutateur (`allowed` / `deniedReason`), il n'est plus une case grisée sans raison lisible.
  const en = enabledSwitch({
    enabled: !!p.enabled, name: p.name, allowed: socIsAdmin(), confirmOnEnable: false,
    consequence: 'les events de source=' + p.source + ' sont découpés en champs par ce parseur (choix persistant : il survit au reboot, même pour un overlay config.d) ; OFF, ils restent bruts et les recherches sur ces champs ne rendent plus rien',
    onToggle: (next) => (effacerLeRefusDUnGeste(puitsDesParseurs()), apiSend('/parsers/' + p.id + '/enabled', 'POST', { enabled: next })),
    onRefus: (e) => peindreLeRefusDUnGeste(puitsDesParseurs(), e),
  });
  const name = document.createElement('span'); name.className = 'rulename'; name.textContent = p.name + (p.builtin ? faceDansLaLangue({ fr: ' · défaut', en: ' · default' }) : '');
  const src = document.createElement('code'); src.className = 'rulecond'; src.textContent = 'source=' + p.source;
  const pat = document.createElement('span'); pat.className = 'rulemeta muted'; pat.textContent = p.pattern; pat.title = p.pattern;
  pat.style.cssText = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:44ch';
  name.appendChild(managedBadge(p.managed)); // origine du contenu (builtin/overlay/perso)
  row.append(en, name, src, pat);
  const edit = document.createElement('button'); edit.className = 'crud-btn'; edit.innerHTML = ic('pencil'); edit.title = 'Modifier';
  // MIROIR UX : éditer un parseur BASELINE (seed/builtin managed=0) est réservé admin (403 serveur).
  if (!socIsAdmin() && p.managed === 0) { edit.disabled = true; edit.title = 'parseur baseline (seed/builtin) : édition réservée à l\'administrateur'; }
  else edit.onclick = () => openParserForm(p);
  row.append(edit);
  // delete : managed=2 (perso) UNIQUEMENT ; builtin (managed=0)/overlay (managed=1) -> bouton grisé (se désactivent via la case).
  const del = document.createElement('button'); del.className = 'crud-btn'; del.innerHTML = ic('x'); del.title = 'Supprimer';
  if (gateDeleteBtn(del, p.managed)) del.onclick = async () => { if (await confirmModal(faceDansLaLangue({ fr: 'Supprimer le parser "{nom}" ?', en: 'Delete the parser "{nom}"?' }, { nom: p.name }), { danger: true })) { if (await contentDelete('/parsers/' + p.id, 'parseur', puitsDesParseurs())) loadParsers(); } };
  row.append(del);
  return row;
}
if ($('#parser-new')) $('#parser-new').onclick = () => openParserForm(null);
if ($('#pf-cancel')) $('#pf-cancel').onclick = () => $('#parser-form').classList.add('hidden');
async function essayerLeParseurDuFormulaire() {
  const res = $('#pf-result'); effacerLeRefusDUnEssai(res); res.textContent = '...';
  let j;
  try { j = await apiSend('/parser-test', 'POST', { pattern: $(PF.pattern).value, sample: $('#pf-sample').value }); }
  catch (e) { peindreLeRefusDUnEssai(res, e); return; }
  const refuse = j && j.error != null ? unRefusServiEnDeuxCents(j) : null;
  if (refuse) { peindreLeRefusDUnEssai(res, refuse); return; }
  effacerLeRefusDUnEssai(res);
  if (j && j.matched) res.textContent = motDUnEssaiDeContenu('parseur_correspond', { champs: JSON.stringify(j.fields) });
  else res.textContent = 'aucune correspondance';
}
if ($('#pf-test')) $('#pf-test').onclick = essayerLeParseurDuFormulaire;
// `P10.27-n` — LE REPARSE DIT SON REFUS PAR LA FORME PARTAGÉE, DANS LE PUITS DU PANNEAU. `parser_reparse`
// (daemon/src/handlers/detection.rs) rend, quand la base ne prend pas sa transaction, cinq cent trois
// `CAUSE_REPARSE_NON_APPLIQUE` : AUCUN event n'est modifié, et le geste se relance tel quel. MESURÉ AVANT CE LOT
// (témoin 117n) : un avis qui s'efface, « 503 {"error":"REPARSE NON APPLIQUÉ : la base n'a pas pris la transaction du
// reparse (BEGIN ou COMMIT refusé : verrou tenu, transaction d'un autre geste pendante » — le JSON brut coupé à deux
// cents caractères AVANT « AUCUN event n'a été modifié », la seule clause qui dit que rien n'a bougé ; « Failed to
// fetch » nu ; « réservé admin » dans un avis. Le refus s'écrit sous l'en-tête du panneau (un bouton d'en-tête n'a pas la
// place d'une cause entière), par la forme du point commun (`peindreLeRefusDUnGeste`, core.js). `P10.20-j` — le rôle (403)
// et une préparation du parcours refusée (503) arrivent désormais par un REJET, dits de même, sans écriture ; la lecture
// d'un `{error}` servi en deux cents reste, pour un corps qui en porterait un.
function puitsDuRefusDuReparse(btn) {
  const tete = btn && btn.closest ? btn.closest('.panelhead') : null;
  return tete && tete.parentNode ? puitsDuRefusDUnGeste(tete.parentNode, 'reparse', tete.nextElementSibling) : null;
}
// `P10.28-m` — L'ESSAI D'UN REPARSE DIT QU'IL A ÉTÉ INTERROMPU, ET SES MOTS ONT LEURS DEUX FACES. `parser_reparse`
// (daemon/src/handlers/detection.rs, `P10.7-f`) pose `interrompu` et `cause_scan` quand le budget a coupé le parcours :
// `scanned` et `matched` ne comptent alors que le PRÉFIXE lu, combien restent n'est pas connu, et relancer reprend.
// MESURÉ AVANT CE LOT (témoin 117n4, rejoué par le 118) : la confirmation annonçait « {m} / {n} events (30 j) seront
// ré-enrichis » comme un total, sans un mot de la coupure — et « Rien à ré-enrichir sur les {n} events des 30 derniers
// jours » affirmait une fenêtre entière qui n'avait pas été lue ; tous ces avis restaient français sous `LANG='en'`.
// La cause du démon est rendue ENTIÈRE, telle qu'il l'écrit.
// Les deux libellés du bouton (« ↻ calcul… », « ↻ application… ») sont des nœuds ENTIERS : le lexique les traduit déjà.
const MOTS_DU_REPARSE = {
  rien_a_reenrichir: {
    fr: 'Rien à ré-enrichir sur les {n} events des 30 derniers jours.',
    en: 'Nothing to re-enrich in the {n} events of the last 30 days.' },
  rien_dans_le_prefixe_lu: {
    fr: "Rien à ré-enrichir dans les {n} events LUS — le parcours a été INTERROMPU avant la fin des 30 derniers jours : le reste n'a pas été lu, et relancer le reprend. Le démon en nomme la cause — « {cause} »",
    en: 'Nothing to re-enrich in the {n} events READ — the scan was INTERRUPTED before the end of the last 30 days: the rest was not read, and running it again resumes it. The daemon names the cause — “{cause}”' },
  confirmation: {
    fr: "Réappliquer les parsers actifs : {m} / {n} events (30 j) seront ré-enrichis (sans écraser l'existant).",
    en: 'Reapply the active parsers: {m} / {n} events (30 d) will be re-enriched (without overwriting what is there).' },
  confirmation_du_prefixe_lu: {
    fr: "⚠ PARCOURS INTERROMPU : {m} / {n} ne comptent que les events LUS avant la coupure, pas les 30 jours entiers ; combien restent n'est pas connu. Relancer le reparse reprendra ce qui reste. Le démon en nomme la cause — « {cause} »",
    en: '⚠ SCAN INTERRUPTED: {m} / {n} count only the events READ before the cut, not the whole 30 days; how many remain is not known. Running the reparse again resumes what remains. The daemon names the cause — “{cause}”' },
  plafond_par_passe: {
    fr: '⚠ plafonné à {cap} écritures/passe — relance pour finir.',
    en: '⚠ capped at {cap} writes per pass — run it again to finish.' },
  continuer: { fr: 'Continuer ?', en: 'Continue?' },
  mis_a_jour: { fr: '{u} events mis à jour', en: '{u} events updated' },
  plafond_atteint: { fr: ' (plafond atteint, relance pour le reste)', en: ' (cap reached, run it again for the rest)' },
  ecriture_du_prefixe_lu: {
    fr: " — parcours INTERROMPU : seul le préfixe lu a été traité, relancer reprend ce qui reste. Le démon en nomme la cause — « {cause} »",
    en: ' — scan INTERRUPTED: only the prefix read was processed, running it again resumes what remains. The daemon names the cause — “{cause}”' },
};
const motDuReparse = (cle, valeurs) => Object.entries(valeurs || {})
  .reduce((t, [k, v]) => t.split('{' + k + '}').join(String(v)), LANG === 'en' ? MOTS_DU_REPARSE[cle].en : MOTS_DU_REPARSE[cle].fr);
// Le parcours a été coupé : le démon le dit par `interrompu`, et en nomme la cause (`cause_scan`, entière).
const parcoursInterrompu = (d) => !!(d && d.interrompu === true);
const causeDuParcours = (d) => String((d && d.cause_scan) || '').trim();
// rétroactif : dry-run (compte) -> confirmation -> écriture. N'écrase aucun champ déjà présent.
async function reparserLesEvenements() {
  const btn = $('#parser-reparse'); if (!btn) return;
  const puits = puitsDuRefusDuReparse(btn); effacerLeRefusDUnGeste(puits);
  btn.disabled = true; const lbl = btn.textContent; btn.textContent = '↻ calcul…';
  try {
    const d = await apiSend('/parsers/reparse', 'POST', { dry_run: true });
    if (d.error) { peindreLeRefusDUnGeste(puits, unRefusServiEnDeuxCents(d)); return; }
    if (!d.matched) {
      // Interrompu, l'avis porte la cause entière : il reste le temps de la lire.
      if (parcoursInterrompu(d)) toast(motDuReparse('rien_dans_le_prefixe_lu', { n: d.scanned, cause: causeDuParcours(d) }), 'info', 12000);
      else toast(motDuReparse('rien_a_reenrichir', { n: d.scanned }));
      return;
    }
    const coupure = parcoursInterrompu(d) ? ('\n\n' + motDuReparse('confirmation_du_prefixe_lu', { m: d.matched, n: d.scanned, cause: causeDuParcours(d) })) : '';
    const warn = d.truncated ? ('\n\n' + motDuReparse('plafond_par_passe', { cap: d.cap })) : '';
    if (!await confirmModal(motDuReparse('confirmation', { m: d.matched, n: d.scanned }) + coupure + warn + '\n\n' + motDuReparse('continuer'))) return;
    btn.textContent = '↻ application…';
    const r = await apiSend('/parsers/reparse', 'POST', {});
    if (r.error) { peindreLeRefusDUnGeste(puits, unRefusServiEnDeuxCents(r)); return; }
    toast(motDuReparse('mis_a_jour', { u: r.updated }) + (r.truncated ? motDuReparse('plafond_atteint') : '')
      + (parcoursInterrompu(r) ? motDuReparse('ecriture_du_prefixe_lu', { cause: causeDuParcours(r) }) : '.'), 'ok', parcoursInterrompu(r) ? 12000 : undefined);
  } catch (e) { peindreLeRefusDUnGeste(puits, e); } finally { btn.disabled = false; btn.textContent = lbl; }
}
if ($('#parser-reparse')) $('#parser-reparse').onclick = reparserLesEvenements;
if ($('#parser-form')) $('#parser-form').addEventListener('submit', async e => {
  e.preventDefault();
  const body = { name: $(PF.name).value.trim() || 'Parser', source: $(PF.source).value.trim() || '*', pattern: $(PF.pattern).value, enabled: $(PF.enabled).checked };
  if (!body.pattern) { formMsg('#pf-result', 'Écris un motif regex (avec des groupes nommés).', true); toast('Écris un motif regex (avec des groupes nommés).', 'bad'); return; }
  // garde-fou #1 : le serveur valide la regex (non vide / ≤1000 / compile). Erreur -> {error} affiché, formulaire OUVERT.
  if (!await contentSubmit(S.editingParser ? '/parsers/' + S.editingParser : '/parsers', body, '#pf-result')) return;
  S.editingParser = null;
  $('#parser-form').classList.add('hidden'); loadParsers();
});
loadParsers();
// tri + pliage du panneau Parsers (persistés)
(() => {
  const sortSel = $('#parser-sort'), collapse = $('#parser-collapse'), list = $('#parser-list');
  // `P4.13-b` — MÊME GESTE, MÊME MESURE QUE POUR LES RÈGLES (voir le bloc du tri des règles) : sous refus
  // de stockage, `S.parserSort` passait de `default` à `source` et `loadParsers()` n'était jamais appelée,
  // donc `#parser-list` gardait l'ordre précédent sous un sélecteur qui annonçait l'autre.
  if (sortSel) { sortSel.value = S.parserSort; sortSel.onchange = () => { S.parserSort = sortSel.value; const retenu = ecrireDansLeStockageDuSite('soc_parser_sort', S.parserSort); loadParsers(); if (!retenu) toast(LANG === 'en' ? 'Parser sort applied for this session only: this browser refuses site storage, so it will not be kept on the next load.' : 'Tri des parsers appliqué pour cette session seulement : ce navigateur refuse le stockage de site, il ne sera pas retenu au prochain chargement.', 'info', 5000); }; }
  deplierUnPanneauPersiste(collapse, list, 'soc_parser_open');
})();

// --- moteur de réponse () ---
// `P11.18-h` — CE QU'UNE ACTION OFFRE À LA RECHERCHE, LU SUR LA LIGNE ET NON DÉCIDÉ POUR CETTE VUE. Ce que
// `actionRow` rend est exactement ce qui se cherche : le GESTE et sa CIBLE — « où est le ban de 10.0.0.5 »
// est la question qu'on pose à une file de riposte —, l'HÔTE où il s'applique, l'ÉTAT tel que le démon le
// sert, puis la ligne de méta : le MOTIF et le RÉSULTAT.
// LA RÈGLE PRODUCTRICE N'EST PAS UN CHAMP, ET ELLE N'EST PAS RELUE ICI. La route ne sert aucun identifiant
// de règle ; le moteur de réponse inscrit son producteur DANS le motif sous la forme `famille:nom`, et
// c'est de là que la fabrique de liste tire l'axe « règle ». Le motif porte donc déjà le nom du groupe,
// mot pour mot : chercher l'en-tête d'un groupe cherche ses lignes, sans qu'une seconde lecture de la
// raison — qui pourrait diverger de celle de la fabrique — soit écrite dans ce panneau.
// CE QUI EN EST ÉCARTÉ, ET POURQUOI : les mots que la CONSOLE substitue à un état — « dry-run » / « RÉEL »
// pour un booléen, « central » pour un hôte absent. Ce sont des mots d'interface, pas des mots du
// registre ; les rendre cherchables ferait dépendre la recherche de la langue choisie, et la file de
// riposte se chercherait autrement en anglais qu'en français. La phrase rendue quand rien n'est trouvé
// NOMME donc ce sur quoi la recherche porte, pour que cette limite se lise au lieu de se deviner.
function texteCherchableDUneAction(a) {
  return texteCherchable([a && a.kind, a && a.target, a && a.host, a && a.status, a && a.reason, a && a.result]);
}
// La recherche courante de la file, et l'autre bout de la même poignée — même forme que le panneau des
// règles quelques centaines de lignes plus haut. Sans champ dans le document (test, rendu partiel), la
// recherche vaut la chaîne vide et la liste rend exactement comme avant.
let rechercheDesActions = () => '';
let poserLaRechercheDesActions = () => {};
// Dernière réponse servie par `/api/actions` — la RÉPONSE ENTIÈRE, pas ses seules lignes : la fenêtre, le
// nombre servi et le total borné sont ce qui décide de la portée que la recherche doit annoncer. La frappe
// REDESSINE, elle ne recharge pas : filtrer est une comparaison de chaînes sur des lignes déjà en mémoire,
// et une requête HTTP par caractère serait un coût réseau pour un travail local (même partage
// `charger`/`dessiner` que les règles et que la file d'alertes).
let actionsChargees = null;

// Les unités du sélecteur de la durée de ban (playbooks, et ban manuel ci-dessous), de la plus grande à la plus petite :
// une durée relue s'affiche dans la plus grande unité qui la divise EXACTEMENT ; sinon en secondes — jamais arrondie.
// Ce sont AUSSI les valeurs des `<option>` de `#pb-ban-unit` (web/index.html) : une option absente d'ici serait refusée
// à l'envoi, une unité d'ici sans option ne pourrait pas être relue (le témoin 170 confronte les deux ensembles).
const UNITES_DE_LA_DUREE_DE_BAN = [
  { s: 86400, un: { fr: 'jour', en: 'day' }, mots: { fr: 'jours', en: 'days' } },
  { s: 3600, un: { fr: 'heure', en: 'hour' }, mots: { fr: 'heures', en: 'hours' } },
  { s: 60, un: { fr: 'minute', en: 'minute' }, mots: { fr: 'minutes', en: 'minutes' } },
  { s: 1, un: { fr: 'seconde', en: 'second' }, mots: { fr: 'secondes', en: 'seconds' } },
];

// =================================================================================================
// `P11.25-a` (console) — LE BAN MANUEL, POSÉ PAR UN ADMINISTRATEUR, SOUS LE SECRET DES GESTES.
//
// Décision de l'exploitant du 2026-12-04 : un bouton de la console pose un ban manuel. `POST /api/netban` exige le droit
// d'administrateur ET le secret des gestes (`netban_add`, daemon/src/handlers/actions.rs). Le bloc n'est posé que pour un
// administrateur (`socIsAdmin`, fail-closed) — le démon refuse de toute façon ; le secret est demandé par l'aide commune
// (`avecLeSecretDesGestes`, web/core.js), jamais gardé, jamais écrit au document ni dans une adresse.
// LA CONSOLE DIT CE QUI TIENT, PAS CE QUI A ÉTÉ DEMANDÉ : l'issue servie (`issue_du_ban` : `pose`, `allonge`, `conserve`),
// l'échéance relue en base par le démon (`expires_ts`, `null` = sans fin), et, pour un ban conservé, l'auteur du ban qui
// tient — la réponse ne le porte pas : il est lu dans la liste (`GET /api/netban`) relue juste après la pose, sur la ligne
// de la même adresse et de la même échéance, et dit « non établi » quand la liste ne le désigne pas d'une seule ligne.
// Chaque refus a sa phrase ; la liste des bans est entière ou avouée (la clé `error` du corps est lue et dite).
// =================================================================================================
const MOTS_DU_BAN_MANUEL = {
  titre: { fr: 'Ban manuel — blocage HTTP natif', en: 'Manual ban — native HTTP block' },
  ouvrir: { fr: '+ Ban manuel', en: '+ Manual ban' },
  aide: {
    fr: "Bloque tout de suite une adresse au niveau HTTP, sans passer par la file d'approbation. Réservé à l'administrateur ; le démon exige en plus le secret des gestes. Un ban ne raccourcit jamais un ban en cours.",
    en: 'Blocks an address at the HTTP level right away, without going through the approval queue. Administrators only; the daemon also requires the gesture secret. A ban never shortens a ban in force.' },
  adresse: { fr: 'Adresse IP (IPv4 ou IPv6)', en: 'IP address (IPv4 or IPv6)' },
  duree: { fr: 'Durée (nombre entier)', en: 'Duration (whole number)' },
  unite: { fr: 'Unité de la durée, ou sans fin', en: 'Duration unit, or no end' },
  sans_fin: { fr: "sans fin (jusqu'à sa levée)", en: 'no end (until lifted)' },
  raison: { fr: 'Raison (optionnelle)', en: 'Reason (optional)' },
  poser: { fr: 'Poser le ban', en: 'Set the ban' },
  annuler: { fr: 'Annuler', en: 'Cancel' },
  adresse_requise: { fr: "BAN NON ENVOYÉ : l'adresse est requise. Rien n'est envoyé.", en: 'BAN NOT SENT: the address is required. Nothing is sent.' },
  duree_refusee: {
    fr: "BAN NON ENVOYÉ : « {valeur} » ({unite}) n'est pas une durée d'au moins une seconde en nombre entier ; choisissez « sans fin » pour un ban qui tient jusqu'à sa levée. Rien n'est envoyé.",
    en: 'BAN NOT SENT: “{valeur}” ({unite}) is not a whole-number duration of at least one second; choose “no end” for a ban that holds until it is lifted. Nothing is sent.' },
  // La confirmation partagée qui nomme la conséquence (`confirmWithConsequence`), avant la fenêtre du secret.
  confirmer_titre: { fr: 'Poser un ban manuel sur {ip}', en: 'Set a manual ban on {ip}' },
  confirmer_consequence: {
    fr: 'toute requête HTTP de {ip} vers ce démon est refusée pendant {duree} ; un ban plus long déjà en place est conservé.',
    en: 'every HTTP request from {ip} to this daemon is refused for {duree}; a longer ban already in place is kept.' },
  confirmer_consequence_sans_fin: {
    fr: "toute requête HTTP de {ip} vers ce démon est refusée sans fin, jusqu'à la levée du ban.",
    en: 'every HTTP request from {ip} to this daemon is refused with no end, until the ban is lifted.' },
  confirmation_annulee: { fr: "BAN NON ENVOYÉ : la confirmation a été annulée. Rien n'est envoyé.", en: 'BAN NOT SENT: the confirmation was cancelled. Nothing is sent.' },
  // Les trois issues servies, et ce qui n'en est aucune.
  pose: { fr: 'BAN POSÉ sur {ip} : il tient {echeance}.', en: 'BAN SET on {ip}: it holds {echeance}.' },
  allonge: { fr: 'BAN ALLONGÉ sur {ip} : un ban plus court tenait ; il tient désormais {echeance}.', en: 'BAN EXTENDED on {ip}: a shorter ban was in force; it now holds {echeance}.' },
  conserve: {
    fr: "BAN CONSERVÉ sur {ip}, RIEN N'A CHANGÉ : un ban au moins aussi long tient déjà {echeance}, posé par {auteur}. Un ban ne raccourcit jamais un ban en cours — pour raccourcir : lever puis reposer ; la console n'offre pas la levée, elle se fait par la route d'API DELETE /api/netban/{ip}, réservée à l'administrateur.",
    en: 'BAN KEPT on {ip}, NOTHING CHANGED: a ban at least as long already holds {echeance}, set by {auteur}. A ban never shortens a ban in force — to shorten: lift, then set again; the console does not offer lifting, it is done through the API route DELETE /api/netban/{ip}, reserved to administrators.' },
  issue_inconnue: {
    fr: "Réponse du démon NON RECONNUE pour {ip} (issue servie : {issue}) : rien ici n'établit ce qui tient — relire la liste ci-dessous avant de rejouer le geste.",
    en: 'Daemon answer NOT RECOGNISED for {ip} (served outcome: {issue}): nothing here establishes what holds — read the list below before replaying the action.' },
  issue_absente: { fr: 'aucune', en: 'none' },
  jusqu_au: { fr: "jusqu'au {date}", en: 'until {date}' },
  echeance_sans_fin: { fr: "sans fin, jusqu'à sa levée", en: 'with no end, until lifted' },
  echeance_non_servie: { fr: "jusqu'à une échéance que le démon n'a pas servie", en: 'until a deadline the daemon did not serve' },
  adresse_non_servie: { fr: '(adresse non servie)', en: '(address not served)' },
  auteur_non_servi: { fr: '(auteur non servi)', en: '(author not served)' },
  auteur_non_etabli: { fr: "un auteur que la liste relue n'établit pas", en: 'an author the reloaded list does not establish' },
  trace_manquante: {
    fr: "Ban EN PLACE, mais SANS TRACE D'AUDIT : le blocage tient, la ligne du registre tamper-evident qui l'atteste manque — ne reposez pas le ban pour l'écrire. Le démon en nomme la cause —",
    en: 'Ban IN PLACE, but WITHOUT AUDIT TRACE: the block holds, the tamper-evident ledger line attesting it is missing — do not set the ban again to write it. The daemon names the cause —' },
  // Les refus propres à la pose (les autres causes du secret gardent la face commune, frein et délai compris).
  refus_adresse: {
    fr: "BAN REFUSÉ, RIEN N'A CHANGÉ : le démon refuse cette adresse (illisible, protégée, ou sous un engagement autorisé). Le démon en nomme la cause —",
    en: 'BAN REFUSED, NOTHING CHANGED: the daemon refuses this address (unreadable, protected, or under an authorised engagement). The daemon names the cause —' },
  refus_plafond: {
    fr: "BAN REFUSÉ, RIEN N'A CHANGÉ : le store des bans est plein — lever un ban, ou bloquer en amont (pare-feu, CDN). Le démon en nomme la cause —",
    en: 'BAN REFUSED, NOTHING CHANGED: the ban store is full — lift a ban, or block upstream (firewall, CDN). The daemon names the cause —' },
  refus_non_arme: {
    fr: "BAN NON POSÉ : la base n'a pas pris l'écriture, l'adresse N'EST PAS bloquée — réessayer. Le démon en nomme la cause —",
    en: 'BAN NOT SET: the database did not take the write, the address is NOT blocked — try again. The daemon names the cause —' },
  refus_droit: {
    fr: "BAN REFUSÉ, RIEN N'A CHANGÉ : la pose d'un ban est réservée à l'administrateur. Le démon en nomme la cause —",
    en: 'BAN REFUSED, NOTHING CHANGED: setting a ban is reserved to administrators. The daemon names the cause —' },
  secret_absent: {
    fr: "BAN REFUSÉ, RIEN N'A CHANGÉ : le démon exige le secret des gestes pour couper un accès, et il n'est pas arrivé avec la demande. Le démon en nomme la cause —",
    en: 'BAN REFUSED, NOTHING CHANGED: the daemon requires the gesture secret to cut off access, and it did not arrive with the request. The daemon names the cause —' },
  // La liste des bans (`GET /api/netban`).
  liste_titre: { fr: 'Bans enregistrés (blocage HTTP natif)', en: 'Recorded bans (native HTTP block)' },
  liste_objet: { fr: 'Liste des bans', en: 'Ban list' },
  liste_vide: { fr: 'aucun ban enregistré', en: 'no ban recorded' },
  liste_non_lue: { fr: 'Liste des bans NON LUE : le démon en nomme la cause —', en: 'Ban list NOT READ: the daemon names the cause —' },
  liste_forme: { fr: 'Liste des bans NON LUE : la réponse ne porte pas de liste de bans.', en: 'Ban list NOT READ: the answer carries no list of bans.' },
  liste_tronquee: {
    fr: 'La base porte plus de bans que le store live n\'en charge (plafond {cap}) : certains bans listés ne bloquent PAS.',
    en: 'The database holds more bans than the live store loads (cap {cap}): some listed bans do NOT block.' },
  ligne: { fr: '{ip} · {echeance} · posé par {auteur} · raison : {raison}', en: '{ip} · {echeance} · set by {auteur} · reason: {raison}' },
  echu: { fr: 'échu le {date}', en: 'expired on {date}' },
  sans_raison: { fr: '(sans raison)', en: '(no reason)' },
};
const motDuBanManuel = (cle, valeurs) => faceDansLaLangue(MOTS_DU_BAN_MANUEL[cle], valeurs);
const UNITE_SANS_FIN_DU_BAN_MANUEL = 'sans-fin';
const ISSUES_DU_BAN_MANUEL = ['pose', 'allonge', 'conserve'];

// La saisie -> `{ corps }` à envoyer, ou `{ refus }` (dit, rien envoyé). « Sans fin » envoie le corps SANS `ttl_s` : c'est le
// ban permanent du démon, choisi en clair ; une durée vide ou non entière n'est jamais lue comme « sans fin ».
function lireLeBanManuel(ipSaisie, valeurSaisie, uniteSaisie, raisonSaisie) {
  const ip = String(ipSaisie ?? '').trim();
  if (!ip) return { refus: motDuBanManuel('adresse_requise') };
  const corps = { ip };
  const raison = String(raisonSaisie ?? '').trim();
  if (raison) corps.reason = raison;
  if (uniteSaisie === UNITE_SANS_FIN_DU_BAN_MANUEL) return { corps };
  const unite = UNITES_DE_LA_DUREE_DE_BAN.find(u => String(u.s) === String(uniteSaisie ?? ''));
  const brut = String(valeurSaisie ?? '').trim();
  const total = unite && /^[0-9]+$/.test(brut) ? Number(brut) * unite.s : NaN;
  if (!Number.isSafeInteger(total) || total < 1) {
    return { refus: motDuBanManuel('duree_refusee', { valeur: brut, unite: unite ? faceDansLaLangue(unite.mots) : String(uniteSaisie ?? '') }) };
  }
  corps.ttl_s = total;
  return { corps, duree: brut + ' ' + faceDansLaLangue(unite.mots) };
}

// L'échéance SERVIE, dite : `null` = sans fin ; un entier = la date ; absente ou d'une autre forme = non servie.
function echeanceDuBanManuel(porteur, maintenant) {
  if (!porteur || !Object.prototype.hasOwnProperty.call(porteur, 'expires_ts')) return motDuBanManuel('echeance_non_servie');
  const e = porteur.expires_ts;
  if (e === null) return motDuBanManuel('echeance_sans_fin');
  if (!Number.isSafeInteger(e)) return motDuBanManuel('echeance_non_servie');
  return Number.isSafeInteger(maintenant) && e <= maintenant ? motDuBanManuel('echu', { date: fmtTs(e) }) : motDuBanManuel('jusqu_au', { date: fmtTs(e) });
}

// L'auteur du ban qui TIENT : la seule ligne de la liste relue qui porte la même adresse et la même échéance.
function auteurDuBanQuiTient(j, liste) {
  // Une liste NON LUE (`null` rendu par `chargerLaListeDesBans`, ou un corps qui porte `error`) n'établit pas l'auteur ;
  // une réponse sans tableau de bans non plus. Deux faits distincts, dits par la même face : « non établi », jamais un vide.
  if (!liste || liste.error) return motDuBanManuel('auteur_non_etabli');
  if (!Array.isArray(liste.bans)) return motDuBanManuel('auteur_non_etabli');
  const memes = liste.bans.filter(b => b && b.ip === j.ip && b.expires_ts === j.expires_ts);
  if (memes.length !== 1) return motDuBanManuel('auteur_non_etabli');
  const auteur = typeof memes[0].created_by === 'string' ? memes[0].created_by.trim() : '';
  return auteur || motDuBanManuel('auteur_non_servi');
}

// La réponse d'une pose -> `{ issue, phrase }`. Une issue hors des trois, ou un `ok` qui n'est pas `true`, n'est PAS un succès.
function direLIssueDuBanManuel(j, liste) {
  const ip = j && typeof j.ip === 'string' && j.ip.trim() ? j.ip.trim() : motDuBanManuel('adresse_non_servie');
  const issue = j ? j.issue_du_ban : undefined;
  if (!j || j.ok !== true || !ISSUES_DU_BAN_MANUEL.includes(issue)) {
    return { issue: 'issue_inconnue', phrase: motDuBanManuel('issue_inconnue', { ip, issue: issue === undefined || issue === null ? motDuBanManuel('issue_absente') : String(issue) }) };
  }
  const echeance = echeanceDuBanManuel(j);
  if (issue === 'conserve') return { issue, phrase: motDuBanManuel('conserve', { ip, echeance, auteur: auteurDuBanQuiTient(j, liste) }) };
  return { issue, phrase: motDuBanManuel(issue, { ip, echeance }) };
}

// Peint le refus d'une pose au puits de l'issue : la face, puis la cause servie dans un second nœud (sauf le secret non
// saisi, qui n'a pas de réponse). `data-refus-du-ban-manuel` porte la nature (marque de pose, aucune règle de style ne la
// vise). Les causes du secret sont lues d'abord (le secret non saisi n'a pas de réponse, et garde sa face). UNE SEULE garde
// décide ensuite qu'une réponse ne vient pas du démon (`cadreDUneReponseQuiNeVientPasDuDemon` : passerelle, quel que soit
// son statut, ou demande qui n'a pas abouti) : elle ne reçoit alors aucune nature propre, donc jamais le cadre « le démon
// en nomme la cause » ni le corps reçu — la forme partagée du refus d'un geste la dit. Sans cette garde, une page de
// passerelle en cinq cent trois ou en quatre cents serait lue comme l'écriture non faite ou l'adresse refusée.
function peindreLeRefusDuBanManuel(puits, e) {
  const duSecret = natureDuRefusDuSecretDesGestes(e);
  let nature = duSecret === 'secret_des_gestes_absent' ? 'secret_absent' : duSecret;
  if (!nature && !cadreDUneReponseQuiNeVientPasDuDemon(e)) {
    nature = leRefusEstCeluiDuRole(e) ? 'refus_droit'
      : e.statutDuRefus === 400 ? 'refus_adresse'
        : e.statutDuRefus === 507 ? 'refus_plafond'
          : e.statutDuRefus === 503 ? 'refus_non_arme' : '';
  }
  if (!nature) {
    peindreLeRefusDUnGeste(puits, e);
    puits.className = 'bad'; delete puits.dataset.issueDuBanManuel;
    puits.dataset.refusDuBanManuel = 'forme_partagee';
    return 'forme_partagee';
  }
  const dit = document.createElement('span');
  dit.textContent = MOTS_DU_BAN_MANUEL[nature] ? motDuBanManuel(nature) : motDuRefusDuSecretDesGestes(nature, e.delaiDuRefus);
  if (nature === 'secret_des_gestes_non_saisi') puits.replaceChildren(dit);
  else puits.replaceChildren(dit, document.createTextNode(' « ' + phraseDuRefusDuDemon(e).trim() + ' »'));
  puits.className = 'bad';
  puits.dataset.refusDuBanManuel = nature;
  delete puits.dataset.issueDuBanManuel;
  puits.hidden = false;
  return nature;
}

// La liste des bans, entière ou avouée, peinte dans `hote`. Rend le corps lu, ou `null` (non lue : dit dans l'hôte).
async function chargerLaListeDesBans(hote) {
  if (!hote) return null;
  let d;
  try { d = await api('/netban'); }
  catch (e) {
    hote.replaceChildren(noeudDuRefusDUneLecture(e, motDuBanManuel('liste_objet'), 'bad'));   // la face partagée d'une lecture refusée
    hote.dataset.listeDesBans = 'non_lue';
    return null;
  }
  if (d && d.error) {
    const aveu = document.createElement('div'); aveu.className = 'bad';
    const dit = document.createElement('span'); dit.textContent = motDuBanManuel('liste_non_lue');
    aveu.append(dit, ' « ' + String(d.error).trim() + ' »');
    hote.replaceChildren(aveu);
    hote.dataset.listeDesBans = 'non_lue';
    return null;
  }
  if (!d || !Array.isArray(d.bans)) {
    const aveu = document.createElement('div'); aveu.className = 'bad';
    aveu.textContent = motDuBanManuel('liste_forme');
    hote.replaceChildren(aveu);
    hote.dataset.listeDesBans = 'non_lue';
    return null;
  }
  const titre = document.createElement('div'); titre.className = 'subh';
  titre.textContent = motDuBanManuel('liste_titre');
  const noeuds = [titre];
  if (d.tronque === true) {
    const t = document.createElement('div'); t.className = 'bad';
    t.textContent = motDuBanManuel('liste_tronquee', { cap: Number.isSafeInteger(d.cap) ? String(d.cap) : '?' });
    noeuds.push(t);
  }
  const maintenant = Math.floor(Date.now() / 1000);
  if (!d.bans.length) noeuds.push(muted(motDuBanManuel('liste_vide')));
  for (const b of d.bans) {
    const ligne = document.createElement('div'); ligne.className = 'muted';
    const ip = b && typeof b.ip === 'string' && b.ip.trim() ? b.ip.trim() : motDuBanManuel('adresse_non_servie');
    const auteur = b && typeof b.created_by === 'string' && b.created_by.trim() ? b.created_by.trim() : motDuBanManuel('auteur_non_servi');
    const raison = b && typeof b.reason === 'string' && b.reason.trim() ? b.reason.trim() : motDuBanManuel('sans_raison');
    ligne.textContent = motDuBanManuel('ligne', { ip, echeance: echeanceDuBanManuel(b, maintenant), auteur, raison });
    ligne.dataset.banListe = ip;
    noeuds.push(ligne);
  }
  hote.replaceChildren(...noeuds);
  hote.dataset.listeDesBans = 'lue';
  return d;
}

// Le geste : lire la saisie, demander le secret, poser, relire la liste, dire l'issue (ou le refus). `f` porte les
// champs, le puits de l'issue et l'hôte de la liste du bloc (`peindreLeBanManuel`).
async function poserLeBanManuel(f) {
  const { puits, hoteListe } = f;
  puits.hidden = true; puits.replaceChildren(); delete puits.dataset.refusDuBanManuel; delete puits.dataset.issueDuBanManuel;
  const lu = lireLeBanManuel(f.ip.value, f.duree.value, f.unite.value, f.raison.value);
  if (lu.refus) {
    puits.className = 'bad'; puits.textContent = lu.refus; puits.dataset.refusDuBanManuel = 'saisie'; puits.hidden = false;
    return null;
  }
  const ip = lu.corps.ip;
  const consequence = lu.duree ? motDuBanManuel('confirmer_consequence', { ip, duree: lu.duree }) : motDuBanManuel('confirmer_consequence_sans_fin', { ip });
  if (!await confirmWithConsequence(motDuBanManuel('confirmer_titre', { ip }), consequence, { okText: motDuBanManuel('poser') })) {
    puits.className = 'bad'; puits.textContent = motDuBanManuel('confirmation_annulee'); puits.dataset.refusDuBanManuel = 'confirmation_annulee'; puits.hidden = false;
    return null;
  }
  let j;
  try { j = await avecLeSecretDesGestes('poser_un_ban_manuel', (entetes) => apiSend('/netban', 'POST', lu.corps, entetes)); }
  catch (e) { peindreLeRefusDuBanManuel(puits, e); return null; }
  const liste = await chargerLaListeDesBans(hoteListe);
  const dit = direLIssueDuBanManuel(j, liste);
  const face = document.createElement('span'); face.textContent = dit.phrase;
  puits.replaceChildren(face);
  puits.className = dit.issue === 'issue_inconnue' ? 'bad' : 'ok';
  puits.dataset.issueDuBanManuel = dit.issue;
  const sansMaillon = causeDeLaTraceManquante(j);
  if (sansMaillon) puits.append(' ', aveuDUneTraceManquante(motDuBanManuel('trace_manquante'), sansMaillon, 'span'));
  puits.hidden = false;
  if (dit.issue !== 'issue_inconnue') { f.ip.value = ''; f.raison.value = ''; }
  return dit.issue;
}

// Le bloc, posé dans le panneau des actions pour un ADMINISTRATEUR seul ; retiré pour tout autre rôle. Retrouvé par sa
// marque au chargement suivant : il n'est construit qu'une fois et garde sa saisie.
function peindreLeBanManuel(panneau) {
  if (!panneau) return null;
  const present = [...(panneau.children || [])].find(n => n.dataset && n.dataset.banManuel === '1') || null;
  if (!socIsAdmin()) { if (present) present.remove(); return null; }
  if (present) return present;
  const bloc = document.createElement('div'); bloc.dataset.banManuel = '1';
  const tete = document.createElement('div'); tete.className = 'subh';
  const titre = document.createElement('span'); titre.textContent = motDuBanManuel('titre');
  const ouvrir = document.createElement('button'); ouvrir.type = 'button';
  ouvrir.className = 'btn btn-sm'; ouvrir.textContent = motDuBanManuel('ouvrir'); ouvrir.dataset.ouvrirLeBanManuel = '1';
  tete.append(titre, ouvrir);
  const aide = muted(motDuBanManuel('aide'));
  const form = document.createElement('form'); form.className = 'ruleform hidden';
  const rangee = document.createElement('div'); rangee.className = 'rf-row';
  const etiquette = (mot, controle) => { const l = document.createElement('label'); const s = document.createElement('span'); s.textContent = mot; l.append(s, ' ', controle); return l; };
  const ip = document.createElement('input');
  ip.className = 'field'; ip.type = 'text'; ip.spellcheck = false; ip.dataset.champDuBan = 'ip'; ip.setAttribute('aria-label', motDuBanManuel('adresse'));
  const duree = document.createElement('input');
  duree.className = 'field'; duree.type = 'text'; duree.inputMode = 'numeric'; duree.dataset.champDuBan = 'duree'; duree.value = '1'; duree.setAttribute('aria-label', motDuBanManuel('duree'));
  const unite = document.createElement('select');
  unite.className = 'field'; unite.dataset.champDuBan = 'unite'; unite.setAttribute('aria-label', motDuBanManuel('unite'));
  for (const u of UNITES_DE_LA_DUREE_DE_BAN) { const o = document.createElement('option'); o.value = String(u.s); o.textContent = faceDansLaLangue(u.mots); unite.appendChild(o); }
  const sansFin = document.createElement('option'); sansFin.value = UNITE_SANS_FIN_DU_BAN_MANUEL; sansFin.textContent = motDuBanManuel('sans_fin'); unite.appendChild(sansFin);
  unite.value = '3600';
  unite.onchange = () => { duree.disabled = unite.value === UNITE_SANS_FIN_DU_BAN_MANUEL; };
  rangee.append(etiquette(motDuBanManuel('adresse'), ip), etiquette(motDuBanManuel('duree'), duree), unite);
  const raison = document.createElement('input');
  raison.className = 'field'; raison.type = 'text'; raison.dataset.champDuBan = 'raison'; raison.placeholder = motDuBanManuel('raison'); raison.setAttribute('aria-label', motDuBanManuel('raison'));
  const actions = document.createElement('div'); actions.className = 'rf-actions';
  const poser = document.createElement('button'); poser.type = 'submit';
  poser.className = 'btn btn-primary'; poser.textContent = motDuBanManuel('poser');
  const annuler = document.createElement('button'); annuler.type = 'button';
  annuler.className = 'btn'; annuler.textContent = motDuBanManuel('annuler');
  actions.append(poser, annuler);
  const puits = document.createElement('div'); puits.hidden = true; puits.setAttribute('role', 'status'); puits.dataset.issueDuBanManuelPuits = '1';
  form.append(rangee, raison, actions, puits);
  const hoteListe = document.createElement('div'); hoteListe.dataset.listeDesBansHote = '1'; hoteListe.hidden = true;
  bloc.append(tete, aide, form, hoteListe);
  ouvrir.onclick = () => { form.classList.remove('hidden'); hoteListe.hidden = false; if (typeof ip.focus === 'function') ip.focus(); return chargerLaListeDesBans(hoteListe); };
  annuler.onclick = () => { form.classList.add('hidden'); hoteListe.hidden = true; };
  form.onsubmit = (e) => { e.preventDefault(); return poserLeBanManuel({ ip, duree, unite, raison, puits, hoteListe }); };
  panneau.appendChild(bloc);
  return bloc;
}

async function loadActions() {
  const wrap = $('#act-list'); if (!wrap) return;
  peindreLeBanManuel($('#actions-panel'));   // `P11.25-a` : le ban manuel, posé pour un administrateur seul
  const d = await fetchInto(wrap, '/actions'); if (!d) return;   // P11.14-a : la cause est écrite dans le panneau
  // `P10.20-a` — UNE FILE D'ACTIONS NON LUE N'EST PAS UNE FILE VIDE. La route passe par le corps de liste
  // bornée partagé (`liste_bornee::corps`, daemon/src/handlers/actions.rs) : sur lecture ratée elle sert,
  // en 200, `{actions: [], served: 0, window, total, error: <cause>}`. `fetchInto` ne rend `null` que sur
  // un rejet d'`api()`, c'est-à-dire sur `!r.ok` — la cause arrivait donc dans un corps lu comme un succès,
  // et `d.actions || []` en refaisait une absence : la file des réponses EN ATTENTE D'APPROBATION se
  // présentait vide, ce qui se lit « rien ne demande votre décision ». L'AVEU EST LU AVANT
  // `actionsChargees` : une lecture ratée n'écrase pas la file réellement lue au chargement précédent.
  if (d.error) {
    const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px';
    const dit = document.createElement('span');
    dit.textContent = "File d'actions NON LUE : le démon a refusé et en nomme la cause —";
    aveu.append(dit, ' « ' + String(d.error).trim() + ' »');
    wrap.replaceChildren(aveu);
    return;
  }
  actionsChargees = d;
  dessinerLesActions();
}
// `P11.18-h` — UNE ACTION QU'ON VIENT DE CRÉER DOIT SE VOIR. Une recherche posée n'a aucune raison de
// contenir la ligne qu'on vient d'écrire : le geste réussirait et la file n'en montrerait rien — un succès
// invisible, la famille de défauts que cette campagne poursuit. La recherche est donc vidée à la CRÉATION,
// et d'elle seule : approuver ou annuler travaille DANS le sous-ensemble qu'on regarde, et l'en éjecter
// ferait perdre sa place à l'exploitant au milieu d'un tri de file.
function apresCreationDUneAction() {
  poserLaRechercheDesActions('');
  return loadActions();
}
// LE DESSIN, sur une réponse DÉJÀ servie. Séparé du chargement pour la recherche, et c'est aussi ce qui le
// rend jugeable sans réseau.
function dessinerLesActions() {
  const wrap = $('#act-list'); const d = actionsChargees;
  if (!wrap || !d) return;
  const actions = d.actions || [];
  wrap.replaceChildren();
  // `P11.17-e` — UNE LISTE VIDE N'EST PAS TOUJOURS UNE FILE VIDE. Le démon rend désormais, à côté des
  // lignes, le TOTAL du registre (borné) : si le registre en compte et qu'aucune ligne n'est arrivée,
  // « aucune action » serait FAUX — et sur la file des gestes de riposte, l'erreur va alors dans le sens
  // dangereux. La vue dit ce qu'elle sait, et rien de plus.
  if (!actions.length) { wrap.appendChild(muted(typeof d.total === 'number' && d.total > 0 ? MOT_ACTIONS_ILLISIBLES : 'aucune action')); return; }
  // tri : pending d'abord, puis récence (done_ts desc). Il ordonne les lignes DANS chaque groupe.
  const PRANK = { pending: 0, approved: 1 };
  actions.sort((a, b) => ((PRANK[a.status] ?? 2) - (PRANK[b.status] ?? 2)) || ((b.done_ts || 0) - (a.done_ts || 0)));
  // `P11.15-b` puis `P11.17-e` — CE QUE CETTE LISTE COUVRE, DIT AVANT D'ÊTRE LUE. Le compte des en-têtes
  // était celui des lignes SERVIES et non celui du registre ; présenter l'un pour l'autre fait lire « il y
  // a N actions » là où il y en a peut-être mille. La phrase de `P11.15-b` était un PANSEMENT — la vue
  // disait ce qu'elle savait faute de total. Le remède est en amont : la route rend le total, borné et
  // annoncé comme tel, et la vue écrit « tant sur tant ».
  wrap.appendChild(muted(motDeLaBorneDesActions(d)));
  // `P11.18-h` — LA RECHERCHE SE COMPOSE AVEC LE REGROUPEMENT AU LIEU DE LE DÉFAIRE. Les deux panneaux qui
  // portaient déjà la recherche rendent une liste PLATE dès qu'elle est posée, et pour une raison écrite :
  // chez eux une correspondance tombée dans une section repliée serait INVISIBLE (les règles) ou même pas
  // chargée (les groupes d'alertes, dont chaque dépli est une requête). Ici ni l'un ni l'autre : les lignes
  // sont toutes en mémoire, et l'en-tête d'un groupe ANNONCE SON COMPTE — un groupe replié qui affiche « 3 »
  // ne cache pas ses correspondances, il les résume. Défaire le regroupement ferait donc perdre la lecture
  // par règle productrice au moment précis où l'on cherche une règle. La partition est refaite sur les
  // lignes TROUVÉES : un groupe sans correspondance disparaît, et le compte de chaque en-tête est celui
  // des lignes retenues.
  const requete = rechercheDesActions();
  const trouvees = requete ? filtrerParRecherche(actions, requete, texteCherchableDUneAction) : actions;
  // `P10.20-q` — LES REFUS RETENUS SONT RAPPORTÉS AUX LIGNES QUE CE DESSIN VA RENDRE, pas à celles que
  // la route a servies : une ligne que la recherche écarte n'est pas à l'écran, et y poser un aveu
  // reviendrait à le taire.
  reposerLesRefusDeRiposte(trouvees);
  if (requete) {
    // Une liste qui cache des lignes le DIT ; et quand elle ne trouve rien, elle nomme ce qu'elle a cherché
    // ET jusqu'où elle a cherché.
    const borne = laFenetreBorneLeRegistre(d);
    wrap.appendChild(resumeDeRecherche(trouvees.length, actions.length, {
      filtre: document.createTextNode(borne ? MOT_RECHERCHE_ACTIONS_FENETRE : MOT_RECHERCHE_ACTIONS_REGISTRE),
      vide: document.createTextNode(borne ? MOT_RECHERCHE_ACTIONS_RIEN_FENETRE : MOT_RECHERCHE_ACTIONS_RIEN_REGISTRE),
    }));
    if (!trouvees.length) return;
  }
  // `P11.17-c` — LE REGROUPEMENT PAR RÈGLE N'EST PAS ÉCRIT ICI. La fabrique lit ce que les lignes portent :
  // une action nomme la règle qui l'a produite (le moteur de réponse l'inscrit dans sa raison), son état et
  // l'hôte où elle s'applique — trois axes offerts, dont la règle est le premier de l'ordre partagé. Le
  // panneau ne rendait qu'UN groupe contenant toute la liste, et il en construisait chaque ligne même replié.
  const host = document.createElement('div');
  pagedList(host, { mode: 'client', pageSize: 50, rows: trouvees, renderRow: actionRow, group: { storeKey: 'soc_act_collapsed' } });
  wrap.appendChild(host);
}
// `P11.17-e` — CE QUE LA VUE AFFICHE QUAND LA BORNE MORD. Le démon rend, à côté des lignes, la FENÊTRE
// qu'il sert (`window`), le nombre de lignes SERVIES (`served`) et le TOTAL du registre borné par le
// plafond de comptage partagé (`total`, `total_capped`) — le même idiome que `/api/query` et que le
// journal d'audit. Quatre phrases, une par état de connaissance, et aucune ne présente une fenêtre comme
// un total : « tant sur tant » quand la borne mord, « tant sur PLUS DE tant » quand le comptage lui-même
// est plafonné, « c'est tout le registre » quand elle ne mord pas, et un aveu quand le démon n'a pas pu
// compter — un total absent n'est PAS un zéro.
// Fonction PURE (une réponse -> une phrase) : c'est ce qui la rend tenable par le harnais ESM, dans les
// deux sens (une borne qui mord doit se dire ; un registre entier servi ne doit pas s'annoncer tronqué).
function motDeLaBorneDesActions(d) {
  const servies = d && d.actions ? d.actions.length : 0;
  if (!laFenetreBorneLeRegistre(d)) return servies + MOT_ACTIONS_TOUT_LE_REGISTRE;
  if (!d || typeof d.total !== 'number') return servies + MOT_ACTIONS_SERVIES_A + (d && d.window ? d.window : servies) + MOT_ACTIONS_SERVIES_B;
  if (d.total_capped) return servies + MOT_ACTIONS_SUR + MOT_ACTIONS_PLUS_DE + d.total + MOT_ACTIONS_HORS_ATTEINTE;
  return servies + MOT_ACTIONS_SUR + d.total + MOT_ACTIONS_HORS_ATTEINTE;
}
// `P11.18-h` — LA BORNE MORD-ELLE ? UNE SEULE LECTURE, DEUX EMPLOIS. La phrase de la fenêtre et celle de la
// recherche répondent à la MÊME question ; l'écrire deux fois serait la laisser diverger, et une portée qui
// diverge de la borne qu'elle annonce est exactement le défaut que `P11.17-e` a fermé en amont. Le registre
// n'est ENTIÈREMENT servi que lorsqu'il a été compté (`total` numérique), que le comptage n'a pas lui-même
// été plafonné, et qu'il ne dépasse pas les lignes rendues. Tout le reste — comptage impossible, comptage
// plafonné, total supérieur au servi — est une fenêtre qui borne, et un total absent n'est PAS un zéro.
function laFenetreBorneLeRegistre(d) {
  const servies = d && d.actions ? d.actions.length : 0;
  return !(d && typeof d.total === 'number' && !d.total_capped && d.total <= servies);
}
// Le vocabulaire de la borne, écrit dans les deux langues. La console ne dit que ce que la réponse porte.
const MOT_ACTIONS_SUR = LANG === 'en' ? ' action(s) shown out of ' : ' action(s) affichée(s) sur ';
const MOT_ACTIONS_PLUS_DE = LANG === 'en' ? 'more than ' : 'plus de ';
const MOT_ACTIONS_HORS_ATTEINTE = LANG === 'en'
  ? ' in the register — the route serves the most recent ones; older ones are not reachable from this panel.'
  : " au registre — la route sert les plus récentes ; les plus anciennes ne sont pas atteignables depuis ce panneau.";
const MOT_ACTIONS_TOUT_LE_REGISTRE = LANG === 'en' ? ' action(s) — that is the whole register.' : " action(s) — c'est tout le registre.";
const MOT_ACTIONS_SERVIES_A = LANG === 'en' ? ' action(s) served (window of ' : ' action(s) servie(s) (fenêtre de ';
const MOT_ACTIONS_SERVIES_B = LANG === 'en'
  ? ') — the register could NOT be counted, so it may hold more.'
  : ") — le registre n'a PAS pu être compté, il peut donc en contenir davantage.";
const MOT_ACTIONS_ILLISIBLES = LANG === 'en'
  ? 'The register holds actions, but none could be read — this is NOT an empty queue.'
  : "Le registre compte des actions, mais aucune n'a pu être lue — ce n'est PAS une file vide.";
// `P11.18-h` — CE QUE LA RECHERCHE COUVRE, DIT SANS L'ARRONDIR. La route sert une FENÊTRE des actions les
// plus récentes ; une recherche du navigateur ne porte donc que sur les lignes SERVIES. Taire cette limite
// ferait rendre « aucun résultat » pour une action qui EXISTE — et sur une file de gestes de riposte,
// l'erreur va dans le sens dangereux. Deux états, séparés par le prédicat de la borne lui-même : ils ne
// peuvent pas contredire la phrase écrite juste au-dessus d'eux. Les quatre phrases sont écrites EN ENTIER
// dans les deux langues, à l'endroit du rendu : une phrase recollée à l'exécution ne serait jamais égale à
// une clé du lexique et resterait en français, et une phrase posée sous une clé d'objet ne serait vue par
// aucune garde — deux dérives déjà mesurées sur la file d'alertes.
const MOT_RECHERCHE_ACTIONS_FENETRE = LANG === 'en'
  ? 'action(s) among the SERVED lines — the search does not reach into the register beyond that window; grouping and order stay as they are'
  : "action(s) parmi les lignes SERVIES — la recherche ne descend pas dans le registre au-delà de cette fenêtre ; le regroupement et l'ordre restent posés";
const MOT_RECHERCHE_ACTIONS_REGISTRE = LANG === 'en'
  ? 'action(s) — the search covers the whole register, which is served in full here; grouping and order stay as they are'
  : "action(s) — la recherche porte sur tout le registre, servi ici en entier ; le regroupement et l'ordre restent posés";
const MOT_RECHERCHE_ACTIONS_RIEN_FENETRE = LANG === 'en'
  ? 'No SERVED action carries these words in its kind, target, host, status, reason or result — and the search does not go past the served window, so an older action may exist without being reachable from this panel. Esc clears the search.'
  : "Aucune action SERVIE ne porte ces mots dans son geste, sa cible, son hôte, son état, son motif ou son résultat — et la recherche ne descend pas au-delà de la fenêtre servie : une action plus ancienne peut exister sans être atteignable depuis ce panneau. Échap efface la recherche.";
const MOT_RECHERCHE_ACTIONS_RIEN_REGISTRE = LANG === 'en'
  ? 'No action in the register carries these words in its kind, target, host, status, reason or result — and the whole register is served here, so none exists. Esc clears the search.'
  : "Aucune action du registre ne porte ces mots dans son geste, sa cible, son hôte, son état, son motif ou son résultat — et le registre est servi ici en entier : il n'en existe donc aucune. Échap efface la recherche.";
const MOT_RECHERCHE_ACTIONS_INVITE = LANG === 'en' ? 'Search an action…' : 'Rechercher une action…';
const MOT_RECHERCHE_ACTIONS_ETIQUETTE = LANG === 'en' ? 'Search an action' : 'Rechercher une action';
const MOT_RECHERCHE_ACTIONS_AIDE = LANG === 'en'
  ? 'Searches the kind, target, host, status, reason and result of each SERVED action; it composes with the grouping. Esc clears the search.'
  : "Cherche dans le geste, la cible, l'hôte, l'état, le motif et le résultat de chaque action SERVIE ; se combine avec le regroupement. Échap efface la recherche.";
// =================================================================================================
// `P10.20-q` — CE QUE LE DÉMON REFUSE SUR UNE RIPOSTE ATTEINT L'ÉCRAN.
//
// CE QUE LE DÉMON SERT. `action_approve` (daemon/src/handlers/actions.rs) relit la riposte AVANT toute
// écriture : une lecture NON FAITE refuse par un 503 `CAUSE_RIPOSTE_NON_LUE` — ni statut, ni ligne de
// registre, ni ban armé — ; une absence ÉTABLIE refuse par un 404 `CAUSE_RIPOSTE_INTROUVABLE` ; et un
// échec de l'écriture du statut refuse par un 503 `CAUSE_APPROBATION_NON_ENREGISTREE`, posé AVANT la
// ligne de registre, pour que le registre n'atteste jamais une approbation que la base n'a pas prise.
//
// CE QUE CETTE VUE EN FAISAIT. Les deux envois partaient SANS `catch` : `apiSend` REJETTE sur `!r.ok`,
// donc chacun de ces trois refus repartait en rejet non traité. Rien à l'écran, et `loadActions()` —
// écrit APRÈS l'`await` — n'était même pas atteint : la file gardait l'état d'avant le geste, où la
// riposte figure encore « pending ». L'analyste lisait donc l'écran d'une approbation qui n'a pas eu
// lieu, sur la seule surface où l'on arme un ban.
//
// CE QUI EST INERTE, ET CE QUI NE L'EST PAS. Seul `CAUSE_RIPOSTE_NON_LUE` retient un geste, et seulement
// celui de SA ligne : tant que la riposte n'est pas relue, l'approuver n'écrit rien et n'arme rien. Un
// 404 ne retient rien (il n'y a plus de ligne), un échec d'écriture non plus (la lecture, elle, a eu
// lieu). L'annulation n'est jamais retenue : `action_cancel` ne fait aucune lecture typée.
//
// CE QUE LE REMÈDE NE TIENT PAS, ET C'EST MESURÉ. La ligne d'une riposte que le démon n'a pas pu relire
// ne revient PAS toujours dans la file : `liste_bornee` (daemon/src/handlers/liste_bornee.rs) écrit
// qu'une ligne dont le mappeur échoue est laissée tomber EN SILENCE et que la liste se déclare quand
// même lue. L'aveu part alors à l'avis, faute de ligne où se poser.
// =================================================================================================

// LES TROIS REFUS QUE `action_approve` NOMME, RECONNUS PAR L'OUVERTURE DE LA PHRASE SERVIE. Le corps
// porte `<cause> (<détail>)` : la cause est donc en TÊTE, et l'ancrage `^` suffit à la reconnaître. Un
// motif large (`/NON LUE/`) confondrait au moins trois phrases voisines que cette console lit déjà —
// « File d'actions NON LUE » (juste au-dessus), « liste NON LUE » du corps de liste bornée, et la
// visibilité courante non lue des tableaux de bord — dont aucune ne dit ce que celle-ci dit.
// `P10.21-a` — CES TROIS OUVERTURES SONT MAINTENANT EXPORTÉES NUES, ET LEUR BORNE EST CELLE DES DEUX
// AUTRES. Deux choses ont été mesurées ici, et elles ne sont pas la même :
//   · L'ABRI. Jugées à travers `cleDuRefusDeRiposte` seulement, elles étaient couvertes par l'ORDRE des
//     branches — la première reconnue gagne, et une ouverture élargie ne déplace aucun verdict tant
//     qu'une voisine est reconnue plus haut. Le lot 102 l'a payé sur ses propres ouvertures. Un ordre
//     de branches n'est pas une garde : il se réécrit, et le défaut revient sans qu'une ligne de témoin
//     ait bougé. Elles partent donc nues, confrontées aux littéraux du démon dans les DEUX sens.
//   · LA BORNE. `\b` compte sur la classe ASCII `[A-Za-z0-9_]`. Le piège payé par `P10.20-y` — aucune
//     frontière après le « É » de « ARMÉ » — NE MORD PAS ces trois-là : « LUE », « ENREGISTRÉE » et
//     « introuvable » finissent toutes sur une lettre ASCII. La borne Unicode est reprise pour une
//     autre raison, écrite ici : `\b` accepte une lettre ACCENTUÉE juste après (elle n'est pas de sa
//     classe), donc `/^RIPOSTE NON LUE\b/` reconnaîtrait une phrase neuve « RIPOSTE NON LUEÉ… » ;
//     `(?![\p{L}\p{N}])` la refuse. Le seul sens où elle est plus large est le souligné `_`, qu'aucune
//     cause du démon ne porte — et les cinq ouvertures de cette vue ont enfin la MÊME borne.
const OUVERTURE_DE_LA_RIPOSTE_NON_LUE = /^RIPOSTE NON LUE(?![\p{L}\p{N}])/u;
const OUVERTURE_DE_L_APPROBATION_NON_ENREGISTREE = /^APPROBATION NON ENREGISTRÉE(?![\p{L}\p{N}])/u;
const OUVERTURE_DE_LA_RIPOSTE_INTROUVABLE = /^riposte introuvable(?![\p{L}\p{N}])/u;
// `P10.20-v`, lu ici sous `P10.20-y` — LES DEUX REFUS QUE L'APPROBATION A GAGNÉS QUAND LE REGISTRE ET
// LE BLOCAGE ONT CESSÉ D'AVALER LEUR ÉCHEC. Leurs ouvertures sont VOISINES de celles d'au-dessus, et
// c'est pour cela qu'elles sont ancrées mot pour mot : « APPROBATION SANS TRACE » n'est pas
// « APPROBATION NON ENREGISTRÉE » — dans le premier cas le statut EST écrit, dans le second non —, et
// un motif qui se contenterait de `/APPROBATION/` rendrait les deux phrases interchangeables alors
// qu'elles disent de la base des choses opposées.
// LA BORNE DE MOT NE SE POSE PAS APRÈS UNE LETTRE ACCENTUÉE, ET C'EST MESURÉ. `\b` compte sur la
// classe `[A-Za-z0-9_]` : entre le « É » de « ARMÉ » et l'espace qui suit, il n'y a AUCUNE frontière
// au sens de cette classe, et `/^BAN NON ARMÉ\b/` ne reconnaît donc JAMAIS la phrase que le démon
// écrit. Les quatre ouvertures posées jusqu'ici finissent toutes sur une lettre ASCII, ce qui masquait
// le piège. La borne est donc écrite en toutes lettres : ce qui suit doit être la fin ou un signe qui
// n'est ni lettre ni chiffre — aussi étroit que `\b`, et vrai pour tout l'alphabet.
const OUVERTURE_DE_L_APPROBATION_SANS_TRACE = /^APPROBATION SANS TRACE(?![\p{L}\p{N}])/u;
const OUVERTURE_DU_BAN_NON_ARME = /^BAN NON ARMÉ(?![\p{L}\p{N}])/u;
// `P10.20-w`, lu ici sous `P10.21-a` — LES DEUX REFUS QUE L'ANNULATION A GAGNÉS QUAND SON `UPDATE` A
// CESSÉ D'ÊTRE AVALÉ. `action_cancel` (daemon/src/handlers/actions.rs) rendait `204` quoi qu'il
// arrive : la console retirait la riposte de l'écran, l'exploitant la lisait « annulée », et elle
// restait en file — donc approuvable, donc exécutable par un responder. Les trois issues sont
// séparées, et deux d'entre elles sont des refus NOMMÉS. Leurs ouvertures sont VOISINES de celles
// d'au-dessus, et c'est pour cela qu'elles sont ancrées mot pour mot : « ANNULATION NON ENREGISTRÉE »
// n'est pas « APPROBATION NON ENREGISTRÉE » (l'une laisse la riposte VIVANTE, l'autre la laisse en
// attente d'une approbation qui n'a pas pris), et « riposte non annulable » n'est pas « riposte
// introuvable » (la première ligne peut exister et être déjà tranchée). Même borne que les cinq
// autres, pour la même raison.
const OUVERTURE_DE_L_ANNULATION_NON_ENREGISTREE = /^ANNULATION NON ENREGISTRÉE(?![\p{L}\p{N}])/u;
const OUVERTURE_DE_LA_RIPOSTE_NON_ANNULABLE = /^riposte non annulable(?![\p{L}\p{N}])/u;
// LE DISCRIMINANT, exercé par le harnais (témoin 101) sur les littéraux LUS dans l'arbre du démon et
// jugé dans les DEUX sens : il doit reconnaître chacun des trois refus et REFUSER les phrases voisines.
// `geste` nomme ce que l'exploitant a demandé, pour que le refus qui n'est aucun des trois dise au moins
// lequel des deux gestes il refuse.
function cleDuRefusDeRiposte(geste, e) {
  const phrase = phraseDuRefusDuDemon(e);
  if (OUVERTURE_DE_LA_RIPOSTE_NON_LUE.test(phrase)) return 'riposte_non_lue';
  if (OUVERTURE_DE_L_APPROBATION_NON_ENREGISTREE.test(phrase)) return 'approbation_non_enregistree';
  if (OUVERTURE_DE_L_APPROBATION_SANS_TRACE.test(phrase)) return 'approbation_sans_trace';
  if (OUVERTURE_DU_BAN_NON_ARME.test(phrase)) return 'ban_non_arme';
  if (OUVERTURE_DE_LA_RIPOSTE_INTROUVABLE.test(phrase)) return 'riposte_introuvable';
  if (OUVERTURE_DE_L_ANNULATION_NON_ENREGISTREE.test(phrase)) return 'annulation_non_enregistree';
  if (OUVERTURE_DE_LA_RIPOSTE_NON_ANNULABLE.test(phrase)) return 'riposte_non_annulable';
  return geste === 'annuler' ? 'annulation_refusee' : 'approbation_refusee';
}
// Les phrases de cette vue, FR et EN côte à côte comme le vocabulaire de la borne juste au-dessus : le
// lexique n'a pas à les porter, et aucune des deux langues ne peut partir sans l'autre. Chacune dit ce
// que le démon a fait ET ce qu'il n'a PAS fait — un refus qui ne dit pas ce qui reste en base envoie
// recommencer un geste peut-être déjà pris.
const REFUS_DE_RIPOSTE_MOTS = {
  riposte_non_lue: {
    fr: "Riposte NON RELUE : le démon n'a pas pu relire cette action, donc il n'a RIEN approuvé et RIEN armé — ni statut, ni ligne de registre. La riposte reste en attente. Il en nomme la cause —",
    en: 'Response NOT RE-READ: the daemon could not re-read this action, so it approved NOTHING and armed NOTHING — neither status nor ledger line. The response stays pending. It names the cause —' },
  approbation_non_enregistree: {
    fr: "Approbation NON ENREGISTRÉE : le statut n'a pas pu être écrit, le registre n'a donc reçu AUCUNE approbation pour ce geste et rien n'a été armé. La riposte reste en attente. Le démon en nomme la cause —",
    en: 'Approval NOT RECORDED: the status could not be written, so the ledger received NO approval for this gesture and nothing was armed. The response stays pending. The daemon names the cause —' },
  // `P10.20-v` — CES DEUX-LÀ DISENT CHACUNE JUSQU'OÙ LE GESTE EST ALLÉ, et c'est ce qui les sépare :
  // dans l'une le statut est écrit et la TRACE manque, dans l'autre la trace est prise et le BLOCAGE
  // manque. Chacune dit donc ce qui reste en base, et ce que refaire le geste ferait — sans quoi
  // l'exploitant renonce sur un refus rejouable, ou rejoue là où rien ne changerait.
  approbation_sans_trace: {
    fr: "Approbation SANS TRACE : le statut de la riposte EST écrit, mais le registre tamper-evident n'a pas pris la ligne qui dit qui l'a approuvée — rien n'a donc été armé. Ce geste est REJOUABLE : approuver de nouveau ne réécrit pas le statut, cela réinscrit la trace puis arme. Le démon en nomme la cause —",
    en: 'Approval WITHOUT TRACE: the response status IS written, but the tamper-evident ledger did not take the line saying who approved it — so nothing was armed. This gesture is REPLAYABLE: approving again does not rewrite the status, it re-inscribes the trace then arms. The daemon names the cause —' },
  ban_non_arme: {
    fr: "Ban NON ARMÉ : l'approbation est enregistrée et tracée, mais la ligne du blocage n'a pas pu être écrite — AUCUNE adresse n'est bloquée et la riposte n'est PAS en place. Ce n'est pas « le store est plein ». Approuver de nouveau réessaie l'armement. Le démon en nomme la cause —",
    en: 'Ban NOT ARMED: the approval is recorded and traced, but the block line could not be written — NO address is blocked and the response is NOT in place. This is not “the store is full”. Approving again retries the arming. The daemon names the cause —' },
  riposte_introuvable: {
    fr: "Riposte INTROUVABLE : aucune action ne porte cet identifiant et rien n'a été écrit — ce n'est pas une lecture manquée, c'est une absence établie. Le démon en nomme la cause —",
    en: 'Response NOT FOUND: no action carries this identifier and nothing was written — this is not a failed read, it is an established absence. The daemon names the cause —' },
  // `P10.20-w` — CES DEUX-LÀ DISENT CE QUE L'ANNULATION A LAISSÉ EN BASE, et c'est ce qui les sépare :
  // dans l'une la riposte est TOUJOURS VIVANTE — approuvable, exécutable — et le geste se rejoue ;
  // dans l'autre il n'y a plus rien à annuler, et rejouer ne changerait rien. Un refus qui tairait cela
  // ferait renoncer devant une riposte encore en file, ou chercher une panne là où le travail est fait.
  annulation_non_enregistree: {
    fr: "Annulation NON ENREGISTRÉE : le statut n'a pas pu être écrit, donc la riposte est TOUJOURS en file — elle reste approuvable, et un exécuteur d'hôte peut encore l'appliquer. Ce n'est PAS « elle était déjà tranchée ». Rejouer l'annulation est le geste qui la retire. Le démon en nomme la cause —",
    en: 'Cancellation NOT RECORDED: the status could not be written, so the response is STILL queued — it remains approvable, and a host executor can still apply it. This is NOT “it was already settled”. Replaying the cancellation is the gesture that removes it. The daemon names the cause —' },
  riposte_non_annulable: {
    fr: "Riposte NON ANNULABLE : aucune action en attente ou approuvée ne porte cet identifiant — elle n'existe pas, ou elle est DÉJÀ tranchée — et rien n'a été écrit. Annuler deux fois la même riposte donne ce refus : la première annulation, elle, a bien eu lieu. Le démon en nomme la cause —",
    en: 'Response NOT CANCELLABLE: no pending or approved action carries this identifier — it does not exist, or it is ALREADY settled — and nothing was written. Cancelling the same response twice gives this refusal: the first cancellation did take place. The daemon names the cause —' },
  approbation_refusee: {
    fr: "Approbation REFUSÉE : le démon a refusé ce geste et en nomme la cause —",
    en: 'Approval REFUSED: the daemon refused this gesture and names the cause —' },
  annulation_refusee: {
    fr: "Annulation REFUSÉE : le démon a refusé ce geste et en nomme la cause —",
    en: 'Cancellation REFUSED: the daemon refused this gesture and names the cause —' },
  approbation_retenue: {
    fr: "Le démon n'a PAS pu relire cette riposte : tant qu'elle n'est pas relue, l'approuver n'écrit ni statut ni ligne de registre et n'arme aucun ban. Ce n'est NI « cette riposte n'existe pas » NI « elle est déjà tranchée ». Ce clic redemande la file : si la ligne en revient, le geste se rouvre.",
    en: 'The daemon could NOT re-read this response: until it is re-read, approving it writes neither status nor ledger line and arms no ban. This is NEITHER “this response does not exist” NOR “it is already settled”. This click asks the queue again: if the line comes back, the gesture reopens.' },
};
const motDuRefusDeRiposte = (cle) => (LANG === 'en' ? REFUS_DE_RIPOSTE_MOTS[cle].en : REFUS_DE_RIPOSTE_MOTS[cle].fr);

// CE QUE LE DÉMON A REFUSÉ SUR UNE RIPOSTE, RETENU PAR IDENTIFIANT D'ACTION. La file est REDESSINÉE à
// chaque geste : un aveu posé sur le nœud de la ligne partirait avec elle au rechargement, et c'est
// précisément le rechargement qui montre si le geste a pris. L'aveu est donc retenu ici et reposé au
// dessin suivant, sur la ligne s'il en reste une.
const refusParRiposte = new Map();
function noterLeRefusDeRiposte(id, geste, e) {
  const cle = cleDuRefusDeRiposte(geste, e);
  // `retenir` : le geste de CETTE ligne devient inerte. `peint` : le dessin qui a posé la marque ; le
  // dessin d'APRÈS la lève. `surLaLigne` : la dernière lecture de la file a-t-elle rendu cette ligne.
  // `P10.20-v` — LES DEUX REFUS NEUFS NE RETIENNENT RIEN, et c'est la même règle qu'au premier jour :
  // seul un refus qui rend le geste SANS EFFET le retient. Tant que la riposte n'est pas relue,
  // l'approuver n'écrit ni statut ni ligne et n'arme rien — le clic serait vide. Une approbation sans
  // trace et un ban non armé sont l'inverse : le geste rejoué RÉINSCRIT la trace, puis arme. Le
  // retenir enfermerait l'exploitant hors du seul geste qui répare.
  // `P10.23-q` — une réponse qui ne vient pas du démon (passerelle, demande non aboutie) ne reçoit pas le cadre « REFUSÉE » :
  // son propre cadre est retenu avec le refus, et peint à sa place.
  refusParRiposte.set(id, { cle, cause: phraseDuRefusDuDemon(e), horsDuDemon: cadreDUneReponseQuiNeVientPasDuDemon(e), retenir: cle === 'riposte_non_lue', peint: false, surLaLigne: false });
}
// L'aveu à DEUX nœuds : la phrase est posée au puits (`dit.textContent = …`) — c'est là, et seulement
// là, que le lexique et `i18nWalk` la voient —, et la phrase SERVIE par le démon est collée dans un
// SECOND nœud. Les fondre en un seul littéral rendrait la phrase intraduisible ET ferait passer la cause
// du démon pour un texte de la console.
// Le mot et la cause d'un refus retenu : son cadre hors du démon quand la réponse ne vient pas de lui (`P10.23-q`).
const motEtCauseDuRefusDeRiposte = (refus) => (refus.horsDuDemon ? refus.horsDuDemon : { mot: motDuRefusDeRiposte(refus.cle), cause: refus.cause });
function aveuDuRefusDeRiposte(refus) {
  const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px;flex-basis:100%';
  const dit = document.createElement('span');
  const { mot, cause } = motEtCauseDuRefusDeRiposte(refus);
  dit.textContent = mot;
  aveu.append(dit);
  if (cause) aveu.append(' « ' + cause + ' »');
  aveu.dataset.refusDeRiposte = '1';   // marque de POSE, pas de style : aucune règle CSS ne la vise
  return aveu;
}
// LE GESTE D'APPROBATION DE CETTE LIGNE, RETENU (grammaire de `P11.4-l`). Il reste VISIBLE et porte la
// marque accessible de l'inertie avec sa raison — `aria-disabled` et non `disabled`, qui couperait le
// survol et rendrait l'infobulle illisible. Le clic DIT le refus au lieu de rester sans effet, et
// REDEMANDE la file : c'est la seule lecture que cette console sache relancer, et une marque posée sur
// une panne que le démon déclare réessayable serait sinon un piège.
function retenirLApprobation(bouton, refus) {
  const motif = motDuRefusDeRiposte('approbation_retenue') + ' « ' + refus.cause + ' »';
  bouton.setAttribute('aria-disabled', 'true');
  bouton.title = motif;
  bouton.onclick = () => { toast(motif, 'bad', 9000); loadActions(); };
}
// CE QUE LE DESSIN SUIVANT FAIT DES REFUS RETENUS. Une ligne RENDUE par la file a été relue avec les
// quatre colonnes que l'approbation relit (`actions_page`, daemon/src/handlers/actions.rs, lit `kind`,
// `target`, `status` et `dry_run` de la même table) : la marque d'inertie posée au dessin PRÉCÉDENT
// n'a donc plus d'objet. Elle est posée UNE fois, puis levée par le dessin d'après — le clic retenu
// redemandant la file, un seul clic suffit à rouvrir le geste dès que la lecture repasse.
function reposerLesRefusDeRiposte(lignes) {
  const rendues = new Set((lignes || []).map(a => a.id));
  refusParRiposte.forEach((refus) => { refus.surLaLigne = false; });
  rendues.forEach((id) => {
    const refus = refusParRiposte.get(id); if (!refus) return;
    refus.surLaLigne = true;
    if (!refus.retenir) return;
    if (refus.peint) refus.retenir = false; else refus.peint = true;
  });
}
// L'AVEU QUI N'A TROUVÉ AUCUNE LIGNE PART À L'AVIS. Une riposte introuvable a disparu de la file ; une
// ligne illisible en est retirée SANS un mot par la lecture bornée ; une recherche posée peut la cacher.
// Dans ces trois cas le dessin n'a aucune ligne où poser la phrase, et se taire rendrait le refus
// invisible — le défaut même que cette clé ferme.
function direLeRefusQueAucuneLigneNaPris(id) {
  const refus = refusParRiposte.get(id);
  if (!refus || refus.surLaLigne) return;
  const { mot, cause } = motEtCauseDuRefusDeRiposte(refus);
  toast(cause ? mot + ' « ' + cause + ' »' : mot, 'bad', 9000);
}

function actionRow(a) {
  const row = document.createElement('div'); row.className = 'rulerow';
  const st = document.createElement('span'); st.className = 'actst act-' + a.status; st.textContent = a.status;
  const k = document.createElement('code'); k.className = 'rulecond'; k.textContent = `${a.kind} ${a.target}`;
  const hostEl = document.createElement('span'); hostEl.className = 'casechip'; hostEl.textContent = '@' + (a.host || 'central');
  hostEl.title = a.host ? faceDansLaLangue({ fr: "Appliqué sur l'hôte {hote} (par son agent responder)", en: 'Applied on the host {hote} (by its responder agent)' }, { hote: a.host }) : 'Appliqué par le central';   // `P10.29-c`
  const dry = document.createElement('span'); dry.className = a.dry_run ? 'muted' : 'bad'; dry.textContent = a.dry_run ? 'dry-run' : 'RÉEL';
  const meta = document.createElement('span'); meta.className = 'rulemeta muted';
  meta.textContent = (a.reason ? a.reason + ' - ' : '') + (a.result || ''); if (a.done_ts) meta.title = fmtTs(a.done_ts);
  row.append(st, k, hostEl, dry, meta);
  const refus = refusParRiposte.get(a.id);
  if (a.status === 'pending') {
    const ap = document.createElement('button'); ap.textContent = 'Approuver';
    // `P10.20-q` — LA CONFIRMATION RESTE, ET L'ENVOI EST ENTOURÉ. La route arme un ban natif : la
    // fenêtre de confirmation lui est exigée par la garde des routes sensibles, et elle vit dans CETTE
    // portée avec l'envoi qu'elle garde. Ce qui change est l'après : le rejet est LU, la file est
    // rechargée MÊME sur refus — sans quoi l'écran garde l'état d'avant un geste qui n'a pas eu lieu —
    // et un aveu qu'aucune ligne n'a pris part à l'avis.
    ap.onclick = async () => {
      if (!await confirmModal(faceDansLaLangue({ fr: 'Approuver : {genre} {cible}{mode} ?', en: 'Approve: {genre} {cible}{mode}?' }, { genre: a.kind, cible: a.target, mode: a.dry_run ? ' (dry-run)' : faceDansLaLangue({ fr: ' - REEL', en: ' - REAL' }) }), { okText: 'Approuver', danger: !a.dry_run })) return;
      try { await apiSend('/actions/' + a.id + '/approve'); refusParRiposte.delete(a.id); }
      catch (e) { noterLeRefusDeRiposte(a.id, 'approuver', e); }
      await loadActions();
      direLeRefusQueAucuneLigneNaPris(a.id);
    };
    if (refus && refus.retenir) retenirLApprobation(ap, refus);
    row.append(ap);
  }
  if (a.status === 'pending' || a.status === 'approved') {
    // `P10.20-w`, lu sous `P10.21-a` — CE `catch` COUVRE DÉSORMAIS DEUX REFUS NOMMÉS. Il fut écrit
    // pour ce qui arrive AVANT le handler — une session tombée, un jeton anti-CSRF rejeté, une
    // passerelle en panne — parce qu'`action_cancel` rendait alors 204 quoi qu'il arrive, son `UPDATE`
    // avalé : la riposte restait en file et l'exploitant la lisait annulée. La route sépare maintenant
    // ses trois issues, et deux d'entre elles sont des refus que le démon NOMME (404 « riposte non
    // annulable », 503 « annulation non enregistrée »). Ils passent par le même aiguillage que les
    // refus d'approbation, donc par la PHRASE du démon et non par le message composé, et chacun dit ce
    // qui reste en base. AUCUN des deux ne retient le geste : l'un se rejoue pour retirer une riposte
    // encore vivante, l'autre porte sur une ligne qu'il n'y a plus lieu d'annuler.
    // CE QUI CHANGE POUR L'EXPLOITANT, ET C'EST DIT : annuler DEUX fois la même riposte rend
    // maintenant un 404 nommé là où le second appel rendait 204 — la phrase le dit pour que ce refus
    // ne se lise pas comme une panne.
    const ca = document.createElement('button'); ca.textContent = 'Annuler';
    ca.onclick = async () => {
      try { await apiSend('/actions/' + a.id + '/cancel'); refusParRiposte.delete(a.id); }
      catch (e) { noterLeRefusDeRiposte(a.id, 'annuler', e); }
      await loadActions();
      direLeRefusQueAucuneLigneNaPris(a.id);
    };
    row.append(ca);
  }
  // L'aveu FERME la ligne : un lecteur qui la parcourt de gauche à droite rencontre d'abord l'état et
  // les gestes, puis ce que le démon en a dit.
  if (refus) row.append(aveuDuRefusDeRiposte(refus));
  return row;
}
if ($('#act-new')) $('#act-new').onclick = () => { $('#act-form').classList.remove('hidden'); $('#af-target').focus(); };
if ($('#af-cancel')) $('#af-cancel').onclick = () => $('#act-form').classList.add('hidden');
if ($('#act-form')) $('#act-form').addEventListener('submit', async e => {
  e.preventDefault();
  const body = { kind: $('#af-kind').value, target: $('#af-target').value.trim(), dry_run: $('#af-dry').checked, reason: $('#af-reason').value.trim() };
  if (!body.target) { $('#af-result').textContent = 'cible requise'; return; }
  // `P10.20-t` — LE REFUS DE MISE EN FILE ARRIVE PAR UN REJET, PAS DANS LE CORPS. `apiSend` LÈVE sur
  // tout statut non-2xx (web/core.js) : `j.error` ne pouvait donc JAMAIS être lu sur ce chemin, et le
  // 503 que `action_create` rend désormais quand la ligne n'a pas pu être écrite laissait le
  // formulaire OUVERT, figé, sans un mot. L'exploitant recommence — et chaque tentative est une
  // riposte qu'il croit avoir mise en file. La lecture du corps reste, pour un refus qui serait servi en 200 — depuis `P10.20-j`, la saisie écartée par `action_valid` est un 400 nommé, donc un rejet.
  let j, horsDuDemon = null;
  try { j = await apiSend('/actions', 'POST', body); }
  catch (err) {
    // `P10.22-b` — sur un deux cents sans corps lisible, la face « absent » ci-dessous, et non « le démon a refusé ».
    if (!unDeuxCentsSansCorpsLisible(err)) { $('#af-result').replaceChildren(aveuDeLaCreationDeRiposte(err)); return; }
    j = null; horsDuDemon = err;   // `P10.23-q` : la face « absent » nomme alors ce qui a répondu
  }
  if (j && j.error) { $('#af-result').replaceChildren(aveuDeLaCreationDeRiposte({ causeDuDemon: String(j.error).trim() })); return; }
  // `P10.21-a` — LA RIPOSTE EST EN FILE ET SA TRACE MANQUE : LES DEUX SE DISENT, AU MÊME PUITS QUE LE
  // REFUS. `action_create` sert alors l'identifiant ET l'aveu, sous la clé que le lecteur commun
  // nomme ; jusqu'ici ce formulaire effaçait `#af-result` et refermait sa vue sur un succès muet.
  // POURQUOI LE FORMULAIRE RESTE OUVERT, ET C'EST MESURÉ : `#af-result` vit DANS `#act-form`
  // (web/index.html), et replier le formulaire emporterait l'aveu avec lui — deux nœuds posés dans un
  // conteneur masqué ne sont pas un aveu, c'est un silence. LES CHAMPS SONT VIDÉS quand même : la
  // phrase dit de ne PAS recommencer, et un formulaire rempli met le second clic à portée de main —
  // vidé, le geste rejoué s'arrête sur « cible requise » au lieu de poser une seconde riposte.
  const sansMaillon = causeDeLaTraceManquante(j);
  $('#af-target').value = ''; $('#af-reason').value = '';
  // `P10.22-c` — UN IDENTIFIANT ABSENT N'EST PAS UN SUCCÈS, ET LE FORMULAIRE NE SE REFERME PLUS DESSUS EN
  // SILENCE. Sur un deux cents vide ou une page de passerelle, `apiSend` rend `null` : ce formulaire se
  // repliait comme sur une riposte créée, alors que rien n'établit qu'elle existe. La partition et la
  // phrase sont celles du point commun (`web/core.js`), que le geste « bannir » et l'étape de runbook lisent
  // aussi. LE FORMULAIRE RESTE OUVERT pour la même raison que l'aveu de trace manquante ci-dessous — le
  // puits vit DANS le formulaire —, et ses champs sont vidés pour la même raison : la phrase dit de
  // retrouver la riposte AVANT de rejouer le geste. Un identifiant SERVI replie le formulaire comme avant :
  // la ligne neuve, numérotée, est redessinée dans la file juste en dessous.
  if (cleDeLIdentifiantDeRiposte(j) === 'identifiant_absent') {
    const dit = document.createElement('span');
    dit.textContent = motDeLaRiposteSansIdentifiant(body.kind, body.target, horsDuDemon);
    $('#af-result').replaceChildren(dit);
    if (sansMaillon) $('#af-result').append(' ', aveuDeLaTraceManquante(sansMaillon, 'span'));
  }
  else if (sansMaillon) $('#af-result').replaceChildren(aveuDeLaTraceManquante(sansMaillon, 'span'));
  else { $('#act-form').classList.add('hidden'); $('#af-result').textContent = ''; }
  apresCreationDUneAction();   // `P11.18-h` : la ligne qu'on vient d'écrire n'a aucune raison de porter la recherche posée
});
// `P11.18-h` — LE CHAMP DE RECHERCHE DE LA FILE DE RIPOSTE, POSÉ PAR LE MÉCANISME PARTAGÉ. Il REDESSINE
// (aucun rechargement), Échap le vide, et le chrome `.field` vient du câblage : trois propriétés que ce
// panneau n'a pas à réécrire.
// POURQUOI LE CHAMP EST CONSTRUIT ICI ET NON DANS `index.html`, OÙ VIVENT CEUX DES RÈGLES ET DES ALERTES.
// L'en-tête de ce panneau ne porte AUCUN conteneur d'outils : il n'a qu'un titre et un bouton de création,
// là où les deux autres panneaux ont un `.hdtools`. Le conteneur partagé est donc créé, le champ y est posé,
// et le bouton de création l'y rejoint — l'en-tête prend la forme des deux autres au lieu d'en inventer une
// troisième. Sa place naturelle reste le document ; c'est écrit ici pour que l'y déplacer soit une reprise
// et non une découverte, et pour nommer ce qui manque alors : la largeur de ces champs est bornée dans la
// feuille par une règle qui les ÉNUMÈRE (`#rule-search,#alert-search`), et `#act-search` n'y figure pas.
(() => {
  const tete = document.querySelector('#actions-panel .panelhead');
  if (!tete) return;
  const outils = document.createElement('div'); outils.className = 'hdtools';
  const champ = document.createElement('input');
  champ.id = 'act-search'; champ.type = 'search';
  champ.placeholder = MOT_RECHERCHE_ACTIONS_INVITE;
  champ.title = MOT_RECHERCHE_ACTIONS_AIDE;
  champ.setAttribute('aria-label', MOT_RECHERCHE_ACTIONS_ETIQUETTE);
  outils.appendChild(champ);
  tete.appendChild(outils);
  const creer = $('#act-new'); if (creer) outils.appendChild(creer);   // insérer DÉTACHE : le bouton n'a jamais deux parents
  const poignee = champDeRecherche(champ, { auChangement: () => dessinerLesActions() });
  rechercheDesActions = poignee.valeur; poserLaRechercheDesActions = poignee.poser;
})();
loadActions();

// --- mode global observe/active ---
// P11.14-a — UN MODE NON LU N'EST PAS « OBSERVATION ». Cette charge avalait son échec (`catch (e) {}`) puis
// PEIGNAIT sa valeur de repli : l'interrupteur affirmait « Observation — propositions seulement », en vert,
// alors qu'il n'avait rien pu lire. Sur une console de sécurité l'écart va dans le sens DANGEREUX — croire
// qu'on observe quand on ne sait pas si l'on applique. Le mode a donc TROIS rendus et non deux, et le
// troisième est celui que le reste du produit emploie déjà pour une grandeur qu'on n'a pas su lire
// (`system.js` : « NON LISIBLE » à côté de sa cause). La cause, elle, est écrite dans l'hôte par le
// mécanisme PARTAGÉ `fetchInto` — le badge d'état, qui est la région `role="status"` voisine.
// L'INTERRUPTEUR D'UN ÉTAT NON LU EST DÉSARMÉ : on n'arme pas ce qu'on ne sait pas lire, et une bascule
// dont l'état courant est inconnu n'a pas de destination. `aria-checked="mixed"` est l'état indéterminé
// que la norme donne à un `role="switch"` ; `data-mode` vide dit la même chose au gestionnaire de clic.
// La cause SERVIE par le démon quand `/api/mode` refuse EN 200, gardée entre la lecture et la peinture.
// Vide = aucun refus servi ; c'est le seul état qui laisse `fetchInto` écrire sa propre phrase de rejet.
let CAUSE_DU_MODE_NON_LU = '';
async function loadMode() {
  const b = $('#mode-badge'), tg = $('#mode-toggle'); if (!tg) return;
  let mode = null;                                    // null = NON LU, jamais replié sur 'observe'
  // Le badge est l'hôte de la cause : `fetchInto` l'y écrit et rend null. Sans badge dans le document, la
  // lecture reste la même et l'échec vaut toujours « non lu » — jamais une valeur par défaut.
  // `P10.20-a` — « OBSERVATION » EST AUSSI LE REPLI DU DÉMON, ET C'EST LE PLUS RASSURANT DES DEUX ÉTATS.
  // `mode_get` (daemon/src/handlers/engagement.rs) sert, en 200, `{mode: "observe", error: "mode NON LU :
  // … — « observe » est un repli, pas la valeur enregistrée"}` quand la lecture de `plume_mode` échoue.
  // `d.mode || 'observe'` prenait ce repli pour une mesure : l'interrupteur se peignait VERT, « Observation
  // (sûr) », sur un déploiement qui peut être ARMÉ — le commentaire au-dessus annonçait « null = NON LU,
  // jamais replié sur observe », et c'est exactement ce qui se produisait. La cause SERVIE est lue, `mode`
  // reste `null` (l'interrupteur est alors inerte et gris), et l'aveu est écrit dans le badge.
  const lireLeMode = (d) => {
    if (!d) return null;
    if (d.error) { CAUSE_DU_MODE_NON_LU = String(d.error).trim(); return null; }
    CAUSE_DU_MODE_NON_LU = ''; return d.mode || 'observe';
  };
  if (b) { const d = await fetchInto(b, '/mode'); mode = lireLeMode(d); }
  else { try { const d = await api('/mode'); mode = lireLeMode(d); } catch (e) { mode = null; } }
  peindreLeMode(tg, b, mode);
}
// D13 — INTERRUPTEUR ON/OFF color-codé (piste + bouton), au lieu d'un bouton dont le libellé = la DESTINATION.
// Vert = Observation (sûr) ; ambre/rouge = Actif (armé, réponses automatiques) ; gris inerte = état NON LU.
// L'ÉTAT COURANT est porté par data-mode (le handler s'y fie, PLUS jamais à className) ; aria-checked=« armé ».
// Le libellé décrit le mode COURANT (pas une destination). L'interrupteur reste #mode-toggle -> viewer-hide CSS
// + confirm d'armement intacts. `mode` vaut 'active', 'observe', ou null (non lu) — la peinture est PURE, ce
// qui met les trois rendus sur le même chemin et permet de les juger l'un contre l'autre.
function peindreLeMode(tg, b, mode) {
  const lu = mode === 'active' || mode === 'observe';
  const active = mode === 'active';
  tg.dataset.mode = lu ? mode : '';
  tg.classList.toggle('armed', lu && active);
  tg.disabled = !lu;                                  // rien à basculer tant que l'état n'est pas lu
  tg.setAttribute('aria-checked', lu ? (active ? 'true' : 'false') : 'mixed');
  // Gris de l'état non lu, rendu à la feuille dès que le mode est lu. Même idiome que le mot d'état de
  // l'interrupteur partagé (`producer_ui.js`), qui peint déjà son mot avec `var(--mut)`.
  tg.style.color = lu ? '' : 'var(--mut)';
  tg.style.borderColor = lu ? '' : 'var(--bd)';
  if (lu) {
    tg.setAttribute('aria-label', active
      ? 'Mode ACTIF (réponses automatiques armées) — cliquer pour repasser en Observation'
      : 'Mode Observation (propositions seulement) — cliquer pour armer les réponses automatiques');
    tg.title = active
      ? 'Réponses automatiques ARMÉES — cliquer pour revenir en Observation'
      : 'Observation (propositions seulement) — cliquer pour armer les réponses automatiques';
  } else {
    // Aucune phrase d'état ne survit à une lecture ratée : celle de la lecture PRÉCÉDENTE affirmerait
    // encore un mode. Le nom accessible retombe alors sur le contenu du bouton, qui dit « NON LISIBLE ».
    tg.removeAttribute('aria-label'); tg.removeAttribute('title');
  }
  if (lu) {
    tg.innerHTML = '<span class="mt-track"><span class="mt-knob"></span></span><span class="mt-lbl">' + (active ? 'ACTIF' : 'OBSERVE') + '</span>';
  } else {
    // Le mot de l'état non lu est celui que le produit emploie DÉJÀ pour une grandeur qu'il n'a pas su lire
    // (`system.js`) : un seul vocabulaire pour un seul fait. Posé par `textContent`, il est REGARDÉ par la
    // garde du lexique — et il y figure, donc il se traduit comme le reste. La piste passe au gris neutre :
    // ni le vert d'Observation ni le rouge d'Actif ne doit paraître quand rien n'a été lu.
    const piste = document.createElement('span'); piste.className = 'mt-track'; piste.style.background = 'var(--mut)';
    const bouton = document.createElement('span'); bouton.className = 'mt-knob'; piste.appendChild(bouton);
    const mot = document.createElement('span'); mot.className = 'mt-lbl'; mot.textContent = 'NON LISIBLE';
    tg.replaceChildren(piste, mot);
  }
  if (!b) return;
  // Le code couleur du badge suit le même partage : ni vert ni rouge quand rien n'a été lu.
  b.className = 'modestate' + (lu ? (active ? ' bad' : ' ok') : '');
  // Non lu : DEUX voies y mènent, et une seule écrit d'elle-même. Sur un REJET (`!r.ok`), `fetchInto` a déjà
  // posé sa phrase dans le badge — l'écraser la ferait disparaître. Sur un REFUS SERVI EN 200, il n'a rien
  // écrit : ce corps est un succès pour lui. La cause du démon est alors dans `CAUSE_DU_MODE_NON_LU`, et sans
  // cette branche le badge restait VIDE à côté d'un interrupteur gris — un état non lu sans sa raison.
  if (!lu) {
    if (CAUSE_DU_MODE_NON_LU) {
      const dit = document.createElement('span');
      dit.textContent = 'Mode de réponse NON LU : le démon a refusé et en nomme la cause —';
      b.className = 'modestate bad';
      b.replaceChildren(dit, ' « ' + CAUSE_DU_MODE_NON_LU + ' »');
    }
    return;
  }
  // libellé descriptif à côté de l'interrupteur (état COURANT + conséquence), même code couleur.
  b.innerHTML = `<span class="fdot ${active ? 'bad' : 'ok'}"></span>` + (active ? 'Actif — réponses automatiques' : 'Observation — propositions seulement');
}
// `P10.26-q` — LA BASCULE DU MODE DIT SON REFUS. `mode_set` (daemon/src/handlers/engagement.rs) rend, sur un `COMMIT`
// refusé, cinq cent trois « MODE INCHANGÉ » (`P10.25-e`) : le mode reste celui d'avant. Mesuré avant ce lot : ce
// geste n'avait AUCUNE capture — le refus partait en promesse rejetée non traitée, rien n'était dit, et le mode
// n'était pas relu ; une demande qui n'aboutissait pas finissait de même. Le refus s'écrit dans le puits du
// panneau, sous son en-tête (un interrupteur d'en-tête n'a pas la place d'une cause entière), par la forme du point
// commun (`peindreLeRefusDUnGeste`, core.js), et le mode est RELU dans tous les cas : c'est le démon qui dit où il
// en est, pas la console.
function puitsDuRefusDuMode(tg) {
  const tete = tg && tg.closest ? tg.closest('.panelhead') : null;
  return tete && tete.parentNode ? puitsDuRefusDUnGeste(tete.parentNode, 'mode', tete.nextElementSibling) : null;
}
async function basculerLeMode() {
  const tg = $('#mode-toggle'); if (!tg) return;
  // P11.14-a — FAIL-CLOSED : `data-mode` vide = état NON LU. Sans état courant il n'y a pas de destination,
  // et le repli implicite était « armer ». Le bouton est déjà désarmé dans ce cas ; la garde ferme le chemin.
  if (tg.dataset.mode !== 'active' && tg.dataset.mode !== 'observe') return;
  const active = tg.dataset.mode === 'active';   // D13 — état COURANT via data-attribute (jamais className)
  const next = active ? 'observe' : 'active';
  // confirm DESTRUCTIF conservé à l'armement (passage en Actif) : exécution réelle sans approbation.
  if (next === 'active' && !await confirmModal('Mode ACTIF : les playbooks exécuteront les réponses AUTOMATIQUEMENT (réel, sans approbation). Confirmer ?', { okText: 'Activer', danger: true })) return;
  const puits = puitsDuRefusDuMode(tg); effacerLeRefusDUnGeste(puits);
  try { await apiSend('/mode', 'POST', { mode: next }); }
  catch (e) { peindreLeRefusDUnGeste(puits, e); }
  loadMode();
}
if ($('#mode-toggle')) $('#mode-toggle').onclick = basculerLeMode;

// --- playbooks (détection -> réponse) ---
const PB = { name: '#pb-name', query: '#pb-query', issoql: '#pb-issoql', kind: '#pb-kind', interval: '#pb-interval', window: '#pb-window', enabled: '#pb-enabled', banTtl: '#pb-ban-ttl', banUnit: '#pb-ban-unit', banNote: '#pb-ban-note' };
// `P11.25-a` (console) — LA DURÉE DU BAN D'UN PLAYBOOK. Le démon porte `ban_ttl_s` : un nombre ENTIER de secondes de 1 à
// 31536000, ou `null` = le défaut du serveur (`duree_de_ban_demandee`, daemon/src/handlers/playbooks.rs), et seule la
// riposte `ban_ip` le porte. La console le saisit en valeur + unité, le convertit en secondes EXACTES, envoie `null`
// quand le champ est vide (jamais un nombre deviné), et refuse avant envoi une valeur non entière ou hors borne. Le
// refus 400 du serveur reste le sien : `contentSubmit` le peint tel quel, aucune phrase de la console ne le remplace.
const BAN_TTL_MAX_S = 31536000;
// `UNITES_DE_LA_DUREE_DE_BAN` (les unités du sélecteur) est posée plus haut, avant le ban manuel (`P11.25-a`) qui la lit
// dès le premier `loadActions()` du chargement du module.
const MOTS_DE_LA_DUREE_DE_BAN = {
  defaut: { fr: 'défaut du serveur', en: 'server default' },
  defaut_servi: { fr: 'défaut du serveur ({duree})', en: 'server default ({duree})' },
  // Comme la conséquence servie par le démon (`action_consequence_pour_la_duree`, daemon/src/handlers/playbooks.rs) :
  // l'agent d'un hôte distant (collectors/respond.sh) applique la durée servie par la file s'il sait lire le JSON
  // (jq ou python3) ; sans lecteur, ou s'il est antérieur, il garde SA durée (`PLUME_BAN_DURATION`).
  note_vide: { fr: 'vide = {defaut} ; ne s\'applique qu\'à la riposte ban_ip ; l\'agent d\'un hôte distant applique cette durée s\'il lit le JSON (jq ou python3) ; sinon, ou s\'il est antérieur, il garde sa propre durée (PLUME_BAN_DURATION)',
    en: 'empty = {defaut}; applies to the ban_ip response only; a remote host\'s agent applies this duration if it can read JSON (jq or python3); otherwise, or if it is older, it keeps its own (PLUME_BAN_DURATION)' },
  refus: { fr: 'DURÉE DU BAN REFUSÉE AVANT ENVOI : « {valeur} » (unité : {unite}) n\'est pas un nombre entier dont le total tient entre 1 seconde et 31536000 secondes (365 jours). Rien n\'est envoyé ; videz le champ pour le défaut du serveur.',
    en: 'BAN DURATION REFUSED BEFORE SENDING: “{valeur}” (unit: {unite}) is not a whole number totalling between 1 second and 31536000 seconds (365 days). Nothing is sent; clear the field for the server default.' },
  refus_unite: { fr: 'DURÉE DU BAN REFUSÉE AVANT ENVOI : l\'unité « {unite} » n\'est pas l\'une de la console (secondes, minutes, heures, jours). Rien n\'est envoyé.',
    en: 'BAN DURATION REFUSED BEFORE SENDING: the unit “{unite}” is not one of the console\'s (seconds, minutes, hours, days). Nothing is sent.' },
  ligne: { fr: 'ban : {duree}', en: 'ban: {duree}' },
};
// Une durée en secondes dite à un humain : la plus grande unité qui la divise exactement, au singulier pour une seule
// (« 90 minutes », « 2 jours », « 1 heure »).
function dureeDeBanLisible(s) {
  const n = Number(s);
  const u = UNITES_DE_LA_DUREE_DE_BAN.find(x => n % x.s === 0) || UNITES_DE_LA_DUREE_DE_BAN[3];
  const combien = n / u.s;
  return combien + ' ' + faceDansLaLangue(combien === 1 ? u.un : u.mots);
}
// `ban_ttl_s` relu -> { valeur, unite } du formulaire. `null`/absent = champ vide (le défaut du serveur), unité heures.
// Une valeur qui ne tombe juste sur aucune unité plus grande reste en secondes, entière.
function dureeDeBanEnUnite(banTtlS) {
  if (banTtlS === null || banTtlS === undefined || banTtlS === '') return { valeur: '', unite: 3600 };
  const n = Number(banTtlS);
  if (!Number.isSafeInteger(n) || n <= 0) return { valeur: String(banTtlS), unite: 1 };
  const u = UNITES_DE_LA_DUREE_DE_BAN.find(x => n % x.s === 0);
  return { valeur: String(n / u.s), unite: u.s };
}
// Le champ saisi -> `{ ban_ttl_s }` à envoyer, ou `{ refus }` (phrase dite, rien envoyé). Vide = `null` EXPLICITE.
// Seuls des chiffres décimaux sont admis (pas de « 1.5 », « 1e3 », « -2 ») ; le total en secondes est borné 1..31536000.
function lireLaDureeDeBan(valeurSaisie, uniteS) {
  const brut = String(valeurSaisie === null || valeurSaisie === undefined ? '' : valeurSaisie).trim();
  if (brut === '') return { ban_ttl_s: null };
  // Une unité inconnue (option du balisage qui aurait dérivé, sélecteur vide) est REFUSÉE : la ramener aux secondes
  // enverrait « 2 » pour deux jours.
  const unite = String(uniteS ?? '').trim() === '' ? null : UNITES_DE_LA_DUREE_DE_BAN.find(x => x.s === Number(uniteS));
  if (!unite) return { refus: faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.refus_unite, { unite: String(uniteS ?? '') }) };
  const total = /^[0-9]+$/.test(brut) ? Number(brut) * unite.s : NaN;
  if (!Number.isSafeInteger(total) || total < 1 || total > BAN_TTL_MAX_S) {
    return { refus: faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.refus, { valeur: brut, unite: faceDansLaLangue(unite.mots) }) };
  }
  return { ban_ttl_s: total };
}
// La durée par défaut servie avec la liste (`ban_duration_s` de tête) : citée quand le démon l'a servie, jamais devinée.
let dureeDeBanParDefautServie = null;
function direLeDefautDeLaDureeDeBan() {
  return Number.isSafeInteger(dureeDeBanParDefautServie) && dureeDeBanParDefautServie > 0
    ? faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.defaut_servi, { duree: dureeDeBanLisible(dureeDeBanParDefautServie) })
    : faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.defaut);
}
function poserLesMotsDeLaDureeDeBan() {
  const sel = $(PB.banUnit);
  if (sel && sel.options) [...sel.options].forEach(o => { const u = UNITES_DE_LA_DUREE_DE_BAN.find(x => x.s === Number(o.value)); if (u) o.textContent = faceDansLaLangue(u.mots); });
  const champ = $(PB.banTtl); if (champ) champ.placeholder = faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.defaut);
  const note = $(PB.banNote); if (note) note.textContent = faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.note_vide, { defaut: direLeDefautDeLaDureeDeBan() });
}
// La durée que la riposte ban_ip de CE formulaire posera : celle du champ, le défaut servi quand il est vide, aucune
// quand il est refusé (ou que le défaut n'a pas été servi). C'est elle, et non le défaut global, que l'option
// « ban_ip » du sélecteur d'action dit — sans quoi le formulaire afficherait deux durées contraires.
function dureeDeBanDuFormulaire() {
  const champ = $(PB.banTtl), sel = $(PB.banUnit);
  const lue = lireLaDureeDeBan(champ ? champ.value : '', sel ? sel.value : '');
  if (lue.refus) return null;
  return lue.ban_ttl_s === null ? dureeDeBanParDefautServie : lue.ban_ttl_s;
}
function etiqueterLesActionsSelonLeFormulaire() { labelActionKindOptions(dureeDeBanDuFormulaire()); }
/* state: editingPb -> S (state.js) */
// Libellé humain d'une option du `<select id="pb-kind">` : le nom technique (la valeur envoyée) suivi de ce que
// l'action fait sur chaque cible. La durée du ban n'est JAMAIS devinée ici : c'est celle du formulaire ouvert
// (`dureeDeBanDuFormulaire` : le champ « Durée du ban », sinon `ban_duration_s` servi avec la liste). Sans durée
// établie, le libellé n'en dit aucune. Forme courte du démon (`duree_de_ban_lisible`) : heures, sinon minutes, sinon
// secondes — jamais arrondie.
function dureeDeBanCourte(s) {
  const n = Number(s);
  return n % 3600 === 0 ? (n / 3600) + ' h' : n % 60 === 0 ? (n / 60) + ' min' : n + ' s';
}
function actionKindOptionLabel(kind, banDurationS) {
  const en = LANG === 'en';
  const duree = Number.isSafeInteger(Number(banDurationS)) && Number(banDurationS) > 0 && banDurationS !== null ? dureeDeBanCourte(banDurationS) : null;
  const effet = {
    ban_ip: duree == null ? (en ? 'bans the source IP' : "bannit l'IP source") : (en ? 'bans the source IP for ' + duree : "bannit l'IP source " + duree),
    kill_pid: en ? 'terminates the target process' : 'termine le processus cible',
    stop_service: en ? 'stops the target service' : 'arrête le service cible',
  }[kind];
  return effet ? kind + ' — ' + effet : kind;
}
function labelActionKindOptions(banDurationS) {
  const sel = $('#pb-kind'); if (!sel || !sel.options) return;
  [...sel.options].forEach(o => { o.textContent = actionKindOptionLabel(o.value, banDurationS); });
}
// `P10.31-p` — l'aveu de tête d'une cause servie (« MODE NON LU : … ») est retiré : l'en-tête porte celui de la console,
// dans la langue de l'écran ; même règle que l'aperçu de rétention (web/retention.js).
const L_AVEU_EN_TETE_DE_LA_CAUSE_SERVIE = /^\p{Lu}[\p{Lu}'’ ]* NON (?:RE)?LUE?S? ?: */u;
async function loadPlaybooks() {
  const wrap = $('#pb-list'); if (!wrap) return;
  const d = await fetchInto(wrap, '/playbooks'); if (!d) return;   // P11.14-a : la cause est écrite dans le panneau
  // `P10.31-m` — UN MODE NON LU N'EST PAS « OBSERVATION ». Le démon sert `mode: null` et la cause sous `mode_non_lu`
  // quand la lecture de `plume_mode` rate (`playbooks_list`, daemon/src/handlers/playbooks.rs) ; `d.mode || 'observe'`
  // peignait alors « PROPOSÉ … pas exécuté » sur un déploiement qui peut être Actif et EXÉCUTER. Seul un mode LU
  // (`active` ou `observe`) donne sa conséquence ; tout autre valeur — `null`, mais aussi un champ ABSENT — se dit NON
  // LU. DÉCISION pour le champ absent : aucune version du démon ne l'omet (même le corps d'une liste illisible le
  // porte), donc son absence n'est jamais un « observe » établi ; la console nomme alors sa propre cause.
  const playbooks = d.playbooks || [], ban_duration_s = d.ban_duration_s === undefined ? null : d.ban_duration_s;
  const mode = d.mode === 'active' || d.mode === 'observe' ? d.mode : null;
  // Un mode SERVI mais hors des deux valeurs (base éditée à la main : `mode_set` normalise) n'est pas « non servi » :
  // la cause dit la valeur reçue au lieu de prétendre qu'aucune ne l'a été.
  const causeDuModeNonLu = mode ? '' : (d.mode_non_lu ? String(d.mode_non_lu).trim()
    : (d.mode === null || d.mode === undefined)
      ? faceDansLaLangue({ fr: 'le démon n\'a pas servi le mode global', en: 'the daemon did not serve the global mode' })
      : faceDansLaLangue({ fr: 'le démon a servi un mode inconnu : {valeur}', en: 'the daemon served an unknown mode: {valeur}' }, { valeur: String(d.mode) }));
  // `P11.25-a` — le défaut servi est retenu, puis l'option « ban_ip » dit la durée du FORMULAIRE (le défaut quand le
  // champ est vide) : la même que le champ, jamais une seconde durée contraire.
  dureeDeBanParDefautServie = Number.isSafeInteger(ban_duration_s) && ban_duration_s > 0 ? ban_duration_s : null; poserLesMotsDeLaDureeDeBan();
  etiqueterLesActionsSelonLeFormulaire();
  // `P10.7-f` — LA LISTE EST AVOUÉE, LE MODE RESTE PEINT. Le démon sert `{playbooks: [], mode,
  // ban_duration_s, error: <cause>}` : `mode` et la durée du ban NE DÉRIVENT PAS de la lecture qui a
  // échoué (le mode a sa propre lecture, la durée est une constante), d'où l'appel ci-dessus, conservé —
  // les options d'action gardent leur libellé exact. Ce qui n'est pas lu, c'est la LISTE, et
  // `muted('aucun playbook')` dirait qu'aucune réponse automatique n'est armée : en mode Actif, c'est
  // l'inverse même de ce que l'exploitant doit croire. L'aveu passe AVANT `takePendingNote`, qui CONSOMME
  // la note du playbook qu'on vient de créer — la jeter ici perdrait un fait, lui, établi.
  if (d.error) {
    const aveu = document.createElement('div'); aveu.className = 'bad'; aveu.style.cssText = 'margin:0;font-size:12px';
    const dit = document.createElement('span');
    dit.textContent = 'Playbooks NON LUS : le démon a refusé et en nomme la cause —';
    aveu.append(dit, ' « ' + String(d.error).trim() + ' »');
    wrap.replaceChildren(aveu);
    return;
  }
  wrap.replaceChildren();
  const note = takePendingNote('playbooks'); if (note) wrap.appendChild(note); // P11.1-e
  if (!mode) {
    const aveuDuMode = document.createElement('div'); aveuDuMode.className = 'bad'; aveuDuMode.style.cssText = 'margin:0 0 6px;font-size:12px';
    // `P10.31-p` — un seul aveu, celui de la console dans la langue de l'écran : l'aveu de tête de la cause servie
    // (« MODE NON LU : … », playbooks.rs) est retiré, le reste de la cause est rendu tel quel.
    const corpsDeLaCause = (d.mode_non_lu && causeDuModeNonLu.replace(L_AVEU_EN_TETE_DE_LA_CAUSE_SERVIE, '')) || causeDuModeNonLu;
    aveuDuMode.textContent = faceDansLaLangue({ fr: 'Mode des réponses automatiques NON LU — « {cause} »', en: 'Automatic response mode NOT READ — “{cause}”' }, { cause: corpsDeLaCause });
    wrap.appendChild(aveuDuMode);
  }
  if (!playbooks.length) { wrap.appendChild(muted('aucun playbook')); return; }
  // groupe repliable « Playbooks » (même chrome que Détection/Parseurs) — tri par nom (localeCompare)
  playbooks.sort((a, b) => (a.name || '').localeCompare(b.name || ''));
  const set = lsSet('soc_pb_collapsed');
  // `P11.15-b` : le corps n'est bâti qu'au premier dépli — un groupe replié ne construisait pas moins de
  // lignes qu'un groupe ouvert, la feuille se contentait de les masquer.
  wrap.appendChild(collapsibleGroup(set, 'soc_pb_collapsed', 'playbooks', 'Playbooks', playbooks.length, () => playbooks.map(p => pbRow(p, mode))));
}
// Modèle de ligne d'un playbook : la MÊME forme que ruleRowModel / runbookRowModel (`producer_ui.js`).
// `P11.2-b` : la conséquence vient du serveur (`consequence`, durée du ban incluse) et se lit dans les deux
// états ; l'activation CONFIRME (elle arme une action réseau/processus) ; le mode global dit si ON exécute
// (Actif) ou propose (Observation : file Actions, en attente, dry-run).
function playbookRowModel(p, mode) {
  let consequence = (p.consequence || ('-> ' + p.action_kind)) + (mode === 'active' ? ' — mode Actif : EXÉCUTÉ sans approbation' : ' — mode Observation : PROPOSÉ dans Actions (en attente, dry-run), pas exécuté');
  // `P10.31-m` : un mode non lu (`null`) ne prend la conséquence d'aucun des deux modes.
  if (mode !== 'active' && mode !== 'observe') consequence = (p.consequence || ('-> ' + p.action_kind)) + faceDansLaLangue({ fr: ' — mode NON LU : EXÉCUTÉ sans approbation si le démon est en Actif, PROPOSÉ s\'il est en Observation', en: ' — mode NOT READ: EXECUTED without approval if the daemon is Active, PROPOSED if it is in Observation' });
  return {
    family: 'playbook', name: p.name, origin: p.managed, enabled: !!p.enabled, consequence,
    // #1c-toggle : (dés)activation ADMIN-only via /enabled (audité + persistant pour les overlays config.d).
    toggleAllowed: socIsAdmin(), toggleDeniedReason: "l'activation/désactivation d'un playbook est réservée à l'administrateur",
    confirmOnEnable: true,
    onToggle: next => (effacerLeRefusDUnGeste(puitsDesPlaybooks()), apiSend('/playbooks/' + p.id + '/enabled', 'POST', { enabled: next })),
    onRefus: (e) => peindreLeRefusDUnGeste(puitsDesPlaybooks(), e),
    summary: '-> ' + p.action_kind, summaryTitle: p.query,
    meta: 'toutes les ' + (p.interval_s || 0) + ' s sur ' + (p.window_s || 0) + ' s'
      // `P11.25-a` — la durée du ban d'un `ban_ip` : la sienne (`ban_ttl_s`) ou le défaut du serveur, dit tel quel.
      + (p.action_kind === 'ban_ip' ? ' · ' + faceDansLaLangue(MOTS_DE_LA_DUREE_DE_BAN.ligne, { duree: Number.isSafeInteger(p.ban_ttl_s) ? dureeDeBanLisible(p.ban_ttl_s) : direLeDefautDeLaDureeDeBan() }) : ''),
  };
}
function pbRow(p, mode) {
  const row = producerRow(playbookRowModel(p, mode));
  const meta = row.metaEl;
  const test = rowButton('Tester', { title: 'Liste les cibles que la requête rend maintenant, sans poser d\'action', onClick: async () => {
    const puits = puitsDesPlaybooks(), avant = commencerLEssaiDUneLigne(puits, meta);   // `P10.23-t`
    let j;
    try { j = await apiSend('/playbooks/' + p.id + '/test'); } catch (e) { refuserLEssaiDUneLigne(puits, meta, avant, e); return; }
    conclureLEssaiDUneLigne(puits, meta, avant, j, (x) => x.valides !== undefined || Array.isArray(x.targets), (x) => {
      meta.textContent = faceDansLaLangue({ fr: '{n} cible(s) : {cibles}', en: '{n} target(s): {cibles}' }, { n: x.valides, cibles: (x.targets || []).slice(0, 5).join(', ') });
    });
  } });
  // MIROIR UX : éditer un playbook BASELINE (seed/builtin managed=0) est réservé admin (403 serveur).
  const baselineLocked = !socIsAdmin() && p.managed === 0;
  const edit = rowButton('Éditer', { cls: 'crud-btn', disabled: baselineLocked, title: baselineLocked ? 'playbook baseline (seed/builtin) : édition réservée à l\'administrateur' : '', onClick: baselineLocked ? null : () => openPbForm(p) });
  const del = rowButton('', { cls: 'crud-btn', icon: ic('x'), title: 'Supprimer' });
  if (gateDeleteBtn(del, p.managed)) del.onclick = async () => { if (await confirmModal(faceDansLaLangue({ fr: 'Supprimer le playbook "{nom}" ?', en: 'Delete the playbook "{nom}"?' }, { nom: p.name }), { danger: true })) { if (await contentDelete('/playbooks/' + p.id, 'playbook', puitsDesPlaybooks())) loadPlaybooks(); } };
  row.append(test, edit, del);
  return row;
}
function openPbForm(p) {
  S.editingPb = p ? p.id : null;
  $('#pb-form').classList.remove('hidden');
  $(PB.name).value = p ? p.name : '';
  $(PB.query).value = p ? p.query : '';
  $(PB.issoql).value = p ? (p.is_soql ? '1' : '0') : '1';
  if (!socIsAdmin()) $(PB.issoql).value = '1'; // SQL brut = admin only (toggle masqué côté non-admin)
  $(PB.kind).value = p ? p.action_kind : 'ban_ip';
  $(PB.interval).value = p ? p.interval_s : 300;
  $(PB.window).value = p ? p.window_s : 3600;
  $(PB.enabled).checked = p ? p.enabled : true;
  // `P11.25-a` — la durée relue dans la plus grande unité qui la divise exactement, sinon en secondes ; vide = défaut.
  const duree = dureeDeBanEnUnite(p ? p.ban_ttl_s : null);
  $(PB.banTtl).value = duree.valeur; $(PB.banUnit).value = String(duree.unite);
  poserLesMotsDeLaDureeDeBan(); etiqueterLesActionsSelonLeFormulaire();
  // P11.1-e : la destination est dite AVANT d'enregistrer (condition = requête, 1re colonne = cible ; action = enum).
  const res = $('#pb-result'); if (res) { res.className = 'muted'; res.replaceChildren(destinationNote('actions', '', '')); }
  $(PB.name).focus();
}
if ($('#pb-new')) $('#pb-new').onclick = () => openPbForm(null);
if ($('#pb-cancel')) $('#pb-cancel').onclick = () => $('#pb-form').classList.add('hidden');
// `P11.25-a` — le gestionnaire nommé (et exporté) : les témoins le jouent sur l'instance de leur langue.
async function enregistrerLePlaybookDuFormulaire(e) {
  if (e && e.preventDefault) e.preventDefault();
  // SQL brut réservé admin (garde-fou #2) : un non-admin envoie toujours GXQL (le serveur 403 sinon).
  const body = { name: $(PB.name).value.trim() || 'Playbook', query: $(PB.query).value.trim(), is_soql: socIsAdmin() ? ($(PB.issoql).value === '1') : true, action_kind: $(PB.kind).value, interval_s: Number($(PB.interval).value) || 300, window_s: Number($(PB.window).value) || 3600, enabled: $(PB.enabled).checked };
  if (!body.query) { formMsg('#pb-result', 'requête requise', true); toast('requête requise', 'bad'); return; }
  // `P11.25-a` — la durée du ban, toujours portée : `null` (défaut du serveur) ou des secondes entières ; refusée avant envoi.
  const duree = lireLaDureeDeBan($(PB.banTtl).value, $(PB.banUnit).value);
  if (duree.refus) { formMsg('#pb-result', duree.refus, true); return; }
  body.ban_ttl_s = duree.ban_ttl_s;
  // garde-fous #1/#3 : le serveur valide (requête compile, action ∈ enum fermé). Erreur -> {error} affiché, formulaire OUVERT.
  if (!await contentSubmit(S.editingPb ? '/playbooks/' + S.editingPb : '/playbooks', body, '#pb-result')) return;
  $('#pb-form').classList.add('hidden');
  announceCreated('playbooks', 'actions', body.name, suiteDUnProducteurCree(body.enabled, body.interval_s, MOTS_DES_NOTES_DE_DETECTION.playbook_off)); // P11.1-e, `P10.29-c`
  loadPlaybooks();
}
if ($('#pb-form')) $('#pb-form').addEventListener('submit', enregistrerLePlaybookDuFormulaire);
// `P11.25-a` — l'option « ban_ip » suit la saisie : chaque frappe dans le champ, chaque changement d'unité.
if ($(PB.banTtl)) $(PB.banTtl).addEventListener('input', etiqueterLesActionsSelonLeFormulaire);
if ($(PB.banUnit)) $(PB.banUnit).addEventListener('change', etiqueterLesActionsSelonLeFormulaire);
poserLesMotsDeLaDureeDeBan();
loadPlaybooks();
loadMode();

// `P10.20-q` : le DISCRIMINANT des trois refus de `action_approve` et le vocabulaire qui les peint
// partent pour être confrontés aux littéraux LUS dans l'arbre du démon, dans les DEUX sens (harnais
// ESM, témoin 101) — un motif élargi doit faire rougir un verdict négatif, pas passer inaperçu.
// `P10.20-y` : les DEUX ouvertures neuves partent NUES, en plus de la clé qui les emploie (témoin 102).
// MESURÉ : jugées seulement à travers `cleDuRefusDeRiposte`, elles sont ABRITÉES par les branches qui
// les précèdent — élargir celle de l'approbation sans trace jusqu'à `/APPROBATION/` ne changeait aucun
// verdict, sa voisine étant reconnue un cran plus haut. Un discriminant dont l'élargissement ne se voit
// pas n'est pas gardé ; il est donc confronté aux littéraux du démon SANS passer par l'aiguillage.
export { cleDuRefusDeRiposte, motDuRefusDeRiposte, OUVERTURE_DE_L_APPROBATION_SANS_TRACE, OUVERTURE_DU_BAN_NON_ARME,
  // `P10.27-d` — les deux essais en lecture seule, joués par le témoin 119 sous la langue de leur instance.
  essayerLaRegleDuFormulaire, essayerLeParseurDuFormulaire,
  // `P10.23-q` — le refus retenu d'une riposte et son avis quand aucune ligne ne le porte (témoin 121).
  noterLeRefusDeRiposte, direLeRefusQueAucuneLigneNaPris,
  // `P10.21-a` — les TROIS ouvertures du lot 101 rejoignent les deux du lot 102 : nues, pour que le
  // témoin les confronte aux littéraux du démon sans passer par l'aiguillage qui les abritait.
  OUVERTURE_DE_LA_RIPOSTE_NON_LUE, OUVERTURE_DE_L_APPROBATION_NON_ENREGISTREE, OUVERTURE_DE_LA_RIPOSTE_INTROUVABLE,
  // `P10.20-w` — et les deux de l'ANNULATION, nues elles aussi : chacune a une voisine dont elle ne
  // diffère que par un mot, et l'ordre des branches ne prouverait rien de cette différence-là.
  OUVERTURE_DE_L_ANNULATION_NON_ENREGISTREE, OUVERTURE_DE_LA_RIPOSTE_NON_ANNULABLE, renderCoverage, loadRules, renderRules, peindreLeMode, poserLaRechercheDesRegles, apresEnregistrementDUneRegle, ouvrirLesReglesDeLaTechnique, ouvrirLaCreationPourLaTechnique, loadNotifiers, loadParsers, loadActions, dessinerLesActions, poserLaRechercheDesActions, apresCreationDUneAction, texteCherchableDUneAction, laFenetreBorneLeRegistre, loadMode, basculerLeMode, reparserLesEvenements, MOTS_DU_REPARSE, loadPlaybooks, enregistrerLeCanalDuFormulaire, parserRow, notifRow, motDeLaBorneDesActions, ruleRowModel, ruleRow, texteCherchableDUneRegle, playbookRowModel, pbRow, actionKindOptionLabel,
  // `P11.25-a` (console) — la durée du ban d'un playbook, jugée par les témoins 170-172.
  dureeDeBanEnUnite, lireLaDureeDeBan, dureeDeBanLisible, openPbForm, enregistrerLePlaybookDuFormulaire, UNITES_DE_LA_DUREE_DE_BAN,
  // `P11.25-g` (console) — la requête de preuves d'une règle, peinte et gardée à l'enregistrement (témoin 185).
  openRuleForm, enregistrerLaRegleDuFormulaire,
  // `P11.25-a` (console) — le ban manuel sous le secret des gestes, jugé par les témoins 193-194.
  peindreLeBanManuel, lireLeBanManuel, direLIssueDuBanManuel, chargerLaListeDesBans, MOTS_DU_BAN_MANUEL };
