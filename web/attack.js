// attack.js — matrice de couverture MITRE ATT&CK (espace Détection & Réponse, onglet « ATT&CK »).
// ADDITIF, comportement-préservant. LECTURE seule, viewer+ (donnée de posture, pas un secret).
//
// P11.6-b — UNE TECHNIQUE EST UNE PORTE, PAS UNE CASE DE TABLEAU. La matrice disait la couverture et
// laissait l'analyste repartir de zéro dans un autre panneau. MESURÉ le 2026-08-23 sur les routes servies
// et sur cette surface : la sortie « alertes » EXISTAIT DÉJÀ (le clic posait la facette de la technique
// sur la file d'alertes, `setAlertMitreFilter`, cf. `P11.1-b`), et de là le lien exact vers l'Explore est
// celui que le démon sert AVEC chaque alerte (`search_link`, `P11.1-a`). Ce module ne fabrique donc AUCUNE
// requête : la sortie « détections » reste ce même appel, inchangé. Ce qui manquait, ce sont les deux
// autres sorties — les RÈGLES qui couvrent la technique, et le geste qui la couvrirait quand rien ne la
// couvre. `/api/coverage/attack` ne sert que des COMPTES par technique (aucun identifiant de règle) : la
// porte des règles n'invente pas une jointure côté console, elle ouvre le panneau des règles SUR la
// technique, par la recherche partagée (`P11.12-a`) — l'identifiant d'une cellule est la technique PARENTE,
// et l'inclusion de chaîne y retrouve aussi les règles taguées par une sous-technique.
// Endpoint (construit par le daemon — item concurrent) :
//   GET /api/coverage/attack -> { tactics:[{ tactic, rule_count, covered,
//                                            techniques:[{ tid, name|null, rule_count, alert_count, covered }] }],
//                                 totals }
// Rendu : tactiques en COLONNES, techniques en CELLULES colorées par couverture (couvert = échelle verte
// selon rule/alert_count, `rule_count` seul quand les comptes d'alertes ne sont pas établis ; non couvert =
// grisé -> les ANGLES MORTS ressortent). Clic technique -> ses alertes.
// DÉGRADATION : si l'endpoint 404 (daemon non déployé), message « couverture indisponible » (pas d'erreur dure).
// SÉCU UI : tout en textContent/attributs (anti-XSS). Aucune mutation (aucun apiSend).
import { $, LANG, api, muted, socIsAdmin, socRole, closeModals, faceDansLaLangue, noeudDuRefusDUneLecture } from './core.js';
import { setAlertMitreFilter } from './app.js';
import { openSigmaImport } from './sigmaimport.js';
import { PORTES_DE_TECHNIQUE as PORTES } from './registres.js'; // `P11.21-f` : les portes vivent dans un module feuille, jamais en zone morte

// P11.6-a — LE NOM D'UNE TECHNIQUE EST DÉRIVÉ, JAMAIS LAISSÉ VIDE. MESURÉ le 2026-08-22 : le démon
// n'émettait aucun `name` et cette matrice rendait `t.name || ''` -> TOUTES les cellules (183 techniques
// du catalogue) n'avaient qu'un numéro. Le nom servi par le démon (`attack_names`, sous-technique résolue
// par son parent côté serveur) est la SEULE source ; sinon le MOT « nom inconnu » — un identifiant hors
// catalogue (retiré, personnalisé, mal saisi) se DIT, il ne se tait pas. `null` = inconnu ; jamais vide.
//
// P11.6-c — CETTE MATRICE N'A PLUS DE SECONDE SOURCE. Elle repliait sur la table de `core.js` quand le
// démon ne nommait pas ; cette table était un second porteur du même savoir, et un repli recopié à la main
// n'est pas un repli mais une source qui vieillit sans le dire. MESURÉ le 2026-08-24, sur les deux textes :
// la route `/api/coverage/attack` émet un nom pour CHACUNE des techniques qu'elle énumère (elle parcourt
// tout le catalogue, tactique par tactique) et ne rend jamais de sous-technique — les tags y sont repliés
// sur leur technique parente. Le repli ne pouvait donc s'appliquer qu'à ce que la route ne sert pas : rien.
// Il ne couvrait en pratique qu'un démon ANTÉRIEUR au nom servi, et dans ce cas la console n'a jamais à
// deviner : l'absence est DITE (« nom inconnu ») et l'infobulle en donne la raison. Une console qui connaît
// 14 libellés par cœur sur 183 ne rend pas ce cas meilleur, elle le rend inégal.
const NOM_INCONNU = 'nom inconnu';
// `P10.29-c` — LES RÉSUMÉS COMPOSÉS DE LA MATRICE, DANS LES DEUX LANGUES. MESURÉ AVANT CE LOT (témoin 120c) : le compte d'une
// cellule (« source manquante », « 3r/2a »), son infobulle d'état, le sous-titre d'une tactique et la synthèse de la
// légende (« Couverture : 12 / 40 technique(s) · … ») étaient composés en français autour de leurs nombres, et le
// restaient sous `LANG='en'` — le lexique ne traduit qu'un nœud entier. Les faces françaises sont celles d'avant.
const MOTS_DES_RESUMES_ATTACK = {
  etat_couvert: { fr: '{rc} règle(s) · {minorant}{ac} alerte(s)', en: '{rc} rule(s) · {minorant}{ac} alert(s)' },
  etat_en_attente: { fr: "EN ATTENTE DE SOURCE — {n} règle(s) activée(s) portent cette technique, mais rien sur cette base ne produit ce qu'elles interrogent", en: 'WAITING FOR A SOURCE — {n} enabled rule(s) carry this technique, but nothing on this base produces what they query' },
  sources_a_brancher: { fr: '. Source(s) à brancher : {liste}', en: '. Source(s) to connect: {liste}' },
  fichiers_a_copier: { fr: '. Fichier(s) à copier : {liste}', en: '. File(s) to copy: {liste}' },
  etat_eteinte: { fr: 'RÈGLE ÉTEINTE — {n} règle(s) existent sur cette technique, désactivées : {regles}', en: 'DISABLED RULE — {n} rule(s) exist on this technique, disabled: {regles}' },
  sources_avant_activation: { fr: ". Source(s) à brancher avant de l'activer : {liste}", en: '. Source(s) to connect before enabling it: {liste}' },
  activer_suffit: { fr: ". L'activer depuis le panneau des règles suffit", en: '. Enabling it from the rules panel is enough' },
  angle_mort: { fr: 'ANGLE MORT — aucune règle ne couvre cette technique. Importez un ruleset Sigma pour la couvrir (bouton « Importer un ruleset Sigma »).', en: 'BLIND SPOT — no rule covers this technique. Import a Sigma ruleset to cover it (“Import a Sigma ruleset” button).' },
  identifiant_hors_catalogue: { fr: '{nom} : identifiant hors du catalogue ATT&CK connu de la console (technique retirée, personnalisée ou mal saisie)', en: '{nom}: identifier outside the ATT&CK catalogue known to the console (technique retired, custom or mistyped)' },
  clic_porte: { fr: 'Clic : ses règles, ses alertes, et le geste qui la couvrirait', en: 'Click: its rules, its alerts, and the action that would cover it' },
  detail_en_attente_sources: { fr: ' {n} règle(s) en attente · source(s) à brancher : {liste}.', en: ' {n} rule(s) waiting · source(s) to connect: {liste}.' },
  detail_en_attente_sans_source: { fr: " {n} règle(s) en attente ; la matrice ne nomme aucune source, cette surface n'en invente pas.", en: ' {n} rule(s) waiting; the matrix names no source, this surface does not invent one.' },
  detail_fichiers: { fr: ' Fichier(s) à copier : {liste}.', en: ' File(s) to copy: {liste}.' },
  detail_eteintes: { fr: ' {n} règle(s) éteinte(s) : {regles}.', en: ' {n} disabled rule(s): {regles}.' },
  detail_sources: { fr: ' Source(s) à brancher : {liste}.', en: ' Source(s) to connect: {liste}.' },
  couverte_par: { fr: '{rc} règle(s) la couvrent · {minorant}{ac} alerte(s) sur la fenêtre de la matrice.', en: '{rc} rule(s) cover it · {minorant}{ac} alert(s) over the matrix window.' },
  // `P11.21-j` — les trois bouts composés qui restaient français dans la face anglaise de l'infobulle et de la fiche :
  // le nom d'une technique inconnue collé à une phrase, les guillemets d'un nom de règle servi, et le reste compté.
  nom_inconnu: { fr: 'nom inconnu', en: 'unknown name' },
  regle_nommee: { fr: '« {nom} »', en: '“{nom}”' },
  et_autres: { fr: ' et {n} autre(s)', en: ' and {n} other(s)' },
  sous_titre_de_tactique: { fr: '{couvertes} / {total} couverte(s){attente}{eteinte}', en: '{couvertes} / {total} covered{attente}{eteinte}' },
  sous_titre_attente: { fr: ' · {n} en attente de source', en: ' · {n} waiting for a source' },
  sous_titre_eteinte: { fr: ' · {n} avec règle éteinte', en: ' · {n} with a disabled rule' },
  synthese: { fr: 'Couverture : {cov} / {tech} technique(s) · {angles} angle(s) mort(s) · {att} en attente de source · {ete} avec règle éteinte', en: 'Coverage: {cov} / {tech} technique(s) · {angles} blind spot(s) · {att} waiting for a source · {ete} with a disabled rule' },
};
const motDesResumesAttack = (cle, valeurs) => faceDansLaLangue(MOTS_DES_RESUMES_ATTACK[cle], valeurs);
function techniqueDisplayName(t) {
  const servi = t && typeof t.name === 'string' ? t.name.trim() : '';
  return servi || null;
}

// Intensité de couverture d'une technique — le SEUL endroit qui décide du poids : la teinte de la cellule,
// le maximum commun de l'échelle et l'ordre de la colonne le lisent tous ici, avec l'état de la lecture.
// Lecture entière : max(rule_count, alert_count), comme avant `P11.21-j`. Comptes d'alertes NON ÉTABLIS
// (`comptesDAlertesNonEtablis`, la cause servie avec la matrice) : `rule_count` SEUL. La cause sépare les
// deux — la couverture ne vient pas de la lecture tronquée, les alertes sont des MINORANTS — et une teinte
// dérivée d'un minorant peindrait une cellule plus pâle qu'elle ne l'est, et fausserait l'échelle entière
// dès que le sous-compte le plus haut en fixerait le maximum. Le nombre affiché garde, lui, son « ≥ ».
function techWeight(t, comptesDAlertesNonEtablis) {
  const regles = Number(t && t.rule_count) || 0;
  if (comptesDAlertesNonEtablis) return regles;
  return Math.max(regles, Number(t && t.alert_count) || 0);
}

// P9.5-a — LE TROISIÈME ÉTAT D'UNE TECHNIQUE, LU UNE SEULE FOIS.
//
// CE QUE CETTE SURFACE DISAIT ET QUI ÉTAIT FAUX, RETIRÉ LE 2026-08-27. Le démon avait cessé de compter
// couvertes les techniques dont la seule règle est activée mais qu'aucun producteur ne nourrit — la
// correction juste. Il ne servait pourtant que DEUX états, et cette surface rendait donc la règle affamée
// avec le vocabulaire de l'absence : « ANGLE MORT : aucune règle activée ne couvre cette technique »,
// la sortie vers la règle INERTE (« il n'y a rien à ouvrir »), et « Créer la règle qui la couvrira » mis
// en avant. Les trois étaient FAUX pour cette population : la règle EXISTE, elle est ACTIVÉE, et le geste
// prescrit est nuisible — une seconde règle qui n'épingle aucune source rendrait la technique de nouveau
// « couverte » sans que rien ne tire davantage. Un mensonge en remplaçait un autre.
//
// LE DÉMON SERT MAINTENANT LA RAISON (`rules_en_attente_de_source`, `sources_manquantes`), et c'est elle
// qui rend ce cas ACTIONNABLE : brancher le producteur suffit, aucune règle à écrire. `enAttente` ne se
// confond ni avec le premier état (elle ne couvre pas : `covered` reste faux, ce qui est vrai — rien ne
// peut la déclencher) ni avec le dernier (une règle la porte, et la console doit y MENER).
//
// DEUX BORNES, ÉCRITES : un démon ANTÉRIEUR ne sert aucune des deux clés — `enAttente` vaut alors 0 et la
// technique retombe dans « angle mort », c'est-à-dire le comportement d'avant, jamais une affirmation
// neuve ; et la liste des sources peut être VIDE alors que le compte ne l'est pas (le démon a compté sans
// pouvoir nommer) — la porte le DIT plutôt que d'afficher une énumération vide.
function reglesEnAttente(t) { return Math.max(0, Number(t && t.rules_en_attente_de_source) || 0); }
function sourcesManquantes(t) {
  const v = t && t.sources_manquantes;
  return Array.isArray(v) ? v.filter(x => typeof x === 'string' && x.trim()).map(x => x.trim()) : [];
}
// Une technique est EN ATTENTE DE SOURCE quand rien ne peut la déclencher ET qu'une règle la porte déjà.
function enAttenteDeSource(t) { return !(t && t.covered) && reglesEnAttente(t) > 0; }

// `P9.5-a` (2026-09-10) — LE QUATRIÈME ÉTAT : UNE RÈGLE EXISTE, ÉTEINTE. Sur une installation fraîche, la
// règle Vault est semée désactivée faute de producteur et la règle YARA l'est par intention ; la matrice
// les rendait comme des techniques que personne n'a jamais portées, et la porte prescrivait « créer la
// règle ». Le démon sert désormais le compte des règles éteintes, leurs noms (bornés, le compte dit le
// reste), la raison par règle (sources manquantes : vide = l'activer suffit), et LE GESTE — le fichier à
// copier et sa destination — pour chaque source que le dépôt sait produire.
function reglesEteintes(t) { return Math.max(0, Number(t && t.regles_eteintes) || 0); }
function reglesEteintesNommees(t) {
  const v = t && t.regles_eteintes_nommees;
  return Array.isArray(v) ? v.filter(r => r && typeof r.name === 'string' && r.name.trim()) : [];
}
function gestesDeBranchement(t) {
  const v = t && t.gestes;
  return Array.isArray(v) ? v.filter(g => g && typeof g.source === 'string' && typeof g.fichier === 'string' && g.fichier.trim()) : [];
}
// Une technique PORTE UNE RÈGLE ÉTEINTE quand rien ne tire, qu'aucune règle activée n'attend sa source, et
// qu'une règle existe, désactivée. L'ordre des états suit ce que l'exploitant peut FAIRE : regarder,
// brancher, activer, écrire.
function avecRegleEteinte(t) { return !(t && t.covered) && reglesEnAttente(t) === 0 && reglesEteintes(t) > 0; }
// Les sources manquantes d'une règle éteinte, réunies : une règle éteinte faute de producteur porte la
// sienne ; une règle éteinte par intention n'en porte aucune.
function sourcesManquantesDesEteintes(t) {
  const out = [];
  reglesEteintesNommees(t).forEach(r => (Array.isArray(r.sources_manquantes) ? r.sources_manquantes : []).forEach(s => { if (typeof s === 'string' && s.trim() && !out.includes(s.trim())) out.push(s.trim()); }));
  return out;
}
// Le geste, en un mot par fichier : « deploy/x.input.example → /etc/plume/inputs.d/x.input » ; sans
// destination, le fichier seul (le producteur n'est pas un fichier que l'on copie).
function motDesGestes(t) {
  return gestesDeBranchement(t).map(g => g.destination ? g.fichier + ' → ' + g.destination : g.fichier).join(' ; ');
}
// Les noms des règles éteintes, bornés par le démon, et le reste compté.
function motDesReglesEteintes(t) {
  const noms = reglesEteintesNommees(t).map(r => motDesResumesAttack('regle_nommee', { nom: r.name.trim() }));
  const reste = reglesEteintes(t) - noms.length;
  return noms.join(', ') + (reste > 0 ? motDesResumesAttack('et_autres', { n: reste }) : '');
}

// Teinte d'une cellule couverte : color-mix de --ok, d'autant plus soutenu que la couverture est dense.
// `w` = poids de la technique, `max` = poids max observé -> pourcentage 16..58 %.
// PLAFOND 58 % (peaufinage lisibilité) : au-delà le vert sature et le texte (--fg) décroche du contraste
// dans les DEUX thèmes (sombre : le vert s'éclaircit vers le fg clair ; clair : le vert fonce vers le fg
// sombre). Le dégradé de densité reste lisible ; la légende ci-dessous reflète les mêmes bornes.
function coveredBg(w, max) {
  const t = max > 0 ? Math.min(1, w / max) : 0;
  const pct = Math.round(16 + t * 42);
  return 'color-mix(in srgb, var(--ok) ' + pct + '%, transparent)';
}

// `P11.21-j` — LE SOUS-COMPTE SE DIT SUR LA CELLULE, PAS SEULEMENT EN TÊTE DE PAGE.
//
// LE CONSTAT EST À L'ÉCHELLE DE LA CELLULE, ET `P11.21-i` NE L'A FERMÉ QU'À CELLE DE LA PAGE. L'aveu ouvre
// le rendu, au-dessus de la matrice. Un lecteur qui survole une cellule sans avoir lu ce bandeau lit
// `1r/0a` comme un COMPTE ; sur une matrice de couverture purple, un compte d'alertes trop bas se lit
// « angle mort de détection », et c'est le verdict le plus coûteux que cette surface puisse rendre.
//
// LA QUESTION TRANCHÉE, ET LE CHIFFRE QUI LA TRANCHE (mesuré le 2026-08-30). Descendre le mot dans la
// FABRIQUE DE CELLULE, ou faire REFUSER à la page les ratios qu'elle sait partiels ? La seconde branche
// est écartée pour deux raisons, l'une mesurée, l'autre lue dans le démon :
//   * LA TAILLE — une matrice réelle compte 183 cellules, pas « beaucoup ». C'est le nombre d'entrées du
//     catalogue partagé (`guatx_core::attack::CATALOG`, épinglé par `daemon/Cargo.lock` sur v0.2.4,
//     07b13cf), chacune rendue UNE fois puisque `techniques_for_tactic` filtre sur la tactique unique de
//     l'entrée. Un booléen évalué 183 fois ne pèse rien devant les quatre `createElement`, la fermeture de
//     clic et l'infobulle que chaque cellule construit déjà. Le « chemin très chaud » n'existe pas ici :
//     c'est mesuré, pas supposé, et l'argument de coût qui poussait vers l'autre branche tombe.
//   * LE SENS DE L'ERREUR — refuser les ratios ferait voir MOINS à l'exploitant, et moins que ce qui est
//     ÉTABLI : la cause servie sur cette route dit que seuls les comptes d'ALERTES sont des sous-comptes,
//     et que la couverture (`covered`, `rule_count`) ne vient pas de cette lecture. Effacer un compte de
//     règles au motif qu'un compte d'alertes est incertain serait un second verdict faux, en sens inverse.
//
// LA MARQUE EST DONC LA PLUS PETITE QUI RESTE VRAIE : un signe « au moins » collé au SEUL nombre qui est
// un minorant. Elle ne touche ni le compte de règles ni l'état de couverture. Elle ne crie pas — une
// matrice dont chaque cellule porterait un avertissement ne se lirait plus, donc n'avertirait plus. Le
// POURQUOI vit dans l'infobulle et dans la fiche ouverte au clic, bilingue par construction ; la cause du démon, elle, reste écrite UNE
// fois en tête de la vue — la redire par cellule en ferait 183 porteurs qui vieilliraient ensemble.
//
// ET LA MARQUE EST CONDITIONNELLE : sur une lecture entière, cette cellule est byte-identique à celle
// d'avant cette clé. Une cellule qui porterait toujours le signe ne dirait plus rien.
//
// LE MOT DE L'INFOBULLE EST DÉRIVÉ, PAS RECOPIÉ. Il dit ce que le démon établit de CETTE route — un
// minorant sur les alertes, une couverture qui n'en dépend pas — sans reprendre sa phrase, qui
// vieillirait ici en second porteur.
function motDuSousCompteDAlertes() {
  return LANG === 'en'
    ? 'INCOMPLETE READ: this alert count is a LOWER BOUND — what was read, not what exists. The rule count and the coverage state do not come from that read and stand.'
    : "LECTURE INCOMPLÈTE : ce nombre d'alertes est un MINORANT — ce qui a été lu, pas ce qui existe. Le compte de règles et l'état de couverture ne viennent pas de cette lecture et tiennent.";
}

// LE SEUL DÉCIDEUR DU MINORANT (`P11.21-j`) : la cellule ET la fiche ouverte à son clic le lisent ici, avec le même
// état de la lecture. Le signe ne paraît QUE là où un nombre d'alertes est affiché, c'est-à-dire sur une technique
// couverte : les autres états ne rendent que des mots de COUVERTURE, et la couverture reste établie.
function porteUnMinorantDAlertes(t, comptesDAlertesNonEtablis) {
  return !!comptesDAlertesNonEtablis && !!(t && t.covered);
}

// Une cellule = une technique, en TROIS états : couverte -> fond vert (échelle) ; règle activée mais rien
// pour la nourrir -> classe .attente (trait plein, encre d'avertissement) ; aucune règle -> .uncovered (grisé
// pointillé). Les deux derniers partagent `covered:false`, et c'est vrai des deux — rien ne tire.
// `comptesDAlertesNonEtablis` (`P11.21-j`) : la lecture des alertes par technique n'est pas allée au bout,
// donc `alert_count` est un MINORANT : le nombre porte « ≥ » et la teinte ne dérive que de `rule_count`
// (`techWeight`). Absent ou faux -> rendu inchangé.
function techniqueCell(t, max, comptesDAlertesNonEtablis) {
  const tid = (t && t.tid) || '?';
  const covered = !!(t && t.covered);
  const attente = enAttenteDeSource(t);
  const eteinte = avecRegleEteinte(t);
  const minorant = porteUnMinorantDAlertes(t, comptesDAlertesNonEtablis);
  const cell = document.createElement('button');
  cell.type = 'button';
  // QUATRE classes pour QUATRE états : une cellule en attente de source ou à règle éteinte n'est pas
  // grisée comme un angle mort — la règle existe, et le grisé du vide dirait le contraire.
  cell.className = 'attack-cell' + (covered ? '' : attente ? ' attente' : eteinte ? ' eteinte' : ' uncovered');
  if (covered) cell.style.background = coveredBg(techWeight(t, comptesDAlertesNonEtablis), max);
  const rc = Number(t && t.rule_count) || 0;
  const ac = Number(t && t.alert_count) || 0;
  const manquantes = sourcesManquantes(t);
  const idEl = document.createElement('span'); idEl.className = 'attack-tid'; idEl.textContent = tid;
  const cnt = document.createElement('span'); cnt.className = 'attack-cnt' + (covered ? '' : ' none');
  // Le compte d'une cellule couverte (« 3r/2a ») est neutre : r et a valent dans les deux langues ; les trois autres
  // états sont des nœuds ENTIERS, que le lexique traduit.
  const compteDUneCelluleCouverte = rc + 'r/' + (minorant ? '≥' : '') + ac + 'a';
  cnt.textContent = covered ? compteDUneCelluleCouverte : attente ? 'source manquante' : eteinte ? 'règle éteinte' : 'aucune règle';
  const nom = techniqueDisplayName(t);
  const nameEl = document.createElement('span'); nameEl.className = 'attack-tname' + (nom ? '' : ' attack-tname-inconnu');
  nameEl.textContent = nom || NOM_INCONNU;
  cell.append(cnt, idEl, nameEl);
  // Le clic OUVRE LA PORTE de la technique (`P11.6-b`) : la sortie vers ses alertes y est le même appel
  // qu'avant, à côté de celles qui manquaient. Le raccourci d'import en masse reste sur la légende (admin),
  // et il ne s'offre qu'aux VRAIS angles morts : importer un ruleset ne branche aucun producteur.
  const fichiersACopier = gestesDeBranchement(t).length ? motDesResumesAttack('fichiers_a_copier', { liste: motDesGestes(t) }) : '';
  const etatEnInfobulle = covered
    ? motDesResumesAttack('etat_couvert', { rc, ac, minorant: minorant ? '≥' : '' })
    : attente
      ? motDesResumesAttack('etat_en_attente', { n: reglesEnAttente(t) })
         + (manquantes.length ? motDesResumesAttack('sources_a_brancher', { liste: manquantes.join(', ') }) : '')
         + fichiersACopier
      : eteinte
        ? motDesResumesAttack('etat_eteinte', { n: reglesEteintes(t), regles: motDesReglesEteintes(t) })
           + (sourcesManquantesDesEteintes(t).length
              ? motDesResumesAttack('sources_avant_activation', { liste: sourcesManquantesDesEteintes(t).join(', ') }) + fichiersACopier
              : motDesResumesAttack('activer_suffit'))
        : motDesResumesAttack('angle_mort');
  cell.title = tid + ' — ' + (nom || motDesResumesAttack('identifiant_hors_catalogue', { nom: motDesResumesAttack('nom_inconnu') }))
    + '\n' + etatEnInfobulle
    + (minorant ? '\n' + motDuSousCompteDAlertes() : '')
    + '\n' + motDesResumesAttack('clic_porte');
  // La fiche reçoit l'état de la lecture par ce clic : sans lui, elle rendrait le sous-compte comme un compte.
  cell.onclick = () => ouvrirLaPorteDeLaTechnique(t, comptesDAlertesNonEtablis);
  return cell;
}

// --- P11.6-b : LA PORTE D'UNE TECHNIQUE ------------------------------------------------------------
// Les deux sorties qui quittent CE panneau sont posées par le panneau des règles lui-même (il seul sait
// ouvrir son formulaire et sa recherche). Elles arrivent ici par injection plutôt que par un import :
// `detection_admin.js` importe déjà ce module, l'importer en retour ferait un cycle dont l'un des deux
// bouts s'évaluerait à moitié.
// `PORTES` est importé de `registres.js` (module feuille) : la constante locale qui vivait ici était en zone
// morte temporelle quand on entrait dans le graphe par ce fichier (`P11.21-f`).
function poserLesPortesDeTechnique(p) { PORTES.regles = (p && p.regles) || null; PORTES.creer = (p && p.creer) || null; }

// Un bouton de sortie. Une sortie impraticable est RENDUE, inerte, et son `title` DIT POURQUOI : une sortie
// absente ne se distingue pas d'une sortie oubliée. Le motif n'est pas collé au bout d'une phrase — chaque
// cas porte sa phrase ENTIÈRE, parce qu'un libellé composé à l'exécution n'a plus d'entrée exacte au
// lexique et ne se traduit donc jamais. `label:` et `title:` sont le vocabulaire d'option des fabriques de
// bouton de la console (`rowButton`), et les puits que la garde du lexique sait lire.
function sortieDePorte(o) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'btn' + (o.principal && !o.inerte ? ' btn-primary' : '');
  b.textContent = o.label;
  b.title = o.title;
  if (o.inerte) b.disabled = true; else b.onclick = o.onClick;
  return b;
}

// Le contenu de la porte, en un élément — construit sans toucher au document, donc jugeable tel quel.
// `fermer` referme l'enveloppe ; il vaut une fonction vide quand la porte est rendue hors overlay.
// `comptesDAlertesNonEtablis` (`P11.21-j`) : l'état de la lecture, celui que la cellule a reçu et transmis à son clic.
// SANS VALEUR PAR DÉFAUT : son seul appelant (`ouvrirLaPorteDeLaTechnique`) le passe toujours, et le harnais aussi.
// Faux -> la fiche est celle d'avant à l'octet. Absent, il vaut `undefined`, que le décideur du minorant et la
// sortie vers les détections lisent comme faux : la même fiche, à l'octet (témoin 200 du harnais).
function porteDeLaTechnique(t, fermer = () => {}, comptesDAlertesNonEtablis) {
  const tid = (t && t.tid) || '?';
  const nom = techniqueDisplayName(t);
  const couverte = !!(t && t.covered);
  const minorant = porteUnMinorantDAlertes(t, comptesDAlertesNonEtablis);
  const attente = enAttenteDeSource(t);
  const eteinte = avecRegleEteinte(t);
  const rc = Number(t && t.rule_count) || 0;
  const ac = Number(t && t.alert_count) || 0;
  const nAttente = reglesEnAttente(t);
  const manquantes = sourcesManquantes(t);
  const gestes = gestesDeBranchement(t);
  const box = document.createElement('div');
  box.className = 'attack-porte';
  const h = document.createElement('h3');
  h.textContent = tid + ' — ' + (nom || motDesResumesAttack('nom_inconnu'));
  const etat = document.createElement('p');
  etat.className = 'modal-msg';
  // LA PHRASE D'ÉTAT EST ENTIÈRE ET STATIQUE (donc au lexique), et le DÉTAIL — des comptes et des noms de
  // source — vit dans un nœud texte à côté : une phrase qui porterait le nombre dans son corps n'aurait
  // plus d'entrée exacte au lexique et ne se traduirait jamais.
  if (attente) {
    const phrase = document.createElement('span');
    phrase.textContent = "RIEN NE PEUT LA DÉCLENCHER : la ou les règles qui portent cette technique sont ACTIVÉES, mais aucune source de cette base ne produit ce qu'elles interrogent. Brancher le producteur suffit — il n'y a pas de règle à écrire.";
    // `P10.29-c` — le détail d'une porte, dans les deux langues (témoin 120c).
    const detail = manquantes.length
      ? motDesResumesAttack('detail_en_attente_sources', { n: nAttente, liste: manquantes.join(', ') })
      : motDesResumesAttack('detail_en_attente_sans_source', { n: nAttente });
    // LE FICHIER À COPIER ET SA DESTINATION, quand le dépôt les connaît : « brancher le producteur » sans
    // nommer le fichier laissait l'exploitant chercher ce que le dépôt sait. Une source sans geste est
    // dite telle quelle plutôt qu'assortie d'un chemin inventé.
    const geste = gestes.length ? motDesResumesAttack('detail_fichiers', { liste: motDesGestes(t) }) : '';
    etat.append(phrase, document.createTextNode(detail + geste));
  } else if (eteinte) {
    // LE QUATRIÈME ÉTAT, EN DEUX PHRASES SELON LA CAUSE — la raison voyage par règle (ses sources
    // manquantes) : non vide, l'activer ne ferait rien tirer, il faut brancher d'abord ; vide, l'activer
    // suffit. Le détail — noms de règles, sources, fichiers — vit dans un nœud texte à côté.
    const aBrancher = sourcesManquantesDesEteintes(t);
    const phrase = document.createElement('span');
    phrase.textContent = aBrancher.length
      ? "UNE RÈGLE EXISTE, ÉTEINTE : elle a été semée désactivée parce qu'aucune source de cette base ne produit ce qu'elle interroge. Brancher le producteur, puis l'activer depuis le panneau des règles — il n'y a pas de règle à écrire."
      : "UNE RÈGLE EXISTE, ÉTEINTE : rien ne la détectera tant qu'elle reste désactivée. L'activer depuis le panneau des règles suffit — il n'y a pas de règle à écrire.";
    const detail = motDesResumesAttack('detail_eteintes', { n: reglesEteintes(t), regles: motDesReglesEteintes(t) })
      + (aBrancher.length ? motDesResumesAttack('detail_sources', { liste: aBrancher.join(', ') }) : '')
      + (gestes.length ? motDesResumesAttack('detail_fichiers', { liste: motDesGestes(t) }) : '');
    etat.append(phrase, document.createTextNode(detail));
  } else {
    const couverteParSesRegles = motDesResumesAttack('couverte_par', { rc, ac, minorant: minorant ? '≥' : '' });
    etat.textContent = couverte
      ? couverteParSesRegles
      : "ANGLE MORT : aucune règle activée ne couvre cette technique. Rien ne la détectera tant qu'aucune ne la porte.";
  }
  // `P11.21-j` — LE POURQUOI DU SIGNE, À CÔTÉ DU NOMBRE QU'IL QUALIFIE : la phrase de l'infobulle de la cellule, la même
  // fonction, dans la langue de l'écran. Rien sur une lecture entière ni sur une technique non couverte.
  const pourquoiDuMinorant = minorant ? document.createElement('p') : null;
  if (pourquoiDuMinorant) { pourquoiDuMinorant.className = 'modal-msg'; pourquoiDuMinorant.textContent = motDuSousCompteDAlertes(); }
  const sorties = document.createElement('div');
  sorties.className = 'attack-porte-sorties';

  // 1. LA SORTIE VERS LES RÈGLES — ouvre le panneau des règles sur cette technique (recherche partagée).
  //    ELLE EST PRATICABLE DANS LES DEUX CAS OÙ UNE RÈGLE EXISTE : couverte, et en attente de source. La
  //    rendre inerte sur le second était le défaut — la règle est là, activée, et c'est vers elle qu'il
  //    faut mener. Chaque cas porte sa phrase ENTIÈRE : un libellé composé à l'exécution n'aurait plus
  //    d'entrée exacte au lexique.
  //    ET DANS LE QUATRIÈME (`P9.5-a`, règle éteinte) : c'est LÀ que la règle s'active — la sortie mène au
  //    panneau où vit l'interrupteur, et elle est mise en avant.
  sorties.appendChild(sortieDePorte({
    label: attente ? 'Voir les règles qui attendent leur source' : eteinte ? 'Voir les règles éteintes qui la portent' : 'Voir les règles qui la couvrent',
    title: !PORTES.regles ? "Le panneau des règles n'est pas chargé."
      : attente ? "Ouvre le panneau des règles, la recherche posée sur cette technique : la ou les règles existent et sont activées — c'est leur source qui manque."
      : eteinte ? "Ouvre le panneau des règles, la recherche posée sur cette technique : la ou les règles existent, désactivées — c'est là qu'elles s'activent."
      : couverte ? "Ouvre le panneau des règles, la recherche posée sur cette technique (elle y retrouve aussi les règles taguées par une sous-technique)."
      : "Aucune règle ne couvre cette technique : il n'y a rien à ouvrir. C'est la sortie de création qui s'applique.",
    inerte: !PORTES.regles || !(couverte || attente || eteinte),
    principal: couverte || attente || eteinte,
    onClick: () => { fermer(); if (PORTES.regles) PORTES.regles(tid); },
  }));
  // 2. LES DÉTECTIONS QU'ELLE A NOURRIES — le pivot qui existait déjà, inchangé.
  //    `P11.21-j` — UN ZÉRO LU SUR UNE LECTURE INCOMPLÈTE N'EST PAS UNE ABSENCE : la sortie ne se dit inerte, faute
  //    d'alerte, que lorsque la lecture des alertes est allée au bout. Sinon elle reste praticable et dit pourquoi —
  //    la file d'alertes, elle, montre ce qu'elle porte. Cela vaut pour toute technique : c'est la lecture des
  //    ALERTES qui est incomplète, quelle que soit la couverture.
  const aucuneAlerteEtablie = !ac && !comptesDAlertesNonEtablis;
  sorties.appendChild(sortieDePorte({
    label: 'Voir les détections de cette technique',
    title: ac ? "Pose la facette de cette technique sur la file d'alertes ; de là, chaque alerte ouvre la recherche sur ce que sa règle a compté."
      : aucuneAlerteEtablie ? "Aucune alerte ne porte cette technique sur la fenêtre de la matrice."
      : "Aucune alerte n'a été lue pour cette technique, mais la lecture des alertes n'est pas allée au bout : ce n'est pas une absence. Pose la facette de cette technique sur la file d'alertes, qui montre ce qu'elle porte.",
    inerte: aucuneAlerteEtablie,
    onClick: () => { fermer(); setAlertMitreFilter(tid); },
  }));
  // 3. LE GESTE QUI LA COUVRIRAIT — formulaire de règle, technique pré-remplie. EN ATTENTE DE SOURCE, ce
  //    n'est PAS le geste utile : une seconde règle qui n'épingle aucune source rendrait la technique de
  //    nouveau « couverte » sans que rien ne tire davantage. Elle reste offerte — un exploitant peut
  //    vouloir écrire une règle sur une autre source — mais elle n'est ni mise en avant ni libellée
  //    « créer la règle qui la couvrira », qui serait faux.
  const peutEcrire = socRole() === 'admin' || socRole() === 'editor';
  sorties.appendChild(sortieDePorte({
    label: (couverte || attente || eteinte) ? 'Ajouter une règle sur cette technique' : 'Créer la règle qui la couvrira',
    title: !PORTES.creer ? "Le panneau des règles n'est pas chargé."
      : !peutEcrire ? "Écrire une règle demande le rôle éditeur ; ce compte est en lecture seule."
      : attente ? "Ouvre le formulaire de règle avec cette technique déjà renseignée. Une règle de plus ne remplace pas le producteur qui manque : sans lui, elle ne tirera pas davantage."
      : eteinte ? "Ouvre le formulaire de règle avec cette technique déjà renseignée. Une règle de plus ne remplace pas celle qui existe, éteinte : l'activer est le geste."
      : "Ouvre le formulaire de règle avec cette technique déjà renseignée.",
    inerte: !PORTES.creer || !peutEcrire,
    principal: !couverte && !attente && !eteinte,
    onClick: () => { fermer(); if (PORTES.creer) PORTES.creer(tid); },
  }));
  // 4. COMBLER EN MASSE — l'affordance de la légende, à portée de la technique regardée (admin). Réservée
  //    aux VRAIS angles morts : importer une bibliothèque n'a jamais branché un producteur ni activé une
  //    règle, et la proposer ici enverrait l'exploitant écrire des règles là où il lui faut poser une
  //    entrée ou cocher une case.
  if (!couverte && !attente && !eteinte && socIsAdmin()) {
    sorties.appendChild(sortieDePorte({
      label: 'Importer un ruleset Sigma',
      title: 'Combler les angles morts en masse : importer une bibliothèque de détection Sigma.',
      onClick: () => { fermer(); openSigmaImport(); },
    }));
  }
  sorties.appendChild(sortieDePorte({ label: 'Fermer', title: 'Refermer sans quitter la matrice.', onClick: () => fermer() }));
  if (pourquoiDuMinorant) box.append(h, etat, pourquoiDuMinorant, sorties);
  else box.append(h, etat, sorties);
  return box;
}

// L'enveloppe : même chrome de modale que le reste de la console (`.modal-ov` / `.modal`), et les trois
// fermetures que les autres modales offrent déjà — le bouton, le fond, Échap (cf. `help.js`,
// `sigmaimport.js`). Le harnais juge la fermeture par le BOUTON : son document factice n'appelle aucun
// écouteur, donc ni le fond ni Échap n'y sont observables.
function ouvrirLaPorteDeLaTechnique(t, comptesDAlertesNonEtablis) {
  closeModals();
  const ov = document.createElement('div'); ov.className = 'modal-ov';
  const box = document.createElement('div'); box.className = 'modal';
  const surTouche = e => { if (e.key === 'Escape') fermer(); };
  const fermer = () => { document.removeEventListener('keydown', surTouche); ov.remove(); };
  box.appendChild(porteDeLaTechnique(t, fermer, comptesDAlertesNonEtablis));
  ov.appendChild(box);
  document.body.appendChild(ov);
  ov.onclick = e => { if (e.target === ov) fermer(); };
  document.addEventListener('keydown', surTouche);
}

// Une colonne = une tactique + ses techniques (couvertes triées en tête, angles morts ensuite).
// `comptesDAlertesNonEtablis` (`P11.21-j`) descend jusqu'à la cellule : c'est elle qui porte le nombre.
function tacticColumn(tac, max, comptesDAlertesNonEtablis) {
  const col = document.createElement('div'); col.className = 'attack-col';
  const techs = Array.isArray(tac && tac.techniques) ? tac.techniques.slice() : [];
  const covered = techs.filter(t => t && t.covered).length;
  const h = document.createElement('div'); h.className = 'attack-col-h';
  h.textContent = (tac && tac.tactic) || '(tactique ?)';
  const sub = document.createElement('span'); sub.className = 'attack-col-sub';
  // Le troisième état se voit AU NIVEAU DE LA COLONNE, et il est LU sur ce que le démon sert plutôt
  // que recompté ici : sans cela, il faudrait ouvrir une cellule pour apprendre qu'une tactique entière
  // n'attend qu'un producteur.
  const attCol = Math.max(0, Number(tac && tac.techniques_en_attente_de_source) || 0);
  const eteCol = Math.max(0, Number(tac && tac.techniques_avec_regle_eteinte) || 0);
  sub.textContent = motDesResumesAttack('sous_titre_de_tactique', { couvertes: covered, total: techs.length,
    attente: attCol ? motDesResumesAttack('sous_titre_attente', { n: attCol }) : '', eteinte: eteCol ? motDesResumesAttack('sous_titre_eteinte', { n: eteCol }) : '' });
  h.appendChild(sub); col.appendChild(h);
  // couvertes d'abord (poids décroissant), puis angles morts -> les cellules vertes remontent.
  // Couvertes en tête, puis les techniques dont la règle attend sa source, puis celles dont la règle est
  // éteinte, puis les vrais angles morts : l'ordre suit ce que l'exploitant peut FAIRE — regarder,
  // brancher, activer, écrire.
  const rang = x => (x && x.covered ? 3 : enAttenteDeSource(x) ? 2 : avecRegleEteinte(x) ? 1 : 0);
  techs.sort((a, b) => (rang(b) - rang(a)) || (techWeight(b, comptesDAlertesNonEtablis) - techWeight(a, comptesDAlertesNonEtablis)));
  techs.forEach(t => col.appendChild(techniqueCell(t, max, comptesDAlertesNonEtablis)));
  return col;
}

// Légende (échelle de couverture) + synthèse (couverture globale, angles morts).
function renderLegend(tactics) {
  const leg = $('#attack-legend'); if (!leg) return;
  leg.replaceChildren();
  leg.className = 'attack-legend';
  let tech = 0, cov = 0, att = 0, ete = 0;
  tactics.forEach(tac => { (tac.techniques || []).forEach(t => { tech++; if (t && t.covered) cov++; else if (enAttenteDeSource(t)) att++; else if (avecRegleEteinte(t)) ete++; }); });
  // Le libellé arrive en NŒUD TEXTE créé au site d'appel : c'est là qu'une garde le voit servi, et là
  // qu'il se traduit — passé en chaîne à une fabrique locale, il n'entrait dans aucun puits reconnu.
  const mk = (bg, texte, cls) => {
    const s = document.createElement('span');
    const sw = document.createElement('span'); sw.className = 'swatch' + (cls ? ' ' + cls : ''); if (bg) sw.style.background = bg;
    s.append(sw, texte); return s;
  };
  // LES PASTILLES NE RECOPIENT PLUS AUCUNE COULEUR, ET C'EST UNE CORRECTION EN PASSANT. Les deux teintes
  // de couverture sont DÉRIVÉES de l'échelle elle-même (`coveredBg`, aux deux bouts de son domaine) au
  // lieu d'être deux `color-mix` écrits à la main qui vieillissaient dès qu'on touchait aux bornes ; et
  // les deux autres empruntent la classe DE LA CELLULE, dont la feuille donne le fond aux deux à la fois.
  // Mesuré en le faisant : la pastille « angle mort » annonçait 12 % là où la cellule en peint 10.
  leg.append(
    mk(coveredBg(1, 6), document.createTextNode('couverte (peu de règles)')),
    mk(coveredBg(6, 6), document.createTextNode('couverte (dense)')),
    mk(null, document.createTextNode('règle activée, source manquante'), 'attente'),
    mk(null, document.createTextNode('règle éteinte (à activer)'), 'eteinte'),
    mk(null, document.createTextNode('angle mort (aucune détection)'), 'uncovered'),
  );
  // LA SYNTHÈSE SÉPARE LES DEUX FAÇONS DE N'ÊTRE PAS COUVERT : les techniques dont la règle attend son
  // producteur se ferment SANS écrire une ligne. Les confondre reviendrait à prescrire le mauvais geste
  // sur le compte global, comme la porte le faisait sur une cellule.
  const summary = document.createElement('span');
  summary.textContent = motDesResumesAttack('synthese', { cov, tech, angles: tech - cov - att - ete, att, ete });
  leg.appendChild(summary);
  // AFFORDANCE « fermer les angles morts » : raccourci vers l'import Sigma en masse. Admin only (la modale
  // re-garde de toute façon, serveur = vraie garde). N'apparaît que s'il RESTE de VRAIS angles morts —
  // un import ne branche aucun producteur, donc il ne ferme rien de ce qui attend une source.
  if ((tech - cov - att - ete) > 0 && socIsAdmin()) {
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'attack-fill'; btn.textContent = 'Importer un ruleset Sigma →';
    btn.title = 'Combler les angles morts : importer une bibliothèque de détection Sigma';
    btn.onclick = openSigmaImport;
    leg.appendChild(btn);
  }
}

// UNE MATRICE VIDE N'EST PAS UNE MATRICE SANS COUVERTURE — MAIS CETTE SURFACE NE SAIT PAS POURQUOI.
// Mesuré le 2026-08-26 en lisant le démon : `build_attack_matrix` empile UNE entrée par tactique du
// catalogue, sans aucune condition sur les données, et le test LIVRÉ `attack_matrix_empty_rules_all_uncovered`
// l'exige explicitement sur zéro règle et zéro alerte (« chaque tactique canonique est présente et non
// couverte »). Une réponse CALCULÉE porte donc TOUJOURS ses tactiques, et écrire « aucune tactique dans la
// matrice » présentait un non-calcul comme une ABSENCE : l'exploitant lisait « rien n'est couvert » là où le
// démon n'avait rien lu.
//
// CE QUE CE MODULE AFFIRMAIT ET QUI ÉTAIT FAUX, RETIRÉ LE 2026-08-26. Il nommait DEUX causes — « permis de
// requête saturé » et « chien de garde de lecture » — et la lecture des trois sorties de `coverage_attack`
// (daemon/src/handlers/alerts.rs) les RÉFUTE toutes les deux. (a) `acquire_query_permit`
// (daemon/src/query_timing.rs) ne rend PAS d'erreur quand les permis manquent : sur `NoPermits` il ATTEND
// (`acquire_owned().await`). Son seul `Err` est `Closed`, c'est-à-dire le sémaphore FERMÉ — l'arrêt du démon.
// La saturation ne produit donc JAMAIS de matrice vide. (b) `read_with_watchdog` (daemon/src/query_exec.rs)
// ne rend son `default` que si `read_conn_get` échoue ; le chien de garde, lui, interrompt la CONNEXION et la
// closure s'exécute quand même, avale les erreurs SQLite (`if let Ok(...)`, `rows.flatten()`) et appelle
// `build_attack_matrix` avec ce qu'elle a lu. Une lecture interrompue rend donc une matrice PLEINE et
// SOUS-COMPTÉE, jamais un tableau vide. (c) Une troisième sortie n'était pas nommée : le `spawn_blocking`
// tombé (`.await.unwrap_or_else`).
//
// CE QUI EST DÉRIVÉ, ET CE QUI EST AVOUÉ. Dérivé de ce que le démon rend : les trois sorties dégradées portent
// `tactics: []`, une réponse d'une AUTRE forme (pas de liste de tactiques du tout) n'en vient donc pas — les
// deux cas reçoivent deux phrases distinctes, et la seconde n'impute rien au démon.
//
// `P10.7-d` — « LES SÉPARER DEMANDE UN MARQUEUR CÔTÉ DÉMON » A CESSÉ D'ÊTRE VRAI, MESURÉ LE 2026-08-29.
// Ce module écrivait que les trois sorties rendent le même corps et qu'aucune ne se nomme. Le marqueur
// EXISTE depuis `P10.7-c` : la sortie du sémaphore fermé passe par `handlers/portillon.rs` et pose sa cause
// sous `error`, dans un corps 200 — donc `api()` ne jette pas et le champ arrivait ici SANS ÊTRE LU. Les
// deux autres sorties (`read_with_watchdog` sur échec de connexion, tâche de lecture tombée) rendent
// toujours `{tactics:[], totals:{}}` NU : c'est `P10.7-e`, et ce module ne peut pas les séparer. La phrase
// servie dit donc maintenant CE QUE LE DÉMON A DIT quand il l'a dit, et n'avoue son ignorance que là où
// elle est réelle — sur un corps muet, dont il ne peut savoir s'il vient des deux autres sorties ou d'un
// démon antérieur à cet aveu. C'est un RÉTRÉCISSEMENT de ce que la surface affirme.
//
// CE QUI ÉTAIT OUVERT ICI ET NE L'EST PLUS (`P11.6-e`, fermée le 2026-09-09) : la lecture interrompue par le
// chien de garde rendait une matrice ENTIÈREMENT DESSINÉE à comptes d'alertes sous-comptés — le même défaut,
// un résultat incomplet présenté comme complet, sous une forme que le tableau vide ne trahit pas. Seul le
// démon pouvait le dire, et il le dit depuis `P10.7-f` : la cause arrive sous `error` À CÔTÉ des tactiques,
// `etatDeLaMatriceServie` la lit (`incomplet`), `loadAttackMatrix` la rend au-dessus de la matrice
// (`P11.21-i`) et chaque cellule marque son minorant (`P11.21-j`). La console ne devine toujours rien :
// elle rend ce que le démon dit, et ce qu'il ne dit pas — COMBIEN il en manque — n'est pas inventé ici.
//
// Rend null quand la matrice est SERVIE — que le corps porte une cause ou non : dans le premier cas ce
// n'est pas « rien à dire », c'est `loadAttackMatrix` qui le dit, au-dessus de la matrice (`P11.21-i`).
// Sinon, la phrase de refus qui convient, dans la langue.
//
// `P11.21-i` — IL Y A TROIS ÉTATS SUR CETTE ROUTE AUSSI, ET LE TROISIÈME EST NÉ LE 2026-08-30.
//
// CE QUE CE MODULE AFFIRMAIT ET QUI EST DEVENU FAUX LE JOUR MÊME — corrigé ICI, à la place où la phrase
// se lisait, et non démenti plus bas : il écrivait qu'aucun corps du démon ne portait à la fois une
// cause et des tactiques. Depuis `P10.7-f`, `corps_de_matrice_attack` (`daemon/src/handlers/alerts.rs`)
// AJOUTE une cause à une matrice ENTIÈREMENT DESSINÉE dès que `lire_les_alertes_par_technique` n'est
// pas allé au bout. Les deux arrivent donc ensemble, et c'est le cas NOMINAL de la troncature ici.
//
// ET C'ÉTAIT FAUX UNE SECONDE FOIS, SUR UN VERDICT DE COUVERTURE PURPLE. La cause que le démon sert sur
// cette route (`CAUSE_COMPTES_D_ALERTES_NON_ETABLIS`) déclare EXPLICITEMENT que la couverture ne vient
// pas de cette lecture et reste ÉTABLIE — seuls les comptes d'alertes sont des sous-comptes. La règle
// « la cause l'emporte » jetait pourtant la matrice ENTIÈRE et annonçait qu'aucune technique n'avait
// été lue : l'exploitant concluait à une absence de détection là où la détection est mesurée et connue.
// C'est l'inverse exact du service que cette surface rend, et le sens le plus coûteux de l'erreur.
//
// LES TROIS ÉTATS SONT DÉRIVÉS DU CORPS, JAMAIS DE LA ROUTE. Une cause SANS aucune tactique est un REFUS
// (les trois sorties dégradées rendent `tactics: []`, et rien n'a été construit) ; une cause AVEC des
// tactiques est une matrice INCOMPLÈTE (elle est dessinée, et ses comptes d'alertes sont trop BAS) ; pas
// de cause est une lecture entière. Rien ici n'énumère les sorties qui savent tronquer.
//
// LE SENS DE L'ERREUR NE S'INVERSE PAS : le troisième état MONTRE la matrice, il ne la donne pas pour
// juste. L'aveu est rendu AVANT elle, et ce qu'un sous-compte interdit de conclure est dit par la cause
// du démon elle-même, collée telle quelle — la redire ici en ferait un second porteur qui vieillirait
// sans le dire (c'est exactement le défaut que la phrase ci-dessus a coûté).
//
// UN SEUL LECTEUR DU CHAMP SERVI, À UN CRAN, ET C'EST UNE MESURE DU 2026-08-30 : la jambe B de
// `check_a_refusal_is_not_rendered_as_an_absence.py` dérive ses lecteurs des fonctions du MÊME module
// dont le corps PROPRE porte `.error`, et ne suit AUCUNE indirection. Interposer une fonction de plus
// entre l'appel et le champ AVEUGLERAIT la garde — un remaniement qui ne casse rien, ne fait rougir
// personne à l'exécution, et RÉTRÉCIT le canal de détection. `loadAttackMatrix` appelle donc CETTE
// fonction-ci, directement, avec le corps qu'`api()` lui a rendu. La factorisation vers le point commun
// est INTERDITE par la même forme, et c'est mesuré, pas supposé : chaque vue porte sa propre copie.
function etatDeLaMatriceServie(d) {
  const cause = (d && d.error != null) ? String(d.error).trim() : '';
  const tactiques = (d && Array.isArray(d.tactics)) ? d.tactics : null;
  const servies = (tactiques && tactiques.length) ? tactiques.length : 0;
  return { cause, tactiques, servies, refus: !!cause && servies === 0, incomplet: !!cause && servies > 0 };
}

// LA PHRASE DE LA MATRICE INCOMPLÈTE. Elle n'est PAS celle du refus, et la différence n'est pas de ton :
// « aucune technique n'a été lue » serait FAUX ici, et cette surface rendrait une absence là où elle tient
// une matrice. Elle n'ajoute que ce que le démon ne peut pas savoir — QUELLE vue a été demandée, et que
// ce qui suit à l'écran est cette lecture-là. Bilingue par construction.
function motDeLaMatriceIncomplete(cause) {
  return LANG === 'en'
    ? 'ATT&CK coverage PARTIALLY READ — the daemon served the matrix AND names a cause: "' + cause
      + '" What is displayed below is that partial read, and nothing more.'
    : "couverture ATT&CK PARTIELLEMENT LUE — le démon a servi la matrice ET en nomme la cause : « " + cause
      + " » Ce qui est affiché ci-dessous est cette lecture partielle, et rien de plus.";
}

function refusDeMatrice(d) {
  // `P10.7-d` — LA CAUSE SERVIE PASSE AVANT LA FORME, ET ELLE EST RENDUE TELLE QUELLE. Depuis
  // `P10.7-c` le démon écrit sa cause sous `error` DANS UN CORPS 200 : `api()` ne jette pas, et une
  // surface qui ne lit que la forme repeint l'aveu en déduction. Le test est SÉPARÉ de celui du vide —
  // c'est la propriété que tient `check_a_refusal_is_not_rendered_as_an_absence.py`.
  const etat = etatDeLaMatriceServie(d);
  // `P11.21-i` — UNE MATRICE SERVIE AVEC UNE CAUSE N'EST PAS UN REFUS. Elle est rendue, et l'aveu
  // l'accompagne (`loadAttackMatrix`) : prononcer le refus ici jetterait la matrice.
  if (etat.incomplet) return null;
  const cause = etat.cause;
  if (cause) {
    return LANG === 'en'
      ? 'ATT&CK coverage NOT COMPUTED: the daemon DECLINED the read and NAMES the cause — "' + cause
        + '" No technique was read, so this is NOT an absence of coverage and nothing here is declared uncovered.'
      : 'couverture ATT&CK NON CALCULÉE : le démon a REFUSÉ la lecture et en NOMME la cause — « ' + cause
        + ' » Aucune technique n\'a été lue : ce n\'est PAS une absence de couverture, et rien ici n\'est déclaré non couvert.';
  }
  const tactics = etat.tactiques;
  if (tactics && etat.servies) return null;
  if (tactics) {
    return LANG === 'en'
      ? "ATT&CK coverage NOT COMPUTED: the response carries no tactic, which a computed matrix never does — it carries one per catalogue tactic even when no rule covers anything. The daemon therefore declined or failed the read, through one of its three degraded exits: query semaphore closed (shutdown under way), read database unreachable, or the read task died. WHICH of the three, this surface cannot say: the daemon named NO cause in this body. One of the three — the closed semaphore — now names itself when it plays; a silent body therefore comes from the two others, or from a daemon older than that admission, and this surface does not choose between them. This is NOT an absence of coverage; try again."
      : "couverture ATT&CK NON CALCULÉE : la réponse ne porte aucune tactique, ce qu'une matrice calculée ne fait jamais — elle en porte une par tactique du catalogue, même quand aucune règle ne couvre rien. Le démon a donc refusé ou manqué la lecture, par l'une de ses trois sorties dégradées : sémaphore de requête fermé (arrêt en cours), base de lecture injoignable, ou tâche de lecture tombée. LAQUELLE des trois, cette surface ne peut pas le dire : le démon n'a nommé AUCUNE cause dans ce corps. L'une des trois — le sémaphore fermé — se nomme désormais elle-même quand elle joue ; un corps muet vient donc des deux autres, ou d'un démon antérieur à cet aveu, et cette surface ne tranche pas entre les deux. Ce n'est PAS une absence de couverture ; réessayer.";
  }
  return LANG === 'en'
    ? "ATT&CK coverage UNREADABLE: the response does not even carry a tactic list, which this route always serves — including when it declines. This surface therefore cannot say whether the daemon refused the read or the response was altered on the way, and it does not guess. This is NOT an absence of coverage; try again."
    : "couverture ATT&CK ILLISIBLE : la réponse ne porte même pas de liste de tactiques, ce que cette route sert toujours — y compris quand elle refuse. Cette surface ne peut donc pas dire si le démon a refusé la lecture ou si la réponse a été altérée en route, et elle ne le devine pas. Ce n'est PAS une absence de couverture ; réessayer.";
}

async function loadAttackMatrix() {
  const host = $('#attack-body'); if (!host) return;
  const leg = $('#attack-legend'); if (leg) leg.replaceChildren();
  host.replaceChildren(muted('chargement…'));
  let d;
  try { d = await api('/coverage/attack'); }
  catch (e) {
    // dégrade proprement : 404 (daemon pas encore déployé) -> indisponible ; autre -> la face d'une lecture non servie.
    // `P10.29-g` — le statut est lu à côté du message (`statutDuRefus`), plus dans le message : mesuré avant ce lot
    // (témoin 120g), un refus collait « couverture indisponible : 403 {"error":…} », JSON et préfixe français compris.
    if (e && e.statutDuRefus === 404) host.replaceChildren(muted('couverture ATT&CK indisponible (endpoint non déployé).'));
    else host.replaceChildren(noeudDuRefusDUneLecture(e, faceDansLaLangue({ fr: 'Couverture ATT&CK', en: 'ATT&CK coverage' })));
    return;
  }
  // `P11.21-i` — L'ÉTAT DE LA LECTURE EST LU ICI, À UN CRAN DE L'APPEL, ET SUR LE CORPS SERVI.
  const etat = etatDeLaMatriceServie(d);
  const tactics = etat.tactiques || [];
  const refus = refusDeMatrice(d);
  if (refus) { host.replaceChildren(muted(refus)); return; }
  // poids max sur TOUTES les techniques -> échelle de couleur commune (comparaison inter-tactiques honnête).
  // Le poids reçoit l'état de la lecture (`P11.21-j`) : un compte d'alertes sous-compté ne fixe pas l'échelle.
  let max = 0;
  tactics.forEach(tac => (tac.techniques || []).forEach(t => { const w = techWeight(t, etat.incomplet); if (w > max) max = w; }));
  renderLegend(tactics);
  const matrix = document.createElement('div'); matrix.className = 'attack-matrix';
  // `P11.21-j` — L'ÉTAT LU PLUS HAUT DESCEND JUSQU'À LA CELLULE. Le bandeau ne suffit pas : un lecteur qui
  // survole une case sans l'avoir lu prendrait un sous-compte pour un compte.
  tactics.forEach(tac => matrix.appendChild(tacticColumn(tac, max, etat.incomplet)));
  // `P11.21-i` — L'AVEU EST RENDU AVANT LA MATRICE, ET C'EST LA SEULE POSITION HONNÊTE : un démenti posé
  // SOUS le tableau serait rencontré APRÈS lui par un lecteur qui va de haut en bas, c'est-à-dire après
  // qu'il a compté des alertes qui sont des sous-comptes. Sur une lecture entière, ce tableau est vide et
  // le rendu est byte-identique à celui d'avant cette clé.
  const noeuds = [];
  if (etat.incomplet) {
    const aveu = document.createElement('div');
    aveu.className = 'bad';
    aveu.textContent = motDeLaMatriceIncomplete(etat.cause);
    noeuds.push(aveu);
  }
  noeuds.push(matrix);
  host.replaceChildren(...noeuds);
}

export { loadAttackMatrix, techniqueCell, techniqueDisplayName, porteDeLaTechnique, poserLesPortesDeTechnique, refusDeMatrice, etatDeLaMatriceServie, motDeLaMatriceIncomplete, motDuSousCompteDAlertes, NOM_INCONNU };
