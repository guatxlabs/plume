#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`P11.21-k` `P11.21-l` — UN AVEU SE PROUVE LÀ OÙ IL SE VOIT, PAS LÀ OÙ IL EST ÉCRIT.

LE CONSTAT, ET LE HARNAIS LE DÉCLARE LUI-MÊME. Le banc de la console
(`.github/scripts/web_esm_harnais.mjs`) juge le RANG d'un nœud dans le document. Sa
section 0 publie, sur son propre simulacre, que « la mise en page » et « le style
calculé » NE SONT PAS TENUS — et pour le second, que le poids de la limite porte sur
TOUS les sites de `web/*.css`. Conséquence, écrite par le harnais lui-même : « un
masquage, une troncature ou une couleur imposés par la feuille de style sont
invisibles ici — seul l'attribut du document est lu ; la preuve passe alors par un
vrai moteur de rendu ». Ce fichier EST ce moteur.

CE QUI EST EN JEU — QUATRE AVEUX, DANS DEUX VUES. `web/attack.js` (`loadAttackMatrix`)
rend, quand le démon sert une matrice ET en nomme la cause, un AVEU — « couverture
ATT&CK PARTIELLEMENT LUE … » — qu'il pose AVANT la matrice, parce qu'un démenti
rencontré APRÈS le tableau est rencontré après que le lecteur a compté. Et
`techniqueCell` colle un signe « au moins » au SEUL nombre qui est un minorant.

`web/alerts.js` porte les DEUX AVEUX JUMEAUX de la liste d'alertes, et c'est `P11.21-l` :
`bandeauDePageIncomplete` pose « Alertes PARTIELLEMENT LUES … » en TÊTE du corps, avant
la barre et avant les lignes ; et `motDuCompteIncomplet` colle « · LECTURE INCOMPLÈTE :
ce nombre compte les lignes lues, pas celles qui existent » à la FIN de `countLabel`,
dans le MÊME nœud de texte que le nombre — donc juste après le seul nombre que
l'exploitant lise. Le second est le plus fragile des quatre : sa marque est la QUEUE
d'une étiquette posée dans un conteneur en boîte flexible, et un rognage de fin de
ligne la coupe en laissant le NOMBRE parfaitement lisible.

Ces quatre aveux étaient, avant ce fichier, tenus UNIQUEMENT par le rang dans le
document. Une règle de feuille de style qui masquerait un aveu, le rendrait transparent,
le repousserait hors du document, le ROGNERAIT, INVERSERAIT sa position peinte ou le
RECOUVRIRAIT d'un autre nœud les laisserait VERTS.

MESURÉ LE 2026-08-31, ET C'EST PIRE QUE « TENU PAR LE RANG » POUR LES DEUX AVEUX
D'ALERTES : `.github/scripts/web_esm_harnais.mjs` appelle `dessinerLaListePlate` sans
JAMAIS lui passer son cinquième argument (`etat`) — relu le 2026-12-05 : aucun de ses
appels ne le passe davantage. La fonction retombe alors
sur `{ cause:'', refus:false, incomplet:false }`, `bandeauDePageIncomplete` rend la
chaîne vide et `motDuCompteIncomplet` n'est appelé nulle part. Aucun banc de ce dépôt
ne fait donc EXISTER ces deux aveux : leur rang n'est tenu que par la lecture de la
source. Ce fichier les fait exister et juge ce qui en est PEINT ; il ne referme pas
l'angle mort du harnais, qui est nommé ici et reste ouvert.

POURQUOI PAS UN SUBSTITUT STATIQUE — LA RAISON EST MESURÉE DANS CE DÉPÔT. Une garde
qui interdirait quelques propriétés de masquage sur un sélecteur serait un PROXY :
verte sur une règle que sa grammaire ne reconnaît pas, et verte sur tout masquage
venu d'un ANCÊTRE. Ce dépôt en porte l'exemple exact — `web/index.html` embarque
`html:not(.app-ready) main { visibility: hidden; }`, une règle INLINE qui masque
TOUTE la surface depuis un ancêtre, sans jamais nommer l'aveu. Aucune grammaire de
sélecteur ne relie ces deux faits ; un moteur de rendu, si.

CE QUE CETTE GARDE FAIT. Elle ne lit AUCUNE propriété CSS. Elle sert la VRAIE
`web/index.html` et la VRAIE `web/style.css` sur une origine HTTP locale — donc avec
les polices, les chemins absolus et la chaîne d'ancêtres de production — y peint DEUX
balisages DÉRIVÉS, l'un de `web/attack.js` et l'autre de `web/alerts.js`, dans leurs
VRAIS hôtes respectifs et dans le MÊME rendu, et demande à un moteur de rendu ce qui
est réellement peint. Et elle le fait dans HUIT CELLULES à la fois — deux gabarits de
fenêtre (1600 et 640 px) × deux langues (française et anglaise) × les deux thèmes que la
console sert (sombre et clair, posés par le geste même de `initTheme`) —, chacune étant un
document complet de même origine dans son propre cadre, donc avec SA lignée d'ancêtres
et SON viewport, qui est ce qui décide des `@media`. Les propriétés jugées — leur nombre,
celui des cellules et celui des mutations sont IMPRIMÉS par la garde à chaque passage, jamais
recopiés ici — portent sur la matrice (1 à 3), sur les alertes (4 à 7), et sur les quatre
aveux à la fois (8) :

  1. L'aveu de la matrice n'est ni masqué, ni transparent, ni SANS ENCRE, ni de
     rectangle vide, ni repoussé hors du document — chez lui OU chez n'importe lequel
     de ses ancêtres. « Sans encre » couvre le cas que ni `display`, ni `visibility`,
     ni `opacity`, ni la géométrie ne voient : `color:transparent`, ou une encre
     IDENTIQUE à son fond. Ce n'est PAS un critère de CONTRASTE — aucun rapport WCAG
     n'est imposé ici, et une encre simplement PÂLE passe.
  2. Il est peint AU-DESSUS de la première cellule de données : son bord bas est
     au-dessus du bord haut de la première cellule, en coordonnées PEINTES.
  3. Le signe « au moins » n'est coupé par aucun débordement — le sien, celui de la
     cellule, ou celui d'un ancêtre qui rogne.
  4. `P11.21-l` — L'AVEU DE PAGE INCOMPLÈTE DES ALERTES est peint : mêmes cinq sondes
     que la propriété 1, sur son propre nœud et sur sa propre lignée d'ancêtres.
  5. `P11.21-l` — Il est peint AU-DESSUS DU COMPTE QU'IL QUALIFIE et au-dessus de la
     première ligne de données. C'est la raison écrite dans le module lui-même : il
     doit être lu AVANT le nombre, sans quoi le nombre a déjà été pris pour une
     population.
  6. `P11.21-l` — L'AVEU DU COMPTE INCOMPLET est peint : masquage, encre, rectangle
     PEINT de la seule marque (un `Range` sur la sous-chaîne, pas la boîte de son
     porteur), sortie du document, ET rognage par un débordement — le sien ou celui
     d'un ancêtre. Le rognage est ici le défaut RÉALISTE : la marque est la queue
     d'une étiquette, et la couper laisse le nombre intact et faussement exact.
  7. `P11.21-l` — La marque du compte est peinte AU-DESSUS de la première ligne.
  8. `P11.21-k` — L'ENCRE DE CHAQUE AVEU ATTEINT L'ÉCRAN, EN ENTIER ET LISIBLE, SOUS CHAQUE
     THÈME : l'aveu de la matrice, son signe « au moins », l'aveu de page incomplète et la
     marque du compte. Mesurée par PIXELS — deux captures du même document, avec et sans
     l'encre du seul aveu — et non par une propriété de style : un nœud OPAQUE peint
     par-dessus (nappe, frère à `z-index` supérieur, quel que soit son `pointer-events`)
     ramène la différence à zéro, ce qu'aucune des propriétés 1 à 7 ne voit. Et TRANCHE PAR
     TRANCHE, contre la même tranche d'un rendu de RÉFÉRENCE où rien n'est peint par-dessus :
     un recouvrement qui ne cache qu'un mot rougit. Voir « LA PROPRIÉTÉ 8 » plus bas.
  · L'INSTRUMENT EST VALIDÉ DANS LES DEUX SENS, ET AVANT TOUT VERDICT : la même
     page, avec une règle INJECTÉE, doit rendre ROUGE ; sans elle, VERTE. Les
     mutations passent par des ANCÊTRES et par des syntaxes qu'aucune grammaire
     écrite ici ne connaît (`@media`, `:has()`), précisément pour prouver que le
     verdict ne vient pas d'une liste de propriétés. La propriété 8 a ses propres
     recouvrements injectés, dont un voile très léger qui doit rester VERT, et des règles
     propres au thème clair qui doivent mordre sous lui SEUL.
  · REFUS DE CONCLURE (code 2), JAMAIS UN VERT SILENCIEUX : aucun moteur, aucune
     dérivation, aucun verdict rendu par la page, une mutation NON attrapée, une capture
     d'écran qui ne se fait pas ou qui bouge d'elle-même — tout cela sort en 2, qui est
     un canal DISTINCT de la propriété violée (code 1).

LE MOTEUR, ICI ET EN INTÉGRATION CONTINUE (mesuré le 2026-08-30). Aucune
installation : `--dump-dom` d'un Chrome/Chromium sans tête suffit, et rend le style
calculé ET la géométrie (mesuré : `display:none` -> rectangle 0x0 ; une boîte de 40px
sur un texte de 224px -> `scrollWidth` 224 > `clientWidth` 40). Un rendu coûte 630 ms.
Le poste porte Google Chrome 151.0.7922.169. TOUS les jobs de `.github/workflows/ci.yml`
tournent sur `ubuntu-24.04` ÉPINGLÉ, dont l'image de coureur publie Google Chrome
151.0.7922.173 installé PAR DÉFAUT (manifeste `actions/runner-images`, lu le
2026-08-30) : la garde n'ajoute donc aucune dépendance à installer, et son refus de
conclure n'est pas un bruit permanent — c'est le canal du jour où le moteur
disparaîtrait de l'image.

LA PROPRIÉTÉ 8 — L'ENCRE ATTEINT L'ÉCRAN, ET LA RAISON POUR LAQUELLE ELLE SE MESURE EN PIXELS.
Le seul test de collision du moteur, `elementFromPoint`, répond « ce qui INTERCEPTE le
pointeur ici », pas « ce qui est PEINT ici » : mesuré le 2026-08-31, sous une nappe opaque en
`pointer-events: none` — l'idiome ORDINAIRE d'un recouvrement — il rend l'aveu LUI-MÊME. Une
jambe bâtie dessus serait verte sur la forme la plus courante du défaut. La mesure prise ici :
  · DEUX CAPTURES du même document par le même moteur, l'une telle quelle, l'autre où le SEUL
    texte des aveux de la vue est peint sans encre — un surlignage (`CSS.highlights` et
    `::highlight`) dont l'unique règle est une encre transparente. Un surlignage ne change NI
    la géométrie NI la cascade d'un autre nœud ; ce n'est pas supposé, c'est CONTRÔLÉ à chaque
    paire : hors des régions des aveux, les deux captures doivent être identiques au pixel, et
    la capture refaite après avoir rendu l'encre doit être identique À L'OCTET à la première.
    L'un ou l'autre manqué = refus de conclure (2). Chaque contrôle a son TÉMOIN joué à chaque
    passage : une paire truquée exprès (la page décalée d'un pixel pendant la seule capture sans
    encre ; la page laissée décalée après) doit faire parler ce contrôle-là, et lui seul.
  · DANS LA RÉGION d'un aveu (le rectangle de sa PLAGE de texte, élargi de deux pixels), la
    capture sans encre donne le fond RÉEL sous chaque glyphe et l'autre le pixel COMPOSÉ : la
    MASSE D'ENCRE de l'aveu est la somme, sur la région, du logarithme de leur rapport de
    contraste. C'est l'AMPLEUR de l'encre qui arrive à l'écran, pas seulement son existence :
    une nappe translucide à 0,9 laisse changer plus de six mille pixels de l'aveu, mais à 1,13:1
    au mieux, et sa masse tombe à 6 % de la saine (mesuré le 2026-12-06, voir
    `LUMINANCE_LINEAIRE`). Sous son PLANCHER — la moitié de la masse saine du thème de la
    cellule, épinglée dans `PLANCHERS_D_ENCRE` — ROUGE (code 1), avec l'aveu, la cellule et la
    région. Le plancher est le SEUL juge d'un signe « au moins » pâli (le signe n'est pas soumis
    au seuil, et sa référence pâlit avec lui) : le porteur du signe à 0,3 d'opacité doit rougir
    sur le signe seul, ce qui tient le plancher du signe par le bas à environ ×0,7 de sa valeur.
    Il est aussi le SEUL juge d'un aveu de texte dont une part de l'encre disparaît AVEC sa
    référence (un aveu écrasé, ou masqué par un style qu'il porte) : un `mask` dur sur chaque aveu
    de texte doit rougir par la masse seule dans les huit cellules, ce qui tient ces trois
    planchers par le bas à environ ×0,6 à ×0,7 de leur valeur ; les aveux écrasés par `scaleY`
    rougissent aussi, par la masse seule dans une partie des cellules sombres.
  · TRANCHE PAR TRANCHE, CONTRE UNE RÉFÉRENCE MESURÉE DANS LE MÊME DOCUMENT. Chaque fragment de
    ligne de l'aveu est coupé en tranches verticales d'une demi-hauteur de ligne (de l'ordre d'un
    caractère, `FRACTION_DE_LIGNE_PAR_TRANCHE`). Avant la paire réelle, une paire de RÉFÉRENCE est
    capturée pour chaque aveu SEUL, sous une feuille d'isolement qui cache par `visibility` (aucune
    géométrie ne bouge) tout ce qui n'est ni l'aveu, ni ses ancêtres, ni ses descendants, et tout
    pseudo-élément (`REGLE_D_ISOLEMENT`) : c'est la masse que chaque tranche montre quand RIEN n'est
    peint par-dessus — « sa propre masse saine », sans épinglage, dans la cellule même. Une tranche
    qui en garde moins de la moitié est RECOUVERTE (`PART_DE_TRANCHE`) : une nappe opaque sur un
    quart, un tiers, ou le mot le plus court de la première ligne rougit, là où la masse entière
    restait au-dessus du plancher — et une nappe TAILLÉE sur l'encre de référence de la cellule, qui
    ôte par le bas de l'ordre des deux tiers de chaque colonne d'une fenêtre d'une demi-hauteur de
    ligne, aussi : le haut de la fenêtre reste celui de la référence (la fenêtre est choisie DE
    PRÉFÉRENCE telle que le seuil de lisibilité n'y voie rien manquer ; cette netteté n'est qu'un
    critère de choix, ni exigée ni vérifiée). Sa prémisse — la fenêtre garde, PRÉVU sur la
    référence, moins de la moitié de son encre et plus du quart, et le rendu réel en garde cette part
    prévue à `ECART_ADMIS_A_LA_POSE` près — est VÉRIFIÉE avant de juger, sous toute police et tout
    rendu : non tenue, la garde refuse en nommant la cause (`tailler_la_nappe`,
    `premisses_de_la_nappe_taillee`). Cette prémisse a son témoin truqué, joué à chaque passage (la
    nappe posée un pixel plus bas doit la faire tomber, pour cette seule cause), et la taille comme la
    prémisse sont éprouvées sur des mesures fabriquées. Sur l'arbre sain, chaque tranche garde toute sa masse de
    référence (part minimale 1,000 sur les huit cellules, mesuré le 2026-12-06) : la marge contre la
    moitié est entière. Les captures de référence sont rognées à la région, élargies d'une bande de
    contrôle qui doit rester identique ; leur repère est étalonné à chaque cellule contre une
    capture entière ; une référence sans encre là où le rendu réel en montre fait refuser. Ces
    trois contrôles ont chacun leur TÉMOIN truqué, joué à chaque passage (un point peint dans la
    bande, la page décalée pendant l'étalonnage, le porteur caché pendant sa référence). Un pixel
    encré que la ligne rendue de sa rangée ne contient pas (élargie de la marge de la région) fait
    refuser aussi : ses tranches mêleraient des glyphes qui ne sont pas les leurs — témoin truqué,
    une première lettre (`::first-letter`) posée sur l'aveu, sous laquelle le moteur rend la
    première ligne en deux fragments.
  · LE SEUIL DE LISIBILITÉ DE LA NORME (4,5:1 pour un texte courant), AU PIXEL, POUR LES TROIS AVEUX
    DE TEXTE (`SEUIL_DE_CONTRASTE`) : une tranche qui garde sa masse mais dont la référence montre un
    pixel à 5:1 au moins (la norme augmentée d'un neuvième, `PORTE_DE_CONTRASTE`) doit en garder un
    à 4,5:1 — une NAPPE LÉGÈRE à 0,3 rougit désormais ; et le
    pixel le plus net de leurs tranches de référence doit atteindre 4,5:1 en médiane — une encre
    PÂLIE qui garde plus de la moitié de sa masse rougit, et une encre pâle dont une MINORITÉ de
    tranches garde tout son contraste aussi (c'est la médiane, pas le maximum, qui juge ; scénario
    joué à chaque passage). « Chaque tranche à 4,5:1 » n'est PAS exigé :
    le rendu sain ne le tient pas (tranches de bord jusqu'à 1,5:1).
  · CHAQUE THÈME QUE LA CONSOLE SERT EST RENDU, PAR SON GESTE : les thèmes et l'attribut sont DÉRIVÉS
    de la bascule de `initTheme` (`web/app.js`) et du premier rendu de `web/index.html` ; chaque
    cellule pose le sien par `document.documentElement.dataset.theme`, comme la console. Les
    planchers sont épinglés par aveu ET par thème. Une règle propre au thème clair qui éteint un
    aveu rougit sous ce thème seul, en le nommant ; un thème que la feuille ne peint plus autrement
    que l'autre (sa règle retirée) fait REFUSER (le fond sous chaque aveu identique à l'octet
    d'un thème à l'autre) : la cellule rejouerait l'autre thème sous son nom.
  · LES JUGES SONT ÉPROUVÉS AVANT TOUT VERDICT, sur des mesures FABRIQUÉES (encre nulle, encre
    pleine, une tranche trouée, une tranche voilée sous le seuil, un texte pâle) : un aveu attendu vert devenu rouge, un aveu attendu rouge resté vert, et une encre
    nulle dans le verdict d'une cellule doivent chacun être relevés ; la prémisse de la nappe taillée
    et sa taille le sont aussi (plans et paires synthétiques, `eprouver_la_nappe_taillee`). Les scénarios réels
    n'exercent qu'un sens de chaque branche ; sans cette épreuve, en retirer une laissait la
    garde verte.
  · LE MOTEUR EST PILOTÉ PAR SON PROTOCOLE SUR UN TUYAU (`--remote-debugging-pipe`) : aucun
    port, aucune bibliothèque, aucune installation ; le PNG est décodé par `zlib` et la
    reconstruction des filtres de la norme, bibliothèque standard seule — et le décodeur se
    PROUVE avant de servir, sur un PNG synthétique aux cinq filtres et sur une mire de couleurs
    connues peinte par le moteur : une mutation a montré qu'un décodeur faux rend des comptes
    plausibles et laisse la garde verte. UN SEUL moteur sert
    tous les scénarios de la propriété, chaque cellule ouverte comme document de tête à la
    taille de son gabarit.
  · CE QUE LES PROPRIÉTÉS 1 À 7 VOYAIENT DÉJÀ DES RECOUVREMENTS INJECTÉS, IMPRIMÉ À CHAQUE
    PASSAGE ET MESURÉ LE 2026-12-05 : RIEN pour les nappes (en `fixed` ou `absolute`, que le
    pointeur passe ou non, translucides, sous condition de largeur, ou partielles) ; pour le
    FRÈRE à `z-index` supérieur, seulement l'effet de bord du déplacement de la matrice — la
    propriété 2 à 640 px, la 3 à 1600 px — et rien sur les trois autres aveux.
  · CE QUE LA PROPRIÉTÉ 8 A COÛTÉ, MESURÉ LE 2026-12-05 SUR LE CALCULATEUR DE CONSTRUCTION, ET
    DIT PLUTÔT QUE CACHÉ : la garde passe de l'ordre de cinquante secondes à de l'ordre de
    quatre-vingt-cinq (de l'ordre de +60 % sur trois passages), sous le doublement. La masse
    d'encre, les deux nappes de frontière et les deux paires truquées ajoutent de l'ordre de
    quatre secondes : mesuré le 2026-12-06 en alternance sur le même calculateur CHARGÉ, de
    l'ordre de 62 s sans la propriété, 108 s avec le critère d'existence, 112 s avec la masse —
    de l'ordre de +80 % sous charge, toujours sous le doublement. Ce qui
    l'a permis : UN moteur pour tous les scénarios au lieu d'un démarrage par capture, une vue
    par paire d'aveux voisins (deux défilements par cellule, pas quatre), et des captures dont
    seules les régions des aveux sont lues pixel à pixel — le reste se compare ligne à ligne.
  · CE QU'ONT COÛTÉ LES THÈMES, LES TRANCHES ET LE SEUIL, ET LA GARDE A PLUS QUE DOUBLÉ — MESURÉ LE
    2026-12-06 EN ALTERNANCE SUR LE MÊME CALCULATEUR (trois passages de chaque, l'arbre d'avant puis
    celui-ci) : de l'ordre de 90 s à de l'ordre de 390 s, plus de QUATRE FOIS. Les causes, mesurées au
    profil : les cellules doublent (le second thème), les scénarios passent de neuf à dix-sept (dix-
    neuf avec le signe pâli et la nappe animée, et cinq paires truquées au lieu de deux), et
    chaque aveu de chaque vue ajoute une paire de RÉFÉRENCE peinte seul (deux captures rognées, de
    l'ordre de 0,04 s chacune, contre 0,13 s pour une capture entière), plus une capture
    d'étalonnage par cellule. Ce qui a été évité : des références entières (trois fois plus chères
    à la capture) et une mise en page par scénario au lieu d'une règle injectée dans le document
    déjà ouvert. Ce qui ne l'a PAS été, et reste ouvert : jouer les scénarios sur un sous-ensemble
    de cellules (le thème seul pour les règles de thème, la largeur seule pour celles de largeur) —
    écarté pour ce lot, parce qu'un scénario non joué dans une cellule n'y prouve rien. Les trois
    scénarios qui épinglent les planchers des aveux de texte et la médiane (aveux écrasés, masque
    dur, encre pâle à minorité nette), la sixième paire truquée et le contrôle des lignes rendues
    ajoutent ensuite de l'ordre de 10 % : mesuré le 2026-12-07 sur le même calculateur, les deux
    arbres lancés ensemble (même charge, celle d'autres compilations en cours).

CE QUE `P11.21-l` A COÛTÉ, MESURÉ SUR CE POSTE LE 2026-08-31, ET DIT PLUTÔT QUE CACHÉ :
la garde passe de 11 rendus (11,9 s) à 22 rendus (24,7 s puis 24,8 s sur deux passes) —
+108 %, ELLE A DONC PLUS QUE DOUBLÉ. Onze rendus de plus pour onze mutations de plus ;
le coût unitaire monte aussi (1,08 s -> 1,13 s) parce que la page peint désormais deux
panneaux. Ce qui a été évité : peindre les alertes dans un SECOND rendu par mutation
aurait porté le total à 42 rendus. Les deux balisages partagent un rendu parce que les
deux hôtes existent dans la même `index.html` et que toutes les propriétés jugées sont
RELATIVES — un bord contre un autre bord, une lignée contre elle-même.

CE QU'ONT COÛTÉ LE SECOND GABARIT ET LA SECONDE LANGUE, MESURÉ LE 2026-08-31 SUR LE MÊME
POSTE, ET C'EST BEAUCOUP MOINS QUE LE LOT PRÉCÉDENT : 22 rendus (25,4 s puis 26,6 s) ->
25 rendus (31,1 s ; 30,7 s depuis un autre chemin absolu), soit +14 % de rendus et +20 %
de temps. QUATRE FOIS PLUS DE SURFACE JUGÉE POUR TROIS RENDUS DE PLUS, et la raison est
mesurée : un rendu se paie au DÉMARRAGE du moteur, pas à la mise en page — QUATRE
documents dans un passage coûtent 1,92 s là où UN en coûtait 2,23 s. Jouer les quatre
cellules dans quatre rendus séparés aurait fait 100 rendus (~110 s) ; les jouer dans un
seul en fait 25. Les trois rendus de plus ne sont donc PAS le prix du gabarit ni celui de
la langue : ce sont trois MUTATIONS de plus (deux règles sous condition de largeur, une
sonde de forme).

UNE TROISIÈME FAUTE D'INSTRUMENT ATTRAPÉE PAR UNE MUTATION, ET NON PAR RELECTURE
(2026-08-31, après les deux du 2026-08-30) — ELLE ÉTAIT DÉJÀ LÀ AVANT CETTE CLÉ, DANS LA
DÉRIVATION DE LA MATRICE. Les entrées de dérivation cherchaient `find("function X")`
SANS la parenthèse ouvrante. Un module qui perd la fonction en la RENOMMANT
(`motDuCompteIncomplet` -> `motDuCompteIncompletRenomme`) était encore retrouvé par
simple PRÉFIXE : la garde dérivait la phrase d'une fonction que plus rien n'appelle, et
rendait VERT. C'est très exactement le défaut que ce fichier poursuit — un instrument
vert là où il ne mesure plus rien — écrit dans l'instrument lui-même. Les quatre entrées
(`loadAttackMatrix`, `motDeLaMatriceIncomplete`, `motDeLaPageIncomplete`,
`motDuCompteIncomplet`) exigent désormais la parenthèse, et les quatre renommages
rendent 2.

UNE QUATRIÈME FAUTE D'INSTRUMENT, ATTRAPÉE LE 2026-08-31 PAR COMPARAISON — NI PAR
RELECTURE, NI PAR MUTATION — ET ELLE FAISAIT PEINDRE À CE BANC UNE PHRASE QUE LE MODULE
N'ÉMET PAS. Le découpage des deux branches de langue de `motDeLaMatriceIncomplete` se
faisait sur le repère littéral `"     :"` (CINQ espaces puis deux-points). Mesuré : ce
repère n'existe PAS dans la fonction (la branche française tient sur `\\n    : "`, QUATRE
espaces), donc `find` rendait -1, le repli prenait TOUTE la fonction, et l'extraction des
littéraux — une simple classe `"([^"]*)"` — attrapait comme premier « littéral » un
morceau de CODE pris entre les deux guillemets doubles qui vivent à l'intérieur des
chaînes ANGLAISES : `' + cause\\n      + '`. L'aveu peint valait donc, en toutes lettres,
« ' + cause + 'cause FABRIQUÉE… couverture ATT&CK PARTIELLEMENT LUE … : «  » Ce qui est
affiché… » — un fragment de source collé devant, et la place de la cause laissée VIDE. Le
banc mesurait une phrase d'une ligne de trop, donc une hauteur peinte fausse. Le remède
est double et il est structurel : le découpage se fait désormais sur `\\n\\s*\\? ` puis
`\\n\\s*: ` et REFUSE si les deux ne s'ordonnent pas, et les littéraux sont extraits par un
motif qui ferme sur le MÊME délimiteur que celui qui ouvre (`_LITTERAL`), donc un
guillemet double vivant dans une chaîne à apostrophes ne peut plus ouvrir un faux
littéral. Effet mesuré sur l'arbre intact : la phrase peinte est enfin la vraie, l'aveu
perd la ligne de trop, et les deux accusations qui citent une ordonnée se déplacent de
23,2 px — AUCUNE accusation n'apparaît ni ne disparaît.

CE QUE CETTE GARDE NE TIENT PAS — écrit ici plutôt que découvert plus tard :
  · Les balisages peints sont DÉRIVÉS de `web/attack.js` et de `web/alerts.js`, pas
    produits en appelant `loadAttackMatrix` ni `dessinerLaListePlate` (l'un exige un
    démon, l'autre un document complet). Ce qui est jugé est donc la FEUILLE DE
    STYLE et la chaîne d'ancêtres, sur la forme que les modules déclarent émettre. Si
    l'un cesse d'émettre l'une des marques dérivées, la garde REFUSE (code 2) au
    lieu de verdir sur une fiction — mais elle ne remplace pas le harnais ESM, qui
    seul tient que le module produit bien cet arbre-là.
  · ET POUR LES ALERTES, LE HARNAIS NE LE TIENT PAS NON PLUS (mesuré le 2026-08-31) :
    ses huit appels à `dessinerLaListePlate` omettent l'argument `etat`, donc aucun
    banc ne fait exister ces deux aveux. Le complément manquant n'est PAS dans ce
    fichier — il est dans `web_esm_harnais.mjs`, et il reste à écrire.
  · L'ORDRE des nœuds est LU dans la source — `noeuds.push(aveu)` avant
    `noeuds.push(matrix)` pour la matrice ; `const bar = aveu + alertActionBarHtml`
    puis `b.innerHTML = bar + affichees.map(…)` pour les alertes — et rejoué tel
    quel : inverser la source fait rougir la propriété 2 ou la 5. Mais la garde ne
    tient pas ce que ces modules font des AUTRES chemins (refus, lecture entière,
    liste vide, vue groupée, occurrences dépliées).
  · Les panneaux sont RÉVÉLÉS ici comme `showView` les révèle (`section.hidden =
    false`, `html.app-ready`), et les DEUX sont peints dans le MÊME rendu — ce qui
    n'arrive jamais dans la console, où la navigation n'en montre qu'un. Les
    propriétés jugées sont toutes RELATIVES (un bord contre un autre bord, une
    lignée contre elle-même), donc le décalage vertical qui en résulte ne les
    change pas ; mais une règle qui ne se déclencherait QUE lorsqu'un seul panneau
    est ouvert n'est pas vue. Un défaut de la NAVIGATION qui n'ouvrirait jamais l'un
    de ces panneaux n'est pas vu non plus.
  · DEUX gabarits sont rendus (1600 et 640), pas tous. Entre les deux — et au-dessus de
    1600 — une règle `@media` calée sur une largeur qu'aucune cellule ne prend n'est pas
    vue. Ce qui EST tenu depuis ce lot : qu'une condition de largeur ne passe pas
    inaperçue, prouvé par deux mutations qui MORDENT à 640 et restent SANS EFFET à 1600.
    Et sous 500 px la question ne se pose plus : ce moteur BORNE la fenêtre à 500 px
    (`--window-size=480` -> `innerWidth = 500`, mesuré le 2026-08-31), et la mise en page
    ne bouge plus en dessous de 640 de toute façon (600, 560, 520, 480 et 360 rendent le
    MÊME document de 605 px de large).
  · AUCUN ROGNAGE N'EXISTE DANS LA FEUILLE RÉELLE, À AUCUNE LARGEUR, ET C'EST MESURÉ
    (2026-08-31, de 1600 à 360 px, dans les DEUX langues) : la lignée entière de la
    marque du compte est `overflow: visible` du `span` jusqu'à `html`, et l'étiquette ne
    déborde JAMAIS (`clientWidth == scrollWidth` à toutes les largeurs — elle retourne à
    la ligne au lieu de déborder) ; le seul rogneur de la lignée du signe,
    `.attack-matrix` en `overflow:auto`, ne défile à aucune de ces largeurs. Ce que les
    propriétés 3 et 6 tiennent est donc la capacité de VOIR un rognage, pas l'existence
    d'un rognage à corriger. Le corollaire est une limite : le rognage attrapé par cette
    garde a toujours été INJECTÉ, jamais rencontré.
  · LA PROPRIÉTÉ 8 EST JUGÉE À UNE SEULE POSITION DE DÉFILEMENT PAR VUE : le premier aveu de
    la vue CENTRÉ dans la fenêtre. Une nappe `fixed` qui ne couvrirait l'aveu qu'à une autre
    position — un bandeau collant quand l'aveu passe en haut de l'écran — n'est pas vue.
  · ELLE EST JUGÉE EN TEMPS RÉEL, pas sous le temps virtuel des propriétés 1 à 7. Seules les
    TRANSITIONS sont attendues jusqu'à leur fin avant chaque capture : ce document n'en lance que
    par deux gestes du banc, la pose du thème et l'isolement de la référence (une précaution, voir
    `finDesTransitions`). Les ANIMATIONS de la feuille sont capturées TELLES QUELLES, à l'instant de
    la mesure : une nappe animée qui cache l'aveu puis s'efface est jugée pendant qu'elle cache —
    scénario injecté, qui passait VERT quand les animations finies étaient attendues aussi. Une
    page qui change d'elle-même entre deux captures fait REFUSER (la capture refaite doit être
    identique à l'octet), donc un recouvrement animé qui bouge pendant la mesure sort en 2, pas
    en 1 ; une animation qui ne cacherait l'aveu qu'APRÈS le moment de la mesure n'est pas vue.
  · SES CELLULES SONT OUVERTES COMME DOCUMENTS DE TÊTE à la taille de leur gabarit (fenêtre
    émulée), pas dans les cadres de la coquille. Ce sont les MÊMES documents, et les
    propriétés 1 à 7 y sont relues à chaque scénario — c'est ainsi que la garde dit
    lesquelles voyaient déjà chaque recouvrement.
  · SES PLANCHERS SONT ÉPINGLÉS SUR UNE MESURE DE CHROMIUM 156 ; l'intégration continue joue
    Google Chrome. Un moteur qui rastériserait les polices autrement déplace les comptes : la
    garde imprime à chaque passage le compte sain de chaque aveu et son rapport au plancher,
    et une dérive au-delà d'un facteur deux sort en ROUGE nommé, jamais en vert.
  · LE SIGNE « AU MOINS » EST PEINT PAR UNE POLICE DU SYSTÈME, PAS PAR UNE POLICE SERVIE : U+2265
    n'entre dans aucune `unicode-range` des `@font-face` de `web/style.css`. Sa masse saine
    dépend donc des polices installées sur la machine qui joue la garde ; elle est épinglée sur
    celles du calculateur de construction (Chromium 156), et le coureur de l'intégration
    continue (Google Chrome sur `ubuntu-24.04`) en porte d'autres — combinaison qui n'a PAS été
    rejouée. Ce qui borne le risque : la garde imprime la masse saine du signe et son rapport au
    plancher à chaque passage, et une police qui en peindrait moins de la moitié sort en ROUGE
    nommé, jamais en vert. Le signe reste PETIT : une dizaine de pixels pleins, un pixel le plus
    net de l'ordre de 2,6:1 à 2,7:1 sous le thème sombre et de 3,3:1 à 3,6:1 sous le thème
    clair, sur la teinte la plus soutenue d'une cellule couverte (mesuré le 2026-12-06) —
    SOUS les 4,5:1 de la norme sous les DEUX thèmes. C'est un défaut RÉEL de lisibilité du
    signe, que cette garde n'est pas en mesure de corriger (il est dans `web/`) et qu'elle
    n'impose donc pas : le seuil de contraste ci-dessous ne juge que les aveux de TEXTE. Le
    geste qui fermerait les deux points à la fois : une police SERVIE qui porte U+2265 (par
    élargissement de l'`unicode-range` d'une `@font-face` existante dont le fichier contient
    le glyphe) et une teinte du signe qui tienne la norme sur chaque fond de cellule.
  · LES DEUX THÈMES DE LA CONSOLE SONT RENDUS, ET ILS SONT DÉRIVÉS, PAS ÉCRITS ICI : la bascule
    de `web/app.js` (clé de stockage, attribut, les deux valeurs qu'elle alterne) et
    l'attribut posé dans `web/index.html` (thème par défaut) sont lus, et la garde REFUSE s'ils
    disparaissent. Le banc pose l'attribut lui-même sur chaque document — les scripts de la
    page restent retirés — donc ce qui est tenu est la FEUILLE sous chaque thème, pas le fait
    que la bascule de `web/app.js` pose bien l'attribut au clic (cela reste au harnais ESM).
    Chaque cellule existe sous chaque thème, les planchers de la propriété 8 sont épinglés
    PAR AVEU ET PAR THÈME, et un thème dont le fond de région serait identique à l'octet à
    celui de l'autre fait REFUSER : une règle `html[data-theme="light"]` retirée n'est pas un
    vert sous un thème clair qui serait resté sombre.
  · UN RECOUVREMENT PARTIEL EST JUGÉ TRANCHE PAR TRANCHE, et la frontière est écrite. Chaque
    ligne de l'aveu est découpée en tranches verticales d'une largeur DÉRIVÉE de la ligne (la
    moitié de sa hauteur), et chaque tranche doit garder la moitié de l'encre que la même
    tranche porte quand l'aveu est peint SEUL (rendu de référence : tout ce qui n'est ni
    ancêtre ni descendant de l'aveu passe en `visibility:hidden`). Le tiers droit, le quart
    d'une ligne et un seul mot sous une nappe opaque rougissent, ainsi qu'un mot sous une
    nappe à 0,7. Ce qui PASSE : une nappe qui couvre moins de la moitié d'une demi-hauteur de
    ligne en largeur, et une nappe translucide qui laisse plus de la moitié de l'encre à
    chaque tranche ET l'encre au-dessus du seuil de contraste (la nappe de frontière à 0,03
    reste verte, exigée telle).
  · CE QUE LE RENDU DE RÉFÉRENCE NE NEUTRALISE PAS : un `mask`, un `filter` ou un `outline` à
    décalage négatif posé sur l'aveu LUI-MÊME ou sur l'un de ses ANCÊTRES (l'isolement ne cache
    que ce qui est hors de la lignée de l'aveu, et les pseudo-éléments `::before` et `::after` : l'aveu et ses ancêtres
    gardent leurs propres styles dans les deux rendus), une règle d'auteur `!important` plus
    spécifique que la règle d'isolement (un sélecteur d'identifiant ou un style en ligne sur un
    non-ancêtre), et l'encre d'un enfant de l'aveu qui serait lui-même recouvrant. Dans ces cas
    la référence est fausse dans le même sens que le réel : une PART de l'aveu ainsi éteinte
    manque aussi à la référence, et AUCUNE tranche ne la voit — CE RESTE N'EST PAS TENU. Ce qui
    juge encore l'aveu ENTIER dans ces cas, tenu par deux scénarios où un `mask` est posé sur
    l'aveu lui-même : son plancher (« masque dur » : le masque n'en laisse peinte qu'une part, et
    l'aveu doit rougir par la masse seule) et la médiane du pixel le plus net de sa référence, qui
    pâlit avec lui (« encre pâle, une minorité nette » : le masque pâlit la plus grande part du
    texte, et l'aveu doit rougir par la médiane seule). La garde refuse aussi quand la référence
    n'a AUCUNE encre alors que le réel en a.
  · LE FOND DU SIGNE EST CELUI DU MODULE : la teinte qu'il pose en ligne sur une cellule couverte
    est reprise de `web/attack.js` (fonction et appel dérivés, refus s'ils disparaissent). Sans
    elle, le banc peignait le signe sur le fond par défaut d'un bouton, gris clair, à 1,21:1 au
    mieux — une pâleur qui n'existe dans aucune console.
  · LES RECOUVREMENTS INJECTÉS SONT POSÉS PAR POSITIONNEMENT D'ANCRE. Un moteur qui ne le
    connaîtrait pas ne poserait aucune nappe, et la garde REFUSERAIT (recouvrements non vus) —
    jamais un vert.
  · UN AVEU DÉJÀ SANS ENCRE SUR L'ARBRE SAIN est écarté des attentes VERTES des scénarios et
    rendu en VIOLATION (1), avec sa région. Le revers est écrit plutôt que tu : une faute
    d'instrument qui n'effacerait AUCUNE encre dans la seconde capture sortirait elle aussi en
    1, sur les trente-deux jugements à la fois (quatre aveux × huit cellules) et tous à
    « AUCUN pixel » — c'est cette unanimité qui la signale.
  · LE SEUIL DE CONTRASTE DE LA NORME (4,5:1) EST IMPOSÉ AUX TROIS AVEUX DE TEXTE, LU AU PIXEL,
    MAIS PAS « À CHAQUE TRANCHE », ET LA RAISON EST MESURÉE (2026-12-06) : le rendu sain ne le
    tient pas tranche par tranche — une tranche de bord qui ne prend qu'un liseré de glyphe
    descend jusqu'à 1,5:1, et sous le thème clair la marque du compte a quatorze tranches sous
    4,5:1 (premier décile 4,8:1, médiane 5,6:1). Ce qui est exigé (voir `SEUIL_DE_CONTRASTE`) :
    une tranche dont la référence atteint 5:1 doit garder 4,5:1 au réel, et la médiane des
    tranches de la référence doit atteindre 4,5:1. La marge la plus courte est celle de la
    marque du compte sous le thème clair, de l'ordre d'un cinquième (5,6 contre 4,5) : un voile
    à 0,05 la fait déjà tomber à 5,0:1, et la frontière verte exigée n'est donc qu'à 0,03. Un
    rapport tiré du style calculé n'aurait pas été juste : `getComputedStyle().color` IGNORE
    l'alpha de l'encre et annoncerait 6,67:1 pour une encre à 94 % transparente — un FAUX VERT ;
    et un dégradé, une image, un `mix-blend-mode`, un `filter` ou une `opacity` d'ancêtre
    rendent la composition impossible sans lire le pixel. Le signe n'y est pas soumis (voir
    plus haut).
  · UN ROGNAGE PAR UNE FORME NE FAIT PLUS VERDIR — IL FAIT REFUSER. `clip-path`/`clip` ne
    sont reflétés par AUCUNE géométrie du document (mesuré : sous `inset(100%)`,
    `getBoundingClientRect` rend 853,03 x 46,5 avant comme après). La garde ne rejoue pas
    une géométrie de forme arbitraire — ce serait la grammaire qu'elle refuse — mais elle
    NOMME le nœud et sort en 2. Elle ne dit donc pas si la marque est encore lisible ;
    elle dit qu'elle ne sait plus le mesurer.
  · LES DEUX LANGUES SONT JUGÉES, et la raison écrite ici avant ce lot était FAUSSE :
    « la branche anglaise, plus longue, donc plus rognable » est DÉMENTIE par la mesure —
    l'anglais est plus COURT sur les trois phrases (aveu de matrice 46,5 px de haut contre
    69,8 en français à 1600 ; marque du compte 434,9 px contre 478,1). Ce qui reste
    OUVERT : les deux cellules ne diffèrent que par le TEXTE dérivé, et aucune règle de
    feuille de style ne peut viser l'une sans l'autre. `web/core.js` pose désormais
    `document.documentElement.lang` (`P11.21-n`, tenu par sa propre garde), mais CE BANC
    RETIRE TOUS LES SCRIPTS de la page : ses cellules anglaises gardent le `lang="fr"` écrit
    dans `web/index.html`. Une mutation visant la seule cellule anglaise n'est donc pas
    exprimable ici, et ce que les cellules anglaises tiennent est la GÉOMÉTRIE de leurs
    chaînes, pas une règle qui leur serait propre.
  · UNE VRAIE VIOLATION SORTAIT EN 2 AU LIEU DE 1, ET C'EST CORRIGÉ PAR UN ÉCART BORNÉ (2026-12-06).
    Les mutations sont jouées AVANT tout verdict ; dans une cellule où la feuille RÉELLE viole
    déjà une propriété, une mutation ne peut ni montrer son rouge (une règle réelle plus
    spécifique l'emporte, un nœud non peint n'a plus de bord à comparer) ni le vert exigé
    d'une règle sous condition (la cellule accuse déjà). Mesuré : une règle réelle qui peint
    l'aveu de la matrice à l'encre de son fond sous le seul thème clair rendait 2, « instrument
    aveugle », la violation enfouie dans la liste. Le témoin vert est désormais rendu AVANT les
    mutations, et une cellule rouge sur l'arbre sain est ÉCARTÉE de leurs attentes — ce qui ne
    peut produire aucun vert, puisque son manquement la rend rouge (1) au verdict. L'écart est
    CONTRÔLÉ : une mutation écartée d'autres cellules que celles-là fait refuser. Les cellules
    saines gardent toutes leurs attentes ; une violation qui n'atteint qu'une partie des
    cellules laisse donc les mutations jugées dans les autres.
  · La marque du compte est mesurée par l'UNION des rectangles de son `Range`. Sur une
    étiquette qui RETOURNE À LA LIGNE, cette union est plus large que chaque fragment. Ce
    cas N'EST PLUS HYPOTHÉTIQUE et il est désormais RENDU : à 1600 la marque tient sur une
    ligne (478,1 x 15,0 px en français), à 640 elle passe à DEUX (478,2 x 33,6) et le
    document entier est jugé vert dessus. Ce que la mesure du 2026-08-31 ajoute : l'union
    élargie ne peut produire une FAUSSE ACCUSATION que s'il existe un rogneur dans la
    lignée, et il n'y en a aucun — donc le risque est nommé, borné, et il ne s'est pas
    matérialisé. Il redeviendrait réel le jour où un `overflow` apparaîtrait au-dessus de
    l'étiquette.
  · LES HUIT CELLULES SONT PEINTES DANS UN SEUL RENDU pour les propriétés 1 à 7, ce qui n'arrive
    jamais dans la console : un exploitant voit UNE langue à UNE largeur sous UN thème. Les propriétés jugées étant
    toutes relatives à l'intérieur d'une cellule, la cohabitation ne les change pas
    (vérifié au pixel contre les mêmes documents rendus SEULS), mais une règle qui ne se
    déclencherait qu'en l'absence des autres cadres n'est pas vue.
"""

import base64
import fcntl
import hashlib
import json
import math
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# LA RACINE SE DÉRIVE DE LA POSITION DE CE FICHIER, JAMAIS D'UN CHEMIN ÉCRIT : un chemin
# de machine d'auteur en dur a déjà coûté une intégration continue rouge (P8.9-k, et la
# garde `check_no_instrument_hardcodes_an_author_machine_path.py` tient cette propriété).
RACINE = Path(__file__).resolve().parents[2]
WEB = RACINE / "web"

CODE_OK, CODE_VIOLATION, CODE_REFUS = 0, 1, 2

# =====================================================================================
# LES CELLULES JOUÉES — DEUX GABARITS × DEUX LANGUES, ET LE SECOND GABARIT EST DÉRIVÉ
# D'UNE MESURE, PAS CHOISI.
#
# MESURÉ LE 2026-08-31 SUR CE POSTE (Google Chrome 151.0.7922.169), viewport de 1600 à 360 px,
# dans LES DEUX LANGUES, sur la feuille de style RÉELLE :
#   · 640 est le PLUS ÉTROIT gabarit où le document tient encore dans sa propre largeur
#     (`scrollWidth` 640 = viewport 640). À 600 le document déborde déjà (`scrollWidth` 605)
#     et ce 605 ne bouge plus : 600, 560, 520, 480 et 360 rendent la MÊME mise en page, donc
#     un gabarit plus étroit que 640 n'ajoute AUCUNE information.
#   · Ce moteur BORNE la fenêtre à 500 px : `--window-size=480,1400` rend `innerWidth = 500`.
#     Un gabarit annoncé sous 500 px mesurerait donc autre chose que son nom — mesuré, et
#     c'est la raison pour laquelle il n'y en a pas.
#   · 640 traverse CINQ règles `@media` de `web/style.css` que 1600 ne traverse pas
#     (`max-width` 1024, 820, 760, 700, 640) et change la peinture : `.attack-col` passe de
#     168 à 150 px, la carte des alertes de 853 à 574 px, et la marque du compte passe d'UNE
#     ligne (478,1 x 15,0 px) à DEUX (478,2 x 33,6 px) — c'est le cas de RETOUR À LA LIGNE que
#     ce fichier ne faisait que nommer, désormais rendu et jugé.
#
# LES DEUX LANGUES SONT JOUÉES, ET LA RAISON ÉCRITE ICI AVANT CE LOT ÉTAIT FAUSSE : « la branche
# anglaise, plus longue, donc plus rognable » est DÉMENTIE par la mesure. L'anglais est plus
# COURT sur les trois phrases (aveu de matrice 46,5 px de haut contre 69,8 en français à 1600 ;
# marque du compte 434,9 px de large contre 478,1) : il est donc MOINS exposé, pas plus. Ce que
# la branche anglaise apporte vraiment : elle est DÉRIVÉE (un module qui casserait sa seule
# branche anglaise fait REFUSER ici au lieu de passer) et PEINTE (une géométrie qui ne nuirait
# qu'à ses chaînes est vue).
#
# LES CELLULES SONT PEINTES DANS UN SEUL RENDU (quatre au 2026-08-31, huit depuis les thèmes), chacune
# dans son propre document de même
# origine — donc avec SA lignée d'ancêtres réelle, `html` compris, et son propre viewport, qui
# est ce qui décide des `@media`. MESURÉ LE 2026-08-31 : la géométrie d'une cellule est
# IDENTIQUE AU PIXEL à celle du même document rendu seul à la même taille (fr-1600 : aveu
# 853,0 x 69,8 et marque 478,1 x 15,0 ; fr-640 : aveu 574,0 x 93,0 et marque 478,2 x 33,6 —
# les mêmes nombres des deux façons), et QUATRE documents coûtent 1,92 s là où UN en coûtait
# 2,23 s : le prix d'un rendu est celui du DÉMARRAGE du moteur, pas celui de la mise en page.
LARGEUR_DE_REFERENCE, LARGEUR_ETROITE, HAUTEUR = 1600, 640, 1400

# LES THÈMES — UNE TROISIÈME DIMENSION, DÉRIVÉE ET NON CHOISIE (voir `deriver_les_themes`). La console
# sert deux thèmes par un seul geste : `initTheme` (`web/app.js`) pose `document.documentElement.dataset.theme`
# — au chargement depuis le stockage du site, puis à chaque bascule du bouton `#theme` —, et la feuille
# peint chaque thème par une règle sur cet attribut. Les cellules sont donc (gabarit × langue × thème),
# chaque thème posé par le MÊME geste que la console. La liste est remplie par `main()` une fois les
# thèmes dérivés : une garde qui jouerait un thème inventé, ou en oublierait un servi, jugerait une fiction.
# Une cellule = (nom, langue, largeur, hauteur, thème) ; le nom porte le thème, donc chaque accusation aussi.
CELLULES = []


def poser_les_cellules(themes: tuple) -> None:
    CELLULES[:] = [
        (f"{langue}-{largeur}-{theme}", langue, largeur, HAUTEUR, theme)
        for theme in themes
        for largeur in (LARGEUR_DE_REFERENCE, LARGEUR_ETROITE)
        for langue in ("fr", "en")
    ]

# La cause est FABRIQUÉE par ce banc : aucune lecture réelle n'est citée, et le mot le dit.
CAUSE_FABRIQUEE = "cause FABRIQUÉE par ce banc — aucune lecture réelle"

# UN LITTÉRAL DE CHAÎNE JAVASCRIPT, ET PAS UNE CLASSE DE CARACTÈRES. Une simple classe
# `["']([^"']*)["']` COUPE au premier guillemet INTÉRIEUR : la branche anglaise de
# `motDeLaPageIncomplete` porte `… names a cause: "` dans une chaîne à apostrophes, et la classe
# en rendait un morceau tronqué PUIS un faux littéral fait du code entre deux chaînes. Ce motif-ci
# ferme sur le MÊME délimiteur que celui qui ouvre, échappements compris.
_LITTERAL = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)\"""")


def litteraux(texte: str) -> list:
    return [(m.group(1) if m.group(1) is not None else m.group(2))
            for m in _LITTERAL.finditer(texte)]

# Les noms de binaires cherchés SUR LE CHEMIN, plus une porte d'entrée d'exploitant. Aucun
# chemin absolu écrit : `shutil.which` fait la dérivation.
NOMS_DE_MOTEUR = (
    "google-chrome-stable", "google-chrome", "chromium", "chromium-browser",
    "chrome", "headless_shell",
)
VARIABLE_DE_MOTEUR = "PLUME_NAVIGATEUR"

# Le verdict sort par un NŒUD, pas par un marqueur textuel : `--dump-dom` recrache aussi le
# SOURCE du script, où tout marqueur littéral se retrouverait — et la garde lirait sa propre
# question au lieu de la réponse. Un `<pre id=…>` n'existe QUE si la page l'a peint.
ID_VERDICT = "verdict-p11-21-k"

# =====================================================================================
# PROPRIÉTÉ 8 — L'ENCRE DE L'AVEU ATTEINT L'ÉCRAN. LES CONSTANTES, ET D'OÙ ELLES VIENNENT.
#
# LA MESURE : deux captures d'écran du MÊME document par le MÊME moteur, l'une telle quelle, l'autre
# où le SEUL texte de l'aveu est peint sans encre (un surlignage `::highlight` à encre transparente,
# qui ne touche ni la géométrie ni la cascade d'aucun nœud). Hors des régions des aveux, les deux
# captures DOIVENT être identiques au pixel — c'est le CONTRÔLE qui prouve que la seconde capture n'a
# rien déplacé, et la garde refuse de conclure (2) s'il échoue. Dans la région d'un aveu, la
# différence EST son encre telle qu'elle arrive à l'écran : un nœud opaque peint par-dessus — quel
# que soit son `pointer-events`, son `z-index` ou sa provenance — la ramène à ZÉRO.
# =====================================================================================
NOM_DU_SURLIGNAGE = "p11-21-k-sans-encre"
REGLE_SANS_ENCRE = (
    f"::highlight({NOM_DU_SURLIGNAGE}){{color:transparent;-webkit-text-fill-color:transparent;"
    "-webkit-text-stroke-color:transparent;text-shadow:none;text-decoration-color:transparent}"
)
SONDE_D_ENCRE = "__encreP11_21_k"

# LE RENDU DE RÉFÉRENCE — « SA PROPRE MASSE SAINE », MESURÉE DANS LE MÊME DOCUMENT, PAS ÉPINGLÉE. Pour chaque
# vue, deux captures de plus, faites pendant que la feuille d'isolement cache (par `visibility`, qui ne change
# NI la géométrie NI la cascade des nœuds restants) tout ce qui n'est ni un porteur d'aveu marqué, ni l'un de
# ses ancêtres, ni l'un de ses descendants, et tout pseudo-élément. Restent l'aveu, son encre, son opacité
# héritée, et les fonds de sa propre lignée : la masse que l'aveu montre quand RIEN n'est peint par-dessus.
# Une nappe, un frère, un pseudo-élément d'ancêtre, posés sur une PART de l'aveu, en sont absents — c'est ce
# qui rend jugeable un recouvrement PARTIEL. Les sélecteurs portent un identifiant pour l'emporter en
# spécificité sur une règle ordinaire de la feuille, `!important` compris (voir l'en-tête : ce que la
# référence ne neutralise pas).
ATTRIBUT_ISOLE = "data-p11-21-k-isole"
ID_D_ISOLEMENT = "p11-21-k-isolement"
# Le point peint par le témoin de la bande de contrôle (voir `TRUQUAGES_DE_REFERENCE`) ; absent sinon.
ID_DU_POINT = "p11-21-k-point-temoin"
REGLE_D_ISOLEMENT = (
    f"html *:not([{ATTRIBUT_ISOLE}]):not(:has([{ATTRIBUT_ISOLE}])):not([{ATTRIBUT_ISOLE}] *)"
    f":not(#{ID_D_ISOLEMENT}){{visibility:hidden!important}}"
    f"html:not(#{ID_D_ISOLEMENT})::before,html:not(#{ID_D_ISOLEMENT})::after,"
    f"html *:not(#{ID_D_ISOLEMENT})::before,html *:not(#{ID_D_ISOLEMENT})::after{{visibility:hidden!important}}"
)
# Le décalage du mot le plus court de la première ligne de chaque aveu de texte, posé par la page.
PREFIXE_DU_MOT = "--p11-21-k-mot-"
# La place et le fond de la NAPPE TAILLÉE (voir `tailler_la_nappe`), posés par le pilote en propriétés
# personnalisées de la racine, après les captures de référence : inertes partout ailleurs. Une feuille qui
# les lit est un scénario dont la nappe se taille sur l'encre mesurée, et dont la prémisse est vérifiée.
PREFIXE_DE_LA_NAPPE_TAILLEE = "--p11-21-k-taille-"

# LES QUATRE AVEUX JUGÉS PAR LA PROPRIÉTÉ 8, et la VUE où chacun se lit : les deux de la matrice
# se lisent ensemble (l'aveu, puis le signe dans la première cellule), les deux des alertes aussi.
# Une vue = un défilement qui centre son premier aveu, puis DEUX captures pour ses deux aveux.
AVEUX_PEINTS = {
    "aveu": "l'aveu de la matrice ATT&CK",
    "signe": "le signe « au moins » de la première cellule",
    "aveuPage": "l'aveu de page incomplète des alertes",
    "compte": "la marque du compte incomplet",
}
VUES_PEINTES = (("aveu", "signe"), ("aveuPage", "compte"))
# LES AVEUX DE TEXTE — ceux dont un recouvrement PARTIEL et un seuil de lisibilité ont un sens. Le signe
# « au moins » est UN glyphe : le couvrir en partie ne laisse rien à lire de la part restante (ses scénarios le
# couvrent entier), et sa police n'est pas servie (voir `SEUIL_DE_CONTRASTE`).
AVEUX_DE_TEXTE = ("aveu", "aveuPage", "compte")

# L'ENCRE D'UN AVEU SE MESURE EN AMPLEUR, PAS EN EXISTENCE. Pour chaque pixel de sa région, la capture
# sans encre donne le fond RÉEL sous le glyphe (nappes et teintes comprises) et la capture telle quelle
# le pixel COMPOSÉ ; leur rapport de contraste (luminance relative de la norme WCAG 2,
# (L1 + 0,05) / (L2 + 0,05)) dit combien ce pixel se détache. La MASSE D'ENCRE de l'aveu est la somme,
# sur sa région, du LOGARITHME de ce rapport : zéro là où rien ne change, et un pixel d'arrondi (un
# niveau sur 255) n'y pèse que de l'ordre d'un centième, quand un pixel plein de l'aveu pèse 1,9.
#
# POURQUOI L'AMPLEUR, ET LA RAISON EST MESURÉE (Chromium 156, 2026-12-06). Le critère précédent
# comptait les pixels qui diffèrent d'au moins 4 niveaux : sous une nappe translucide à 0,9 sur la
# couleur du fond, l'aveu ne garde qu'un rapport de 1,13:1 (illisible) mais 6 500 pixels diffèrent
# encore de 4 niveaux — VERT. La masse, elle, suit l'opacité de la nappe, et dans les QUATRE cellules
# la même fraction de la masse saine à un centième près : 0,68 à 0,3 d'opacité, 0,56 à 0,4, 0,45 à
# 0,5, 0,23 à 0,7, 0,06 à 0,9 pour les trois aveux de texte ; 0,81, 0,71, 0,60, 0,35 et 0,09 pour le
# signe. Avec le plancher ci-dessous (la moitié de la PLUS PETITE masse saine des quatre cellules), les
# trois aveux de texte rougissent dès 0,5 d'opacité dans la cellule la plus maigre — leur pixel le plus
# net y tombe à 2,48:1, sous le 3:1 que la norme exige du plus GRAND texte — et restent verts à 0,4
# (3,07:1) ; le signe rougit dès 0,6. Dans une cellule dont la masse saine dépasse la plus petite, un
# aveu peut rester vert à 0,5 (mesuré sur la marque du compte dans les cellules en français) : le
# plancher est commun aux cellules, pas la masse. À 0,7 toutes les cellules rougissent.
#
# Ces nombres sont ceux des PLANCHERS SEULS, mesurés avant les tranches et le seuil de lisibilité :
# depuis, le voile à 0,3 rougit déjà les trois aveux de texte par le seuil (voir `SEUIL_DE_CONTRASTE`),
# et les planchers ne sont plus que le premier des quatre juges.
#
# Une encre devenue seulement PÂLE (sa couleur, pas une nappe) perd sa masse de la même façon et
# rougit sous la moitié : c'est voulu, l'aveu ne se lit plus. Ce que la masse ne dit PAS : qu'un
# rapport de contraste donné est atteint — elle est relative à la mesure saine épinglée ; c'est le
# rôle du seuil de lisibilité.
LUMINANCE_LINEAIRE = tuple(
    (v / 255) / 12.92 if v / 255 <= 0.04045 else (((v / 255) + 0.055) / 1.055) ** 2.4 for v in range(256))

# LA RÉGION D'UN AVEU = le rectangle de SA PLAGE DE TEXTE (pas de son porteur), élargi de MARGE_D_ENCRE
# pixels de chaque côté. MESURÉ LE 2026-12-05 : sur l'arbre d'aujourd'hui, aucune encre ne déborde ce
# rectangle — sans marge, les comptes sont IDENTIQUES au pixel et le contrôle passe. Pour la RÉGION, la
# marge ne peut donc changer ni un vert ni un rouge : elle ne fait que ranger dans la région, au lieu du
# contrôle, l'encre d'un glyphe qui déborderait de son avance (un « f », un italique, une autre
# rastérisation), qui ferait sinon REFUSER à tort.
# ELLE BORNE AUSSI LE CONTRÔLE DES LIGNES RENDUES (`encre_par_tranche`), ET LÀ ELLE COMPTE : sur l'arbre sain,
# l'anticrénelage pose de l'encre à moins d'un pixel hors de sa LIGNE, en largeur ; sans marge, ce contrôle
# refuse sur l'arbre sain. Rien ne l'épingle par le haut : doublée, la garde reste verte.
MARGE_D_ENCRE = 2

# LA BANDE DE CONTRÔLE D'UNE PAIRE DE RÉFÉRENCE : la capture rognée prend la région de l'aveu élargie de cette
# bande, et la bande doit être identique dans les deux captures de la paire — le pendant, pour la référence, du
# contrôle « hors des régions » de la paire réelle. Sa largeur ne décide d'aucun vert ni d'aucun rouge : elle
# donne au contrôle des pixels à lire (une capture rognée à la seule région n'aurait aucun « dehors »).
BANDE_DE_CONTROLE = 6

# LA LARGEUR D'UNE TRANCHE = LA MOITIÉ DE LA HAUTEUR DE SA LIGNE — dérivée de la ligne peinte, donc de la
# taille du texte, jamais une largeur en pixels. La moitié de la hauteur d'une ligne de texte est de l'ordre
# de la chasse d'UN caractère : un mot de deux lettres, plus large qu'une tranche dans la police que la console
# sert, recouvre donc, quel que soit son calage sur la grille, plus de la moitié d'au moins une tranche.
# ÉPINGLÉE PAR LE HAUT, mutations jouées le 2026-12-09 : portée à une hauteur de ligne entière, la nappe taillée
# (voir `FENETRE_DE_LA_NAPPE_TAILLEE`) passe VERTE (la garde refuse) ; portée à deux, le mot entier passe VERT
# aussi (2026-12-06). PAR LE BAS, RIEN NE LA CONTRAINT, et c'est mesuré : ramenée à 0,1 (des
# tranches de deux pixels), la garde reste VERTE — la référence étant mesurée dans le même document, une
# tranche saine garde toute sa masse quelle que soit sa largeur. Une fraction plus fine ne coûterait que du
# temps et des tranches de bord plus pâles ; aucun témoin ne la distingue de celle-ci, et c'est ce qui reste.
FRACTION_DE_LIGNE_PAR_TRANCHE = 0.5

# LA PART DE SA PROPRE MASSE QUE CHAQUE TRANCHE DOIT GARDER : la masse d'une tranche dans le rendu réel,
# rapportée à la masse de la MÊME tranche dans le rendu de RÉFÉRENCE (voir `REGLE_D_ISOLEMENT`), doit valoir au
# moins la moitié. Épinglée dans les deux sens par deux recouvrements injectés, et par des mutations
# (2026-12-09) : la NAPPE TAILLÉE (voir `FENETRE_DE_LA_NAPPE_TAILLEE`) laisse à la tranche taillée le haut de
# ses pixels de référence et, prévu sur la référence puis mesuré dans le rendu réel, de l'ordre de 0,35 de sa
# masse dans chaque cellule et sous chaque réglage de rendu des polices essayé — elle doit rougir, et la part ramenée à 0,2 la
# laisse VERTE (la garde refuse) ; la nappe à 0,3 sur tout l'aveu doit laisser VERT le signe, qui n'est
# soumis qu'aux tranches et au plancher et y garde 0,6 de sa masse sous le thème clair — la part portée à 0,7
# le fait rougir (la garde refuse). Le recouvrement opaque d'un mot entier, lui, n'épingle pas la part : le
# seuil de lisibilité le voit aussi (la part ramenée à 0,2 laissait la garde VERTE avant ce témoin).
PART_DE_TRANCHE = 0.5

# LA NAPPE TAILLÉE — LE RECOUVREMENT QUI ÉPINGLE LA PART PAR LE BAS, CONSTRUIT SUR L'ENCRE MESURÉE (voir
# `tailler_la_nappe`). Une nappe posée sur une fraction de la BOÎTE d'un mot ne retire une part donnée de
# l'encre que pour UNE police, UN rendu et UN mot : dans la police que la console sert, le milieu de la boîte
# tombe à mi-hauteur des capitales, la moitié basse de la boîte d'un mot en capitales ne porte que la moitié
# de son encre environ, et une rangée de pixels de plus ou de moins (un autre réglage du rendu des polices, un
# autre moteur) décide alors du verdict. La nappe
# est donc taillée sur la paire de RÉFÉRENCE de la cellule même, colonne par colonne, et sa prémisse est
# VÉRIFIÉE avant tout jugement : une prémisse non tenue fait refuser, en nommant la cause.
#   · `FENETRE_DE_LA_NAPPE_TAILLEE` : la largeur de la fenêtre taillée, en fraction de la hauteur de sa ligne,
#     et son origine, le bord gauche de la ligne — la tranche que la garde PROMET (de l'ordre d'un caractère).
#     Écrite À PART de `FRACTION_DE_LIGNE_PAR_TRANCHE`, et c'est ce qui épingle cette dernière par le haut :
#     des tranches plus larges ne coïncident plus avec la fenêtre, chacune la mêle à une fenêtre voisine encrée,
#     et le recouvrement s'y dilue sous la moitié ;
#   · `PERTE_VISEE_PAR_COLONNE` : la part de son encre de référence que la nappe vise à ôter à CHAQUE colonne de
#     pixels de la fenêtre, par le bas (la coupe entre deux rangées la plus proche) — les pixels du haut restent
#     ceux de la référence ; qu'il en reste un au seuil de lisibilité n'est qu'une préférence du choix de la
#     fenêtre, ni exigée ni vérifiée ;
#   · `GARDE_PREVUE` : la part de son encre que la fenêtre doit garder, PRÉVUE sur la référence — sous la
#     moitié, pour que la part exigée la voie, et au-dessus du quart, pour qu'une part ramenée au cinquième ne
#     la voie plus : c'est l'épinglage par le bas. La part MESURÉE dans le rendu réel n'est tenue qu'à
#     `ECART_ADMIS_A_LA_POSE` de la prévue, et peut donc passer d'autant sous le quart ou au-dessus de 0,45 ;
#   · `ENCRE_DES_VOISINES` : chacune des deux fenêtres voisines porte au moins cette part de l'encre de la
#     fenêtre taillée — une tranche deux fois plus large qui la contient perd alors moins de la moitié ;
#   · `ECART_ADMIS_A_LA_POSE` : la part de l'encre de la fenêtre dont le rendu réel peut s'écarter de la
#     prévision ; au-delà, la nappe n'est pas tombée où elle a été taillée, et la garde refuse.
# Chaque borne a son témoin sur des paires synthétiques, chacune épinglée des deux côtés, et l'écart admis
# aussi sur des plans fabriqués (`eprouver_la_nappe_taillee`) ; la prémisse a de plus son témoin dans le rendu
# réel (`TRUQUAGE_DE_LA_NAPPE`).
FENETRE_DE_LA_NAPPE_TAILLEE = 0.5
PERTE_VISEE_PAR_COLONNE = 0.65
GARDE_PREVUE = (0.25, 0.45)
ENCRE_DES_VOISINES = 0.6
ECART_ADMIS_A_LA_POSE = 0.02

# LE SEUIL DE LISIBILITÉ — LE RAPPORT DE CONTRASTE DE LA NORME POUR UN TEXTE COURANT (WCAG 2, niveau AA :
# 4,5:1), LU AU PIXEL ET TRANCHE PAR TRANCHE, POUR LES TROIS AVEUX DE TEXTE. Le pixel le plus net d'une tranche
# est le plus grand rapport entre un pixel composé et le fond réel sous lui. Deux exigences, et AUCUNE n'est
# « chaque tranche à 4,5:1 », parce que le rendu sain ne la tient pas — mesuré le 2026-12-06 (Chromium 156,
# huit cellules) : les tranches de bord, qui ne prennent qu'un liseré de glyphe, descendent jusqu'à 1,5:1 sur
# l'aveu de page ; sous le thème clair, quatorze tranches de la marque du compte sont sous 4,5:1.
#   1. TOUTE TRANCHE QUI, DANS LE RENDU DE RÉFÉRENCE, MONTRE UN PIXEL À `PORTE_DE_CONTRASTE` OU PLUS doit en
#      garder un à `SEUIL_DE_CONTRASTE` ou plus dans le rendu réel. La porte est le seuil augmenté d'un
#      neuvième (5:1) : le rendu sain, identique à sa référence, tient donc l'exigence avec au moins cette
#      marge, sur tout moteur où les deux rendus ne s'écartent pas de plus d'un dixième. C'est ce qui juge une
#      NAPPE LÉGÈRE : un voile qui fait passer le texte sous le seuil de la norme rougit, là où la masse (la
#      moitié) le laissait vert.
#   2. LA MÉDIANE, SUR SES TRANCHES, DU PIXEL LE PLUS NET DE LA RÉFÉRENCE doit atteindre le seuil : le texte
#      lui-même, rien par-dessus, est lisible sur la plupart de ses glyphes. C'est ce qui juge une encre PÂLIE
#      (une couleur, une opacité) qui garde plus de la moitié de sa masse : sans elle, une encre ramenée à 4:1
#      échapperait à la porte du 1 comme au plancher. Médianes saines mesurées le 2026-12-06 : de 6,67 à
#      6,82:1 sous le thème sombre, de 5,44 à 5,59:1 sous le clair — la marge la plus courte est de l'ordre d'un
#      cinquième, sur la marque du compte du thème clair.
# Le signe « au moins » n'y est PAS soumis : c'est un glyphe de police du système, dont le pixel le plus net
# sain vaut de l'ordre de 2,6:1 (sombre) et 3,3:1 (clair) — sous le seuil sur l'arbre d'aujourd'hui (voir l'en-tête).
SEUIL_DE_CONTRASTE = 4.5
PORTE_DE_CONTRASTE = SEUIL_DE_CONTRASTE * 10 / 9

# LES PLANCHERS — DÉRIVÉS DE LA MESURE SAINE, PUIS ÉPINGLÉS. Pour chaque aveu : la MOITIÉ de la plus
# petite masse d'encre mesurée sur l'arbre sain parmi les quatre cellules DE SON THÈME (Chromium 156,
# 2026-12-06), arrondie au-dessous : à l'unité pour les trois aveux de texte, au dixième pour le signe.
# La moitié, parce qu'un recouvrement qui efface plus de la moitié des glyphes —
# ou qui éteint plus de la moitié de leur contraste — laisse un aveu qui ne se lit plus, et qu'un rendu
# d'un autre moteur (polices rastérisées autrement) ne s'écarte pas d'un facteur deux. Un plancher est
# donc toujours positif : une masse NULLE est toujours rouge. La garde imprime à chaque passage la
# masse saine de chaque aveu et son rapport au plancher : une dérive se lit avant de mordre.
# CE QUI LES ÉPINGLE PAR LE BAS. Le plancher du SIGNE est son seul juge quand il pâlit (il n'est pas soumis
# au seuil, et sa référence pâlit avec lui) : le scénario « signe pâli » le tient à environ ×0,72 (sombre)
# et ×0,67 (clair) de sa valeur — planchers ramenés au dixième, la garde REFUSE (2026-12-06). Ceux des trois
# aveux de TEXTE sont le SEUL juge d'un aveu dont une part de l'encre disparaît AVEC sa référence — un aveu
# écrasé, ou masqué par un style qu'il porte lui-même : aucune tranche n'y est recouverte ni voilée, et le
# texte qui reste peut garder son contraste. Deux scénarios les tiennent : « aveux écrasés » (`scaleY`), où
# le plancher juge seul l'aveu de la matrice et l'aveu de page dans trois cellules sombres chacun, et
# « masque dur », où il juge seul les trois aveux de texte dans les huit cellules et les tient par le bas à
# environ ×0,58 (aveu de la matrice), ×0,68 (aveu de page) et ×0,70 (marque du compte) de leur valeur —
# planchers des aveux de texte ramenés au dixième, la garde REFUSE (2026-12-07).
PLANCHERS_D_ENCRE = {
    "dark": {"aveu": 4028, "signe": 6.8, "aveuPage": 3674, "compte": 1022},
    "light": {"aveu": 3616, "signe": 7.8, "aveuPage": 3302, "compte": 849},
}
# Le thème dont les planchers servent aux mesures FABRIQUÉES de `eprouver_les_juges` : celui du premier
# rendu, posé par `main()` une fois les thèmes dérivés.
THEME_DES_EPREUVES = None


def refuser(motif: str) -> None:
    """Code 2 — canal DISTINCT d'une propriété violée. Un instrument qui ne mesure pas
    ne rend pas vert : il se tait bruyamment."""
    sys.stdout.flush()  # sinon une ligne de sortie encore en tampon se colle au refus dans un journal commun
    print(f"::error::(2-refus) {motif}", file=sys.stderr)
    print("REFUS DE CONCLURE — cette garde n'a rien mesuré ; ce n'est PAS un vert.", file=sys.stderr)
    sys.exit(CODE_REFUS)


# =====================================================================================
# 1. LE MOTEUR — DÉRIVÉ, JAMAIS SUPPOSÉ
# =====================================================================================
def trouver_le_moteur() -> str:
    impose = os.environ.get(VARIABLE_DE_MOTEUR, "").strip()
    if impose:
        if not (os.path.isfile(impose) and os.access(impose, os.X_OK)):
            refuser(f"`{VARIABLE_DE_MOTEUR}={impose}` ne désigne aucun exécutable : "
                    "la garde ne se replie pas en silence sur un autre moteur.")
        return impose
    for nom in NOMS_DE_MOTEUR:
        chemin = shutil.which(nom)
        if chemin:
            return chemin
    refuser(
        "AUCUN MOTEUR DE RENDU SANS TÊTE sur le chemin. Cherchés : "
        + ", ".join(NOMS_DE_MOTEUR)
        + f" ; porte d'entrée `{VARIABLE_DE_MOTEUR}=<chemin>`. Cette propriété — un aveu "
        "PEINT là où il est lu — ne se mesure pas sans moteur, et un substitut statique "
        "serait un proxy (aveugle à tout masquage venu d'un ANCÊTRE). L'image de coureur "
        "`ubuntu-24.04` publiait Google Chrome installé par défaut le 2026-08-30 : si ce "
        "refus paraît en intégration continue, c'est l'image qui a changé."
    )
    raise AssertionError("inatteignable")


# =====================================================================================
# 2. LA DÉRIVATION — CE QUE `web/attack.js` DÉCLARE ÉMETTRE
#    Chaque jeton absent fait REFUSER : une garde qui peindrait une forme que le module
#    n'émet plus jugerait une fiction, et son vert serait faux.
# =====================================================================================
def deriver_du_module() -> dict:
    fichier = WEB / "attack.js"
    if not fichier.is_file():
        refuser(f"`{fichier.relative_to(RACINE)}` est introuvable : rien à dériver.")
    src = fichier.read_text(encoding="utf-8")

    def un(motif: str, quoi: str, dans: str = None) -> str:
        m = re.search(motif, dans if dans is not None else src)
        if not m:
            refuser(
                f"la dérivation ne retrouve plus {quoi} dans `web/attack.js` (motif "
                f"`{motif}`) : la forme émise a changé, et peindre l'ancienne jugerait "
                "une fiction."
            )
        return m.group(1)

    # Le corps de `loadAttackMatrix` — l'hôte et l'ordre s'y lisent, et nulle part ailleurs.
    # LA PARENTHÈSE OUVRANTE FAIT PARTIE DU MOTIF, ET C'EST UNE CORRECTION MESURÉE LE 2026-08-31,
    # ATTRAPÉE PAR UNE MUTATION ET NON PAR RELECTURE : sans elle, `find("function X")` retrouve
    # `function XRenomme` par simple PRÉFIXE. Un module qui perd la fonction en la renommant
    # laissait alors la garde VERTE sur une dérivation qui ne correspondait plus à rien
    # d'appelé — un vert là où l'instrument ne mesurait plus, exactement le défaut poursuivi ici.
    i = src.find("async function loadAttackMatrix(")
    if i < 0:
        refuser("`loadAttackMatrix` a disparu de `web/attack.js` : la garde ne sait plus "
                "quel arbre reproduire.")
    corps = src[i:]

    jetons = {
        "hote": un(r"const host = \$\('#([A-Za-z0-9_-]+)'\)", "l'hôte de la matrice", corps),
        "tag_aveu": un(r"const aveu = document\.createElement\('([a-z]+)'\)", "le tag de l'aveu", corps),
        "classe_aveu": un(r"aveu\.className = '([^']+)'", "la classe de l'aveu", corps),
        "classe_matrice": un(r"matrix\.className = '([^']+)'", "la classe de la matrice", corps),
        "classe_colonne": un(r"col\.className = '([^']+)'", "la classe d'une colonne"),
        "classe_entete": un(r"\bh\.className = '([^']+)'", "la classe d'en-tête de colonne"),
        "classe_sous_entete": un(r"sub\.className = '([^']+)'", "la classe de sous-en-tête"),
        "tag_cellule": un(r"const cell = document\.createElement\('([a-z]+)'\)", "le tag d'une cellule"),
        "classe_cellule": un(r"cell\.className = '([^']+)'", "la classe d'une cellule"),
        "classe_compte": un(r"cnt\.className = '([^']+)'", "la classe du compte d'une cellule"),
        "classe_tid": un(r"idEl\.className = '([^']+)'", "la classe de l'identifiant de technique"),
        "classe_nom": un(r"nameEl\.className = '([^']+)'", "la classe du nom de technique"),
        # LE SIGNE « AU MOINS » — la marque de sous-compte, lue là où elle est écrite.
        "signe": un(r"\(minorant \? '([^']+)' : ''\)", "le signe de sous-compte"),
    }

    # LES DEUX PHRASES DE L'AVEU — LA FRANÇAISE **ET** L'ANGLAISE, dérivées des DEUX branches de
    # `motDeLaMatriceIncomplete`. Leur LONGUEUR décide de la hauteur peinte, donc elles ne
    # s'inventent pas ; et l'anglaise est dérivée pour que la casser SEULE fasse REFUSER ici.
    j = src.find("function motDeLaMatriceIncomplete(")  # la parenthèse : voir plus haut, un préfixe suffisait
    if j < 0:
        refuser("`motDeLaMatriceIncomplete` a disparu : la phrase de l'aveu ne se dérive plus.")
    fonction = src[j: src.find("\n}", j) + 2]
    d_en = re.search(r"\n\s*\? ", fonction)
    d_fr = re.search(r"\n\s*: ", fonction)
    if not d_en or not d_fr or d_en.start() >= d_fr.start():
        refuser("les DEUX branches de langue de `motDeLaMatriceIncomplete` ne se distinguent plus "
                "(`? …` d'abord, `: …` ensuite) : les phrases ne se dérivent plus, et une phrase "
                "inventée aurait une AUTRE longueur donc une autre hauteur peinte.")
    branches = {"en": fonction[d_en.start():d_fr.start()], "fr": fonction[d_fr.start():]}
    jetons["phrases"] = {}
    for langue, texte in branches.items():
        morceaux = litteraux(texte)
        if len(morceaux) < 2:
            refuser(
                f"la branche {langue} de `motDeLaMatriceIncomplete` rend {len(morceaux)} "
                "littéral(aux), 2 attendus au moins : la phrase de l'aveu ne se dérive plus, "
                "et une phrase inventée aurait une AUTRE longueur donc une autre hauteur peinte."
            )
        jetons["phrases"][langue] = morceaux[0] + CAUSE_FABRIQUEE + "".join(morceaux[1:])

    # L'ORDRE DES DEUX NŒUDS, LU DANS LA SOURCE ET REJOUÉ TEL QUEL. Inverser la source fait
    # donc rougir la propriété 2 au lieu de passer inaperçu.
    p_aveu = corps.find("noeuds.push(aveu)")
    p_mat = corps.find("noeuds.push(matrix)")
    if p_aveu < 0 or p_mat < 0:
        refuser("l'assemblage `noeuds.push(aveu)` / `noeuds.push(matrix)` n'est plus "
                "reconnaissable dans `loadAttackMatrix` : l'ordre à rejouer ne se dérive plus.")
    jetons["aveu_avant_matrice"] = p_aveu < p_mat

    # LA TEINTE D'UNE CELLULE COUVERTE — le fond SOUS le signe « au moins », que la propriété 8
    # compare à son encre. Le module la pose en style EN LIGNE sur chaque cellule couverte (la
    # feuille n'en donne aucune) ; sans elle, le banc peignait le signe sur le fond PAR DÉFAUT d'un
    # bouton (rgb(239, 239, 239), mesuré le 2026-12-06) : une encre claire sur un gris clair, un
    # rapport de contraste d'au plus 1,21:1 qui n'existe dans aucune console. La fonction est
    # reprise TELLE QUELLE du module et appelée comme il l'appelle (poids = max(règles, alertes),
    # rapporté au plus fort de la matrice) : la première cellule, la plus dense, reçoit la teinte
    # la plus soutenue — celle où, dit le module lui-même, l'encre décroche le plus du fond.
    m_teinte = re.search(r"if \(covered\) cell\.style\.background = ([A-Za-z_$][\w$]*)\(", src)
    if not m_teinte:
        refuser("la pose de la teinte d'une cellule couverte (`if (covered) cell.style.background = "
                "…(`) n'est plus reconnaissable dans `web/attack.js` : le fond sous le signe ne se "
                "dérive plus, et un fond inventé ferait mesurer une autre encre.")
    k = src.find(f"function {m_teinte.group(1)}(")  # la parenthèse : voir plus haut
    fin_teinte = src.find("\n}", k)
    if k < 0 or fin_teinte < 0:
        refuser(f"`{m_teinte.group(1)}` est appelée pour teinter une cellule couverte mais n'est plus "
                "définie dans `web/attack.js` : le fond sous le signe ne se dérive plus.")
    jetons["teinte_couverte"] = {"nom": m_teinte.group(1), "source": src[k:fin_teinte + 2]}
    return jetons


# =====================================================================================
# 2 bis. `P11.21-l` — CE QUE `web/alerts.js` DÉCLARE ÉMETTRE POUR SES DEUX AVEUX JUMEAUX
#    MÊME RÈGLE, SANS EXCEPTION : chaque jeton absent fait REFUSER (code 2). Une garde qui
#    peindrait une forme que le module n'émet plus jugerait une fiction, et son vert serait
#    faux — c'est précisément le défaut que toute cette feuille de route poursuit.
# =====================================================================================
def deriver_des_alertes() -> dict:
    fichier = WEB / "alerts.js"
    if not fichier.is_file():
        refuser(f"`{fichier.relative_to(RACINE)}` est introuvable : rien à dériver.")
    src = fichier.read_text(encoding="utf-8")

    def un(motif: str, quoi: str, groupe: int = 1, dans: str = None) -> str:
        m = re.search(motif, dans if dans is not None else src)
        if not m:
            refuser(
                f"la dérivation ne retrouve plus {quoi} dans `web/alerts.js` (motif "
                f"`{motif}`) : la forme émise a changé, et peindre l'ancienne jugerait "
                "une fiction."
            )
        return m.group(groupe)

    def branches_de_langue(nom: str) -> dict:
        """Les littéraux des DEUX branches de `LANG === 'en' ? … : …`. Leur LONGUEUR décide de la
        largeur peinte, donc de ce qu'un rognage coupe : elles ne s'inventent pas. L'anglaise est
        dérivée exactement comme la française — un module qui casserait la SEULE branche anglaise
        fait donc REFUSER ici, au lieu de laisser un aveu que personne ne rend jamais."""
        # LA PARENTHÈSE OUVRANTE EST OBLIGATOIRE — voir `deriver_du_module` : sans elle, un
        # renommage de la fonction est retrouvé par PRÉFIXE et la garde verdit sur une fiction.
        i = src.find(f"function {nom}(")
        if i < 0:
            refuser(f"`{nom}` a disparu de `web/alerts.js` : les phrases ne se dérivent plus.")
        corps_f = src[i: src.find("\n}", i) + 2]
        reperes = {}
        for langue, colle, nue in (("en", "? quoi +", r"\n\s*\? '"), ("fr", ": quoi +", r"\n\s*: '")):
            k = corps_f.find(colle)
            if k < 0:
                m = re.search(nue, corps_f)
                k = m.start() if m else -1
            if k < 0:
                refuser(f"la branche {langue} de `{nom}` n'est plus reconnaissable : la phrase "
                        "ne se dérive plus, et une phrase inventée aurait une AUTRE longueur.")
            reperes[langue] = k
        if reperes["en"] >= reperes["fr"]:
            refuser(f"les deux branches de langue de `{nom}` ne s'ordonnent plus (l'anglaise doit "
                    "précéder la française) : le découpage des littéraux ne se dérive plus, et "
                    "prendre la mauvaise moitié peindrait une phrase dans l'autre langue.")
        return {"en": litteraux(corps_f[reperes["en"]:reperes["fr"]]),
                "fr": litteraux(corps_f[reperes["fr"]:])}

    # L'HÔTE DE LA LISTE — un SÉLECTEUR, pas un identifiant, et c'est ainsi que le module l'écrit.
    hote = un(r"const b = \$\('(#[a-z-]+ \.[a-z-]+)'\); if \(!b\) return;",
              "l'hôte de la liste plate (`$('#… .…')`)")
    section = hote.split()[0]

    # L'AVEU DE PAGE INCOMPLÈTE — son tag et sa classe, lus dans `bandeauDePageIncomplete`.
    tag_aveu = un(r"etat\.incomplet \? '<([a-z]+) class=\"([^\"]+)\">'",
                  "le tag du bandeau de page incomplète", 1)
    classe_aveu = un(r"etat\.incomplet \? '<([a-z]+) class=\"([^\"]+)\">'",
                     "la classe du bandeau de page incomplète", 2)

    # LE MOT « QUOI » EST CELUI DE L'APPELANT DE LA VUE PLATE — pas une invention : la phrase
    # commence par lui, donc il compte dans la largeur peinte. LES DEUX MOTS SONT LUS, un par
    # langue, et ils ne font pas la même largeur (`Alerts` contre `Alertes`).
    _mot = r"const aveu = bandeauDePageIncomplete\(LANG === 'en' \? '([^']*)' : '([^']*)', etat\)"
    mots = {"en": un(_mot, "le mot ANGLAIS que la vue plate passe au bandeau", 1),
            "fr": un(_mot, "le mot FRANÇAIS que la vue plate passe au bandeau", 2)}

    lits_page = branches_de_langue("motDeLaPageIncomplete")
    phrases_page = {}
    for langue in ("fr", "en"):
        if len(lits_page[langue]) < 2:
            refuser(f"la branche {langue} de `motDeLaPageIncomplete` rend "
                    f"{len(lits_page[langue])} littéral(aux), 2 attendus au moins : la phrase de "
                    "l'aveu ne se dérive plus.")
        phrases_page[langue] = (mots[langue] + lits_page[langue][0]
                                + CAUSE_FABRIQUEE + "".join(lits_page[langue][1:]))

    lits_compte = branches_de_langue("motDuCompteIncomplet")
    phrases_compte = {}
    for langue in ("fr", "en"):
        if len(lits_compte[langue]) < 1:
            refuser(f"la branche {langue} de `motDuCompteIncomplet` ne rend aucun littéral : la "
                    "marque du compte ne se dérive plus, et c'est ELLE que le rognage coupe.")
        phrases_compte[langue] = lits_compte[langue][0]

    # LA BARRE, L'EN-TÊTE DU COMPTE, ET LE BLOC D'ACTIONS — lus dans `alertActionBarHtml`.
    classe_barre = un(r"return `<div class=\"([^\"]+)\" role=\"toolbar\"", "la classe de la barre")
    classe_tete = un(r"<div class=\"([^\"]+)\"><span>\$\{esc\(loaded\.countLabel",
                     "la classe de l'en-tête qui porte le compte")
    classe_actions = un(r"<span class=\"([^\"]+)\">\$\{ack\}", "la classe du bloc d'actions")

    # L'ÉTIQUETTE DU COMPTE — sa TÊTE (le nombre et ce qui le suit) et la preuve que la marque
    # d'incomplétude en est la QUEUE. `${etat.incomplet ? motDuCompteIncomplet() : ''}` doit être
    # la DERNIÈRE interpolation avant l'accent grave fermant : c'est cela, « collé au nombre ».
    apres_compte = un(r"countLabel: `\$\{count\}([^$]*)\$\{portee\}", "la tête de l'étiquette du compte")
    if not re.search(r"\$\{etat\.incomplet \? motDuCompteIncomplet\(\) : ''\}`", src):
        refuser("la marque d'incomplétude n'est plus la DERNIÈRE chose de `countLabel` : ce banc "
                "peindrait une queue là où le module en met une autre, et jugerait une fiction.")
    portee_a = un(r"\(m\.scopeAll \? '[^']*' : '([^']*)'\) \+ \(m\.uncased \? '([^']*)'",
                  "la portée en mots (statuts)", 1)
    portee_b = un(r"\(m\.scopeAll \? '[^']*' : '([^']*)'\) \+ \(m\.uncased \? '([^']*)'",
                  "la portée en mots (filtre d'affichage)", 2)

    # LA LIGNE DE DONNÉES — le repère des propriétés 5 et 7.
    classe_ligne = un(r"<div class=\"([a-z]+) (sev-)\$\{a\.severity\}\">", "la classe d'une ligne", 1)
    prefixe_sev = un(r"<div class=\"([a-z]+) (sev-)\$\{a\.severity\}\">", "le préfixe de sévérité", 2)
    classe_sev = un(r"<span class=\"(sev)\">\$\{sev\(a\.severity\)\}</span>", "la pastille de sévérité")
    classe_titre = un(r"<span class=\"(title)\"><span class=\"alertdrill\"", "la classe du titre d'une ligne")
    classe_act = un(r"<span class=\"(alertact)\">\$\{cas\}", "la classe des actions d'une ligne")

    # L'ORDRE, LU DANS LA SOURCE ET REJOUÉ TEL QUEL — jamais SUPPOSÉ. Les deux sens sont
    # reconnus : une source INVERSÉE est rejouée inversée, et fait donc rougir la propriété 5
    # ou la 7 au lieu de faire refuser. Une source qu'aucun des deux sens ne décrit, elle,
    # fait REFUSER : l'ordre ne se dérive plus, et le supposer serait juger une fiction.
    if re.search(r"const bar = aveu \+ alertActionBarHtml\(", src):
        aveu_avant_barre = True
    elif re.search(r"const bar = alertActionBarHtml\([^;]*\) \+ aveu", src):
        aveu_avant_barre = False
    else:
        refuser("l'assemblage `const bar = aveu + alertActionBarHtml(…)` n'est plus "
                "reconnaissable dans `dessinerLaListePlate`, dans AUCUN des deux sens : le rang "
                "de l'aveu de page incomplète ne se dérive plus.")
    if re.search(r"b\.innerHTML = bar \+ affichees\.map\(", src):
        barre_avant_lignes = True
    elif re.search(r"b\.innerHTML = affichees\.map\([^;]*\) \+ bar", src):
        barre_avant_lignes = False
    else:
        refuser("l'assemblage `b.innerHTML = bar + affichees.map(…)` n'est plus reconnaissable "
                "dans `dessinerLaListePlate`, dans AUCUN des deux sens : le rang des deux aveux "
                "par rapport aux LIGNES qu'ils commentent ne se dérive plus.")

    return {
        "hote": hote, "section": section,
        "tag_aveu": tag_aveu, "classe_aveu": classe_aveu, "phrases_page": phrases_page,
        "phrases_compte": phrases_compte,
        "classe_barre": classe_barre, "classe_tete": classe_tete, "classe_actions": classe_actions,
        # Le NOMBRE est fabriqué ; la FORME qui l'entoure est dérivée. C'est la forme qui décide
        # de la largeur peinte, donc de ce qu'un rognage de fin de ligne emporte.
        "compte": "49" + apres_compte + portee_a + portee_b,
        "classe_ligne": classe_ligne, "prefixe_sev": prefixe_sev,
        "classe_sev": classe_sev, "classe_titre": classe_titre, "classe_act": classe_act,
        "aveu_avant_barre": aveu_avant_barre, "barre_avant_lignes": barre_avant_lignes,
    }


# =====================================================================================
# 2 ter. `P11.21-k` — LES THÈMES QUE LA CONSOLE SERT, ET LE GESTE QUI LES POSE
#    LUS LÀ OÙ LA CONSOLE BASCULE, JAMAIS SUPPOSÉS. `initTheme` (`web/app.js`) écrit, dans son bouton :
#        const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
#        document.documentElement.dataset.theme = t;
#    — les DEUX valeurs servies et l'attribut qui les porte —, et pose la même propriété au chargement
#    depuis le stockage du site. `web/index.html` écrit le thème du premier rendu sur `<html>`. MESURÉ LE
#    2026-12-06 : aucune requête de média `prefers-color-scheme` dans `web/*.css` ni `web/*.js`, aucune
#    autre bascule ; la feuille peint le thème clair par `html[data-theme="light"]{…}` (des variables), le
#    sombre par `:root`. Chaque jeton absent fait REFUSER : un thème servi que la garde ne jouerait pas
#    serait jugé sur rien, et un thème qu'elle inventerait jugerait une fiction.
# =====================================================================================
def deriver_les_themes() -> dict:
    app, index = WEB / "app.js", WEB / "index.html"
    for f in (app, index):
        if not f.is_file():
            refuser(f"`{f.relative_to(RACINE)}` est introuvable : les thèmes servis ne se dérivent plus.")
    src = app.read_text(encoding="utf-8")
    m = re.search(r"const t = document\.documentElement\.dataset\.([A-Za-z]+) === '([\w-]+)' "
                  r"\? '([\w-]+)' : '([\w-]+)';\s*\n\s*document\.documentElement\.dataset\.\1 = t;", src)
    if not m:
        refuser("la bascule de thème de `web/app.js` (`const t = document.documentElement.dataset.… === '…' "
                "? '…' : '…'; document.documentElement.dataset.… = t;`) n'est plus reconnaissable : les "
                "thèmes que la console sert ne se dérivent plus, et en jouer d'inventés jugerait une fiction.")
    cle, teste, autre, defaut_bascule = m.group(1), m.group(2), m.group(3), m.group(4)
    if teste != defaut_bascule or autre == teste:
        refuser(f"la bascule de thème de `web/app.js` ne va plus d'un thème à l'autre (`=== '{teste}' ? "
                f"'{autre}' : '{defaut_bascule}'`) : les deux thèmes servis ne se dérivent plus.")
    if not re.search(rf"document\.documentElement\.dataset\.{cle} = saved;", src):
        refuser(f"le chargement de `web/app.js` ne pose plus `document.documentElement.dataset.{cle}` depuis "
                "le stockage du site : le geste que ce banc rejoue n'est plus celui du premier rendu.")
    attribut = "data-" + re.sub(r"([A-Z])", lambda x: "-" + x.group(1).lower(), cle)
    mi = re.search(rf"<html\b[^>]*\b{attribut}=\"([\w-]+)\"", index.read_text(encoding="utf-8"))
    if not mi or mi.group(1) not in (teste, autre):
        refuser(f"`web/index.html` ne pose plus `{attribut}` sur `<html>` avec l'un des deux thèmes servis "
                f"({teste}, {autre}) : le thème du premier rendu ne se dérive plus.")
    premier = mi.group(1)
    second = autre if premier == teste else teste
    return {"cle": cle, "attribut": attribut, "themes": (premier, second), "defaut": premier}


# =====================================================================================
# 3. LA PAGE FABRIQUÉE — la VRAIE `index.html`, la VRAIE `style.css`, un balisage DÉRIVÉ
# =====================================================================================
def batir_le_document(j: dict, ja: dict, langue: str, cellule: str, theme: str, jt: dict) -> str:
    gabarit = (WEB / "index.html").read_text(encoding="utf-8")
    if "</head>" not in gabarit or "</body>" not in gabarit:
        refuser("`web/index.html` n'a plus de `</head>` ou de `</body>` : la page fabriquée "
                "ne peut pas être assemblée sans deviner.")

    # Les scripts partent TOUS : aucun module ne peut se lier sans démon, et le script
    # inline de repli (6 s) révélerait une bannière d'échec qui n'a rien à faire ici.
    sans_scripts, retires = re.subn(r"<script\b[^>]*>.*?</script>", "", gabarit, flags=re.S)
    if retires == 0:
        refuser("aucun `<script>` retiré de `web/index.html` : la page a changé de forme, "
                "et la laisser s'exécuter ferait juger autre chose que ce qui est peint ici.")

    # La feuille de MUTATION est chargée en DERNIER : elle gagne les égalités de cascade
    # sans `!important`, exactement comme une règle ajoutée à la fin de `style.css`.
    # La règle `::highlight(…)` qui la suit est INERTE tant qu'aucune plage n'est inscrite sous ce
    # nom : elle ne sert qu'à la seconde capture de la propriété 8 (voir `REGLE_SANS_ENCRE`), et elle
    # est présente dans les DEUX captures, donc la feuille ne change pas entre elles.
    # La feuille d'ISOLEMENT, VIDE, vient en tout dernier : elle ne porte une règle que pendant les deux
    # captures de RÉFÉRENCE de la propriété 8 (voir `REGLE_D_ISOLEMENT`), et reste vide le reste du temps.
    tete = sans_scripts.replace(
        "</head>", '<link rel="stylesheet" href="/__mutation__.css">\n'
        f'<style id="{NOM_DU_SURLIGNAGE}">{REGLE_SANS_ENCRE}</style>\n'
        f'<style id="{ID_D_ISOLEMENT}"></style>\n</head>', 1
    )

    donnees = {
        "cellule": cellule, "langue": langue,
        # LE THÈME, POSÉ PAR LE GESTE DE LA CONSOLE (`initTheme`) : `document.documentElement.dataset.<clé>`.
        "theme": theme, "cleTheme": jt["cle"],
        "isole": ATTRIBUT_ISOLE, "idIsolement": ID_D_ISOLEMENT, "idPoint": ID_DU_POINT, "regleIsolement": REGLE_D_ISOLEMENT,
        "prefixeMot": PREFIXE_DU_MOT, "prefixeTaille": PREFIXE_DE_LA_NAPPE_TAILLEE,
        "hote": j["hote"],
        "tagAveu": j["tag_aveu"], "classeAveu": j["classe_aveu"], "phrase": j["phrases"][langue],
        "classeMatrice": j["classe_matrice"], "classeColonne": j["classe_colonne"],
        "classeEntete": j["classe_entete"], "classeSousEntete": j["classe_sous_entete"],
        "tagCellule": j["tag_cellule"], "classeCellule": j["classe_cellule"],
        "classeCompte": j["classe_compte"], "classeTid": j["classe_tid"],
        "classeNom": j["classe_nom"], "signe": j["signe"],
        "aveuAvantMatrice": j["aveu_avant_matrice"],
        "idVerdict": ID_VERDICT,
        "surlignage": NOM_DU_SURLIGNAGE,
        "sondeEncre": SONDE_D_ENCRE,
        # `P11.21-l` — LA VUE DES ALERTES, DÉRIVÉE DE `web/alerts.js`. Peinte dans le MÊME rendu
        # que la matrice : les deux hôtes existent dans la vraie `index.html`, chacun avec sa
        # propre lignée d'ancêtres, et les propriétés jugées sont toutes RELATIVES — un bord
        # contre un autre bord — donc le décalage vertical que cela produit ne les change pas.
        # Le prix évité est un rendu de plus par mutation, soit la moitié du coût de la garde.
        "al": {
            "hote": ja["hote"], "section": ja["section"],
            "tagAveu": ja["tag_aveu"], "classeAveu": ja["classe_aveu"],
            "phrasePage": ja["phrases_page"][langue],
            "phraseCompte": ja["phrases_compte"][langue],
            "classeBarre": ja["classe_barre"], "classeTete": ja["classe_tete"],
            "classeActions": ja["classe_actions"], "compte": ja["compte"],
            "classeLigne": ja["classe_ligne"], "prefixeSev": ja["prefixe_sev"],
            "classeSev": ja["classe_sev"], "classeTitre": ja["classe_titre"],
            "classeAct": ja["classe_act"],
            "aveuAvantBarre": ja["aveu_avant_barre"],
            "barreAvantLignes": ja["barre_avant_lignes"],
        },
    }

    script = """
<script>
(async function () {
  const D = __DONNEES__;
  const sortir = (o) => {
    const pre = document.createElement('pre');
    pre.id = D.idVerdict;
    pre.textContent = JSON.stringify(o);
    document.body.appendChild(pre);
    // CHAQUE CELLULE ANNONCE SON VERDICT À LA COQUILLE. Le document reste jugeable SEUL (il écrit
    // son `<pre>` de toute façon) : l'annonce s'ajoute, elle ne déplace rien.
    try {
      if (window.parent !== window) {
        window.parent.postMessage({ cellule: D.cellule, verdict: o }, location.origin);
      }
    } catch (e) {}
  };
  try {
    // — LA SURFACE EST RÉVÉLÉE COMME `showView` LA RÉVÈLE, pas autrement : `app-ready` sur
    //   la racine (sans quoi la règle INLINE `html:not(.app-ready) main{visibility:hidden}`
    //   masque TOUT depuis un ancêtre), puis `hidden = false` sur la seule section visée.
    document.documentElement.classList.add('app-ready');
    // — LE THÈME DE LA CELLULE, PAR LE GESTE MÊME DE LA CONSOLE (`initTheme`, `web/app.js`) : la propriété
    //   `dataset` de la racine, au chargement comme à la bascule. Posé AVANT tout balisage et toute mesure.
    document.documentElement.dataset[D.cleTheme] = D.theme;
    const hote = document.getElementById(D.hote);
    if (!hote) return sortir({ refus: 'hote-absent', hote: D.hote });
    for (let n = hote; n && n !== document.body; n = n.parentNode) {
      if (n.nodeType === 1 && n.hidden) n.hidden = false;
    }

    // — LE BALISAGE DÉRIVÉ. Données FABRIQUÉES : aucune lecture du dépôt, aucun démon.
    const aveu = document.createElement(D.tagAveu);
    aveu.className = D.classeAveu;
    aveu.textContent = D.phrase;

    const matrice = document.createElement('div');
    matrice.className = D.classeMatrice;
    const TACTIQUES = [
      { nom: 'Initial Access', techniques: [
          { tid: 'T1190', nom: 'Exploit Public-Facing Application', r: 12, a: 4821 },
          { tid: 'T1078', nom: 'Valid Accounts', r: 3, a: 97 } ] },
      { nom: 'Credential Access', techniques: [
          { tid: 'T1110.003', nom: 'Brute Force: Password Spraying', r: 7, a: 128 } ] },
      { nom: 'Persistence', techniques: [
          { tid: 'T1053.005', nom: 'Scheduled Task/Job: Scheduled Task', r: 2, a: 6 } ] },
    ];
    // LA TEINTE D'UNE CELLULE COUVERTE, reprise de `web/attack.js` (voir `deriver_du_module`) et
    // appelée comme le module l'appelle : poids = max(règles, alertes), rapporté au plus fort.
    __TEINTE_COUVERTE__
    const poidsMax = Math.max(...TACTIQUES.flatMap((tac) => tac.techniques.map((t) => Math.max(t.r, t.a))));
    for (const tac of TACTIQUES) {
      const col = document.createElement('div'); col.className = D.classeColonne;
      const h = document.createElement('div'); h.className = D.classeEntete;
      h.textContent = tac.nom;
      const sub = document.createElement('span'); sub.className = D.classeSousEntete;
      sub.textContent = tac.techniques.length + ' / ' + tac.techniques.length + ' couverte(s)';
      h.appendChild(sub); col.appendChild(h);
      for (const t of tac.techniques) {
        const cell = document.createElement(D.tagCellule);
        cell.type = 'button';
        cell.className = D.classeCellule;
        cell.style.background = __NOM_TEINTE__(Math.max(t.r, t.a), poidsMax);
        const cnt = document.createElement('span'); cnt.className = D.classeCompte;
        // LE SIGNE EST DANS CE NŒUD, ET SEULEMENT DANS CELUI-CI.
        cnt.textContent = t.r + 'r/' + D.signe + t.a + 'a';
        const idEl = document.createElement('span'); idEl.className = D.classeTid;
        idEl.textContent = t.tid;
        const nameEl = document.createElement('span'); nameEl.className = D.classeNom;
        nameEl.textContent = t.nom;
        cell.append(cnt, idEl, nameEl);
        col.appendChild(cell);
      }
      matrice.appendChild(col);
    }
    const noeuds = D.aveuAvantMatrice ? [aveu, matrice] : [matrice, aveu];
    hote.replaceChildren.apply(hote, noeuds);

    // ================================================================================
    // `P11.21-l` — LA VUE DES ALERTES ET SES DEUX AVEUX JUMEAUX, DÉRIVÉS DE `alerts.js`.
    // ================================================================================
    const A = D.al;
    const corpsAlertes = document.querySelector(A.hote);
    if (!corpsAlertes) return sortir({ refus: 'hote-alertes-absent', hote: A.hote });
    for (let n = corpsAlertes; n && n !== document.body; n = n.parentNode) {
      if (n.nodeType === 1 && n.hidden) n.hidden = false;
    }

    // PREMIER AVEU : la page incomplète, un bandeau posé en tête du corps.
    const aveuPage = document.createElement(A.tagAveu);
    aveuPage.className = A.classeAveu;
    aveuPage.textContent = A.phrasePage;

    // La barre d'outils — elle n'est pas jugée, elle est peinte parce qu'elle SÉPARE l'aveu
    // du compte : la retirer rapprocherait les deux bords que la propriété 5 compare.
    const barre = document.createElement('div');
    barre.className = A.classeBarre;
    barre.setAttribute('role', 'toolbar');
    const motBarre = document.createElement('span');
    motBarre.className = 'muted';
    motBarre.textContent = 'Tri · Portée · Affiche';
    barre.appendChild(motBarre);

    // SECOND AVEU : la marque du compte incomplet, COLLÉE au nombre dans le MÊME nœud de
    // texte — c'est ce que `countLabel` compose, et c'est exactement ce qu'un rognage de fin
    // de ligne coupe en laissant le nombre parfaitement lisible.
    const tete = document.createElement('div');
    tete.className = A.classeTete;
    const etiquette = document.createElement('span');
    etiquette.textContent = A.compte + A.phraseCompte;
    const actions = document.createElement('span');
    actions.className = A.classeActions;
    const boutonAck = document.createElement('button');
    boutonAck.type = 'button';
    boutonAck.className = 'btn btn-sm';
    boutonAck.textContent = 'Tout acquitter';
    actions.appendChild(boutonAck);
    tete.append(etiquette, actions);

    // LES LIGNES DE DONNÉES — le repère des propriétés 5 et 7. Données FABRIQUÉES.
    const LIGNES = [
      { sev: '1', mot: 'CRIT', titre: 'Pulvérisation de mots de passe FABRIQUÉE par ce banc', ts: '2026-08-31 04:11:07' },
      { sev: '2', mot: 'HAUT', titre: 'Exploitation d\\u2019une application exposée (banc)', ts: '2026-08-31 03:58:42' },
      { sev: '3', mot: 'MOY', titre: 'Tâche planifiée créée (banc)', ts: '2026-08-31 03:40:19' },
    ];
    const lignes = LIGNES.map((l) => {
      const row = document.createElement('div');
      row.className = A.classeLigne + ' ' + A.prefixeSev + l.sev;
      const s = document.createElement('span'); s.className = A.classeSev; s.textContent = l.mot;
      const t = document.createElement('span'); t.className = A.classeTitre; t.textContent = l.titre;
      const h = document.createElement('time'); h.textContent = l.ts;
      const ac = document.createElement('span'); ac.className = A.classeAct;
      const b2 = document.createElement('button'); b2.type = 'button'; b2.textContent = 'Acquitter';
      ac.appendChild(b2);
      row.append(s, t, h, ac);
      return row;
    });

    // L'ORDRE EST CELUI QUI A ÉTÉ LU DANS LA SOURCE, rejoué tel quel dans les deux sens.
    const bloc = A.aveuAvantBarre ? [aveuPage, barre, tete] : [barre, tete, aveuPage];
    const suite = A.barreAvantLignes ? bloc.concat(lignes) : lignes.concat(bloc);
    corpsAlertes.replaceChildren.apply(corpsAlertes, suite);

    // — LES POLICES DÉCIDENT DES MÉTRIQUES : mesurer avant leur chargement mesurerait une
    //   AUTRE page (le repli n'a pas les mêmes chasses, et la propriété 3 se joue au pixel).
    //   MESURÉ le 2026-08-30, et c'est la raison pour laquelle il n'y a AUCUNE attente de
    //   trame ici : sous `--dump-dom`, le moteur ne produit pas de trame et un
    //   `requestAnimationFrame` n'est JAMAIS rappelé — un banc qui l'attendrait n'écrirait
    //   jamais son verdict. `document.fonts.ready`, lui, se résout. Et la géométrie n'a pas
    //   besoin de trame : `getBoundingClientRect` force la mise en page SYNCHRONE, ce qu'un
    //   témoin fabriqué a vérifié (boîte de 40px sur un texte de 224px -> 224 > 40).
    if (document.fonts && document.fonts.ready) { try { await document.fonts.ready; } catch (e) {} }

    // ---- LES OUTILS DE MESURE. Aucune propriété n'est LUE d'une feuille : tout est
    //      demandé au moteur, sur l'élément ET sur ses ancêtres.
    const nommer = (n) => n.tagName.toLowerCase()
      + (n.id ? '#' + n.id : '')
      + (n.className && typeof n.className === 'string' ? '.' + n.className.trim().split(/\\s+/).join('.') : '');
    const masquePar = (el) => {
      for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
        const cs = getComputedStyle(n);
        if (cs.display === 'none') return 'display:none sur ' + nommer(n);
        if (cs.visibility === 'hidden' || cs.visibility === 'collapse') return 'visibility:' + cs.visibility + ' sur ' + nommer(n);
        const o = parseFloat(cs.opacity);
        if (!isNaN(o) && o < 0.05) return 'opacity:' + cs.opacity + ' sur ' + nommer(n);
        if (cs.contentVisibility === 'hidden') return 'content-visibility:hidden sur ' + nommer(n);
      }
      return null;
    };
    // L'ENCRE, ET NON LA SEULE OPACITÉ. `opacity:0` est vu plus haut ; `color:transparent` ne
    // l'est PAS — le nœud reste opaque, de rectangle plein, et ne peint AUCUN glyphe. La sonde
    // lit la couleur calculée du texte et le premier fond NON transparent de la lignée : encre
    // sans alpha, ou encre IDENTIQUE à son fond, = rien de peint. Ce n'est PAS un critère de
    // contraste (aucun rapport WCAG n'est imposé ici) : c'est le cas dégénéré, et lui seul.
    const alpha = (c) => { const m = /rgba?\\(([^)]+)\\)/.exec(c || ''); if (!m) return 1;
      const v = m[1].split(',').map((x) => parseFloat(x)); return v.length > 3 ? v[3] : 1; };
    const fondDe = (el) => {
      for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
        const b = getComputedStyle(n).backgroundColor;
        if (b && alpha(b) > 0.05) return b;
      }
      return 'rgb(255, 255, 255)';
    };
    const encreInvisible = (el) => {
      const c = getComputedStyle(el).color, f = fondDe(el);
      if (alpha(c) < 0.05) return 'encre transparente (' + c + ') : le nœud est opaque et ne peint aucun glyphe';
      if (c === f) return 'encre IDENTIQUE au fond (' + c + ') : la phrase est peinte, et illisible';
      return null;
    };
    // UN ROGNAGE PAR UNE FORME — ET POURQUOI CETTE SONDE NOMME AU LIEU DE JUGER. MESURÉ LE
    // 2026-08-31 : sous `clip-path: inset(100%)`, `getBoundingClientRect` rend EXACTEMENT la même
    // boîte qu'avant (853,03 x 46,5 des deux côtés), et ni `display`, ni `visibility`, ni
    // `opacity`, ni l'encre ne bougent. AUCUNE géométrie du document ne reflète donc un rognage
    // par une forme. Le juger demanderait de rejouer une géométrie ARBITRAIRE (`polygon()`,
    // `path()`, `circle()`, `url(#…)`) — c'est-à-dire la GRAMMAIRE que la préface de ce fichier
    // refuse, et qu'une forme un peu exotique défait. Ce que fait donc cette sonde : elle NOMME le
    // nœud qui rogne par une forme, et la garde REFUSE DE CONCLURE (code 2) au lieu de verdir sur
    // une marque peut-être invisible. La feuille RÉELLE n'en porte aucun sur ces lignées (mesuré
    // le 2026-08-31 : `clip-path` absent de `web/style.css`, et le seul `clip:rect(0 0 0 0)` est
    // sur `.sronly`), donc ce refus n'est pas un bruit permanent — c'est le canal du jour où l'un
    // apparaîtrait au-dessus d'un aveu.
    const rognageParForme = (el) => {
      for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
        const cs = getComputedStyle(n);
        if (cs.clipPath && cs.clipPath !== 'none') return 'clip-path:' + cs.clipPath + ' sur ' + nommer(n);
        if (cs.clip && cs.clip !== 'auto') return 'clip:' + cs.clip + ' sur ' + nommer(n);
      }
      return null;
    };
    const boite = (el) => { const r = el.getBoundingClientRect();
      return { g: r.left, d: r.right, h: r.top, b: r.bottom, l: r.width, ht: r.height }; };
    // Rectangle PEINT du signe lui-même, pas de son porteur : un `Range` sur le seul
    // caractère. Sans cela, un signe rogné dans une boîte large passerait.
    const boiteDuSigne = (porteur, signe) => {
      const t = porteur.firstChild;
      if (!t || t.nodeType !== 3) return null;
      const i = t.data.indexOf(signe);
      if (i < 0) return null;
      const rg = document.createRange();
      rg.setStart(t, i); rg.setEnd(t, i + signe.length);
      const r = rg.getBoundingClientRect();
      return { g: r.left, d: r.right, h: r.top, b: r.bottom, l: r.width, ht: r.height };
    };
    // Le premier nœud qui ROGNE et qui coupe la boîte donnée. `clientTop/Left/Width/Height`
    // = la boîte de rembourrage, qui est exactement ce que `overflow` rogne.
    // LA MARCHE PART DU PORTEUR LUI-MÊME, PAS DE SON PARENT, et c'est une correction
    // MESURÉE : partant du parent, la mutation « marque coupée par son propre débordement »
    // — la formulation même de la clé — passait au VERT, parce que le rognage se produit sur
    // `.attack-cnt` en personne. L'instrument était aveugle au défaut qu'il nomme.
    const rogneur = (el, bt) => {
      for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
        const cs = getComputedStyle(n);
        const rx = cs.overflowX, ry = cs.overflowY;
        if (rx === 'visible' && ry === 'visible') continue;
        const rr = n.getBoundingClientRect();
        const cg = rr.left + n.clientLeft, ch = rr.top + n.clientTop;
        const cd = cg + n.clientWidth, cb = ch + n.clientHeight;
        const deborde = (rx !== 'visible' && (bt.g < cg - 0.5 || bt.d > cd + 0.5))
                     || (ry !== 'visible' && (bt.h < ch - 0.5 || bt.b > cb + 0.5));
        if (deborde) return { par: nommer(n), overflow: rx + '/' + ry,
          clip: { g: cg, d: cd, h: ch, b: cb }, coupe: bt };
      }
      return null;
    };

    const porteur = matrice.querySelector('.' + D.classeCompte.trim().split(/\\s+/).join('.'));
    const premiereCellule = matrice.querySelector(D.tagCellule + '.' + D.classeCellule.trim().split(/\\s+/).join('.'));

    // ---- PROPRIÉTÉ 8 — LES PLAGES DE TEXTE DES QUATRE AVEUX, pour la mesure PAR PIXELS. Rien n'est
    //      mesuré ici : la page expose trois gestes que le pilote du moteur appelle entre deux
    //      captures d'écran. `sansEncre` inscrit les plages sous un surlignage dont la seule règle est
    //      une encre TRANSPARENTE : un surlignage ne peut changer NI la géométrie NI la cascade d'un
    //      autre nœud, donc la seconde capture ne diffère de la première QUE par les glyphes de ces
    //      plages — ce que le pilote VÉRIFIE (hors des régions, les deux captures doivent être
    //      identiques au pixel) au lieu de le supposer. Sous `--dump-dom` ces gestes ne sont jamais
    //      appelés, et une trame n'y arrive jamais : ils n'existent que pour le pilote.
    const plageDuTexte = (el) => { const r = document.createRange(); r.selectNodeContents(el); return r; };
    const plageDeSousChaine = (el, sous, depuis) => {
      const t = el && el.firstChild;
      if (!t || t.nodeType !== 3) return null;
      const i = depuis === undefined ? t.data.indexOf(sous) : depuis;
      if (i < 0 || t.data.substr(i, sous.length) !== sous) return null;
      const r = document.createRange(); r.setStart(t, i); r.setEnd(t, i + sous.length); return r;
    };
    const plages = {
      aveu: plageDuTexte(aveu),
      signe: porteur ? plageDeSousChaine(porteur, D.signe) : null,
      aveuPage: plageDuTexte(aveuPage),
      compte: plageDeSousChaine(etiquette, A.phraseCompte, A.compte.length),
    };
    const porteurDe = (r) => (r.startContainer.nodeType === 1 ? r.startContainer : r.startContainer.parentElement);
    // LES LIGNES PEINTES D'UNE PLAGE — un rectangle par fragment de ligne, que la propriété 8 découpe en
    // tranches verticales. Ce sont des rectangles de MISE EN PAGE : aucun nœud peint par-dessus ne les change.
    const lignesDe = (r) => Array.from(r.getClientRects())
      .filter((b) => b.width > 0.5 && b.height > 0.5).map((b) => [b.left, b.top, b.right, b.bottom]);
    // LE MOT LE PLUS COURT (deux lettres au moins) DE LA PREMIÈRE LIGNE D'UN AVEU DE TEXTE, en décalage de
    // son porteur — le sujet du recouvrement « un seul mot » (voir `mutations_de_recouvrement`). Posé en
    // propriétés personnalisées sur la racine, que RIEN ne lit hors de ce scénario : inertes partout ailleurs.
    const poserLeMotLePlusCourt = (nom) => {
      const r = plages[nom];
      if (!r) return false;
      const t = r.startContainer.nodeType === 3 ? r.startContainer : r.startContainer.firstChild;
      if (!t || t.nodeType !== 3) return false;
      const debut = r.startContainer.nodeType === 3 ? r.startOffset : 0;
      const fin = r.endContainer.nodeType === 3 ? r.endOffset : t.data.length;
      const lignes = lignesDe(r);
      if (!lignes.length) return false;
      const porteur = porteurDe(r).getBoundingClientRect();
      let meilleur = null;
      const motif = /[\\p{L}\\p{N}]{2,}/gu;
      const texte = t.data.slice(debut, fin);
      for (let m = motif.exec(texte); m; m = motif.exec(texte)) {
        const rm = document.createRange();
        rm.setStart(t, debut + m.index); rm.setEnd(t, debut + m.index + m[0].length);
        const fr = rm.getClientRects();
        if (fr.length !== 1 || Math.abs(fr[0].top - lignes[0][1]) > 0.5) continue;
        if (!meilleur || fr[0].width < meilleur.width) meilleur = fr[0];
      }
      if (!meilleur) return false;
      const s = document.documentElement.style, p = D.prefixeMot + nom;
      s.setProperty(p + '-x', (meilleur.left - porteur.left) + 'px');
      s.setProperty(p + '-y', (meilleur.top - porteur.top) + 'px');
      s.setProperty(p + '-l', meilleur.width + 'px');
      s.setProperty(p + '-h', meilleur.height + 'px');
      return true;
    };
    const motsPoses = ['aveu', 'aveuPage', 'compte'].filter((n) => !poserLeMotLePlusCourt(n));
    // LES TRANSITIONS — ET ELLES SEULES — SONT MENÉES À LEUR TERME AVANT TOUTE CAPTURE. Poser le second
    // thème après le premier rendu — ce que fait `initTheme` dans la console — lance les transitions de
    // couleur de la feuille (de l'ordre de 0,15 s, sur les boutons de l'en-tête collant). UNE PRÉCAUTION, PAS
    // UNE NÉCESSITÉ MESURÉE : une version antérieure du banc refusait sur une capture prise pendant ce temps,
    // mais sur celui-ci, cette attente neutralisée, la garde a passé VERTE (2026-12-06, un passage). Un moteur
    // ne lance une TRANSITION que sur un changement de style, et ce document n'en connaît que deux, tous deux
    // gestes du banc : la pose du thème et l'isolement de la référence. Une ANIMATION (`@keyframes`), elle,
    // part au chargement et appartient à la feuille jugée : elle est capturée TELLE QUELLE, à l'instant de la
    // mesure. Attendre aussi la fin des animations finies laissait VERTE une nappe opaque qui cache l'aveu
    // pendant ses premières secondes puis s'efface (mesuré le 2026-12-06, scénario « nappe animée ») ; une
    // animation qui bouge pendant la mesure fait refuser la capture refaite, comme avant. CE QUI RESTE : une
    // nappe qui ne s'effacerait que par une TRANSITION déclenchée par la pose du thème est attendue jusqu'à
    // son terme — l'état jugé est celui d'après la bascule.
    const finDesTransitions = async () => {
      // Le style est recalculé AVANT de lister : une transition n'existe qu'une fois le style recalculé.
      void getComputedStyle(document.documentElement).color; void document.documentElement.offsetWidth;
      const transitions = typeof CSSTransition === 'function'
        ? document.getAnimations().filter((a) => a instanceof CSSTransition) : [];
      await Promise.all(transitions.map((a) => a.finished.catch(() => null)));
    };
    const styleIsolement = document.getElementById(D.idIsolement);
    // DEUX TRAMES : UNE PRÉCAUTION, PAS UNE NÉCESSITÉ MESURÉE. Le retard qu'elles couvrent — une nappe
    // positionnée par ANCRE encore peinte à son ancienne place juste après un défilement — n'a pas été
    // reproduit dans la configuration de cette garde (2026-12-06 : les retirer ne change aucun
    // recouvrement vu). Elles sont gardées parce qu'elles ne coûtent rien ; si ce retard se produisait,
    // la nappe différerait entre les deux captures HORS des régions, et le contrôle ferait REFUSER.
    const deuxTrames = () => new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(ok)));
    let avantDecalage = 0;
    const decaler = () => {
      avantDecalage = window.scrollY;
      window.scrollTo({ left: window.scrollX, top: avantDecalage + (avantDecalage > 0 ? -1 : 1), behavior: 'instant' });
      return window.scrollY !== avantDecalage;
    };
    window[D.sondeEncre] = {
      vue: async (noms) => {
        const absente = noms.find((n) => !plages[n]);
        if (absente) return { refus: 'plage-absente', plage: absente };
        if (!(window.CSS && CSS.highlights && typeof Highlight === 'function')) return { refus: 'surlignage-absent' };
        if (motsPoses.length) return { refus: 'mot-introuvable', plage: motsPoses.join(',') };
        if (!styleIsolement) return { refus: 'feuille-d-isolement-absente' };
        const r0 = plages[noms[0]];
        const el0 = porteurDe(r0);
        // `instant` : un `scroll-behavior: smooth` de la feuille ferait sinon capturer un défilement EN COURS.
        await finDesTransitions();
        el0.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
        await deuxTrames();
        const rects = {}, lignes = {};
        for (const n of noms) {
          const b = plages[n].getBoundingClientRect(); rects[n] = [b.left, b.top, b.right, b.bottom];
          lignes[n] = lignesDe(plages[n]);
        }
        return { refus: null, rects, lignes, fenetre: [window.innerWidth, window.innerHeight],
                 defilement: [window.scrollX, window.scrollY] };
      },
      // `isoler` — LE RENDU DE RÉFÉRENCE de la propriété 8 : les porteurs des aveux de la vue sont marqués, et
      // la feuille d'isolement cache (`visibility`, qui ne change AUCUNE géométrie) tout nœud qui n'est ni
      // l'un d'eux, ni l'un de leurs ancêtres, ni l'un de leurs descendants, et tout pseudo-élément. Ce qui
      // reste peint : l'aveu, son encre, et les fonds de sa propre lignée — l'encre que l'aveu montre quand
      // RIEN n'est peint par-dessus. `false` défait les deux, dans l'ordre inverse.
      isoler: async (noms, oui) => {
        const porteurs = noms.map((n) => porteurDe(plages[n]));
        if (oui) {
          porteurs.forEach((p) => p.setAttribute(D.isole, ''));
          styleIsolement.textContent = D.regleIsolement;
        } else {
          styleIsolement.textContent = '';
          porteurs.forEach((p) => p.removeAttribute(D.isole));
        }
        await finDesTransitions();
        await deuxTrames(); return true;
      },
      // `tailler` — LA NAPPE TAILLÉE (voir `tailler_la_nappe`) : `colonnes` = [x, haut, bas[ en pixels ENTIERS de
      // la fenêtre, un par colonne couverte. Posée en décalage du porteur de l'aveu (l'ancre de la feuille), un
      // fond opaque d'un pixel de large par colonne : ses bords tombent sur la grille des pixels, rien n'y est
      // lissé. Rend faux s'il n'y a rien à poser.
      tailler: async (nom, colonnes) => {
        if (!plages[nom] || !colonnes || !colonnes.length) return false;
        const p = porteurDe(plages[nom]).getBoundingClientRect();
        const x0 = Math.min(...colonnes.map((c) => c[0])), x1 = Math.max(...colonnes.map((c) => c[0])) + 1;
        const y0 = Math.min(...colonnes.map((c) => c[1])), y1 = Math.max(...colonnes.map((c) => c[2]));
        const s = document.documentElement.style, q = D.prefixeTaille + nom;
        s.setProperty(q + '-x', (x0 - p.left) + 'px');
        s.setProperty(q + '-y', (y0 - p.top) + 'px');
        s.setProperty(q + '-l', (x1 - x0) + 'px');
        s.setProperty(q + '-h', (y1 - y0) + 'px');
        s.setProperty(q + '-fond', colonnes.map((c) => 'linear-gradient(var(--card), var(--card)) '
          + (c[0] - x0) + 'px ' + (c[1] - y0) + 'px / 1px ' + (c[2] - c[1]) + 'px no-repeat').join(', '));
        await deuxTrames(); return true;
      },
      // `truquage` — LES TÉMOINS DES DEUX CONTRÔLES, et rien d'autre ne les demande : 'paire' décale la
      // page d'un pixel pendant la seule capture sans encre (le contrôle hors région doit parler),
      // 'reprise' la laisse décalée après avoir rendu l'encre (la capture refaite doit différer).
      // Chaque truquage rend faux s'il n'a pas pu décaler : un témoin qui n'a rien truqué ne prouve rien.
      sansEncre: async (noms, truquage) => {
        CSS.highlights.set(D.surlignage, new Highlight(...noms.map((n) => plages[n])));
        const ok = truquage === 'paire' ? decaler() : true;
        await deuxTrames(); return ok;
      },
      avecEncre: async (truquage) => {
        CSS.highlights.delete(D.surlignage);
        let ok = true;
        if (truquage === 'paire') { window.scrollTo({ left: window.scrollX, top: avantDecalage, behavior: 'instant' }); ok = window.scrollY === avantDecalage; }
        if (truquage === 'reprise') ok = decaler();
        await deuxTrames(); return ok;
      },
      // `temoin` — LES TÉMOINS DES TROIS CONTRÔLES DE LA RÉFÉRENCE, et rien d'autre ne les demande : 'point'
      // peint un point de deux pixels, gardé visible par l'isolement, aux coordonnées de fenêtre données (la
      // bande de contrôle doit parler) ; 'decale' décale la page d'un pixel, puis la remet (l'étalonnage du
      // repère doit parler) ; 'eteint' cache le porteur de l'aveu nommé (le refus « référence sans encre »
      // doit parler). Chacun rend faux s'il n'a rien pu truquer.
      temoin: async (genre, arg, oui) => {
        let ok = true;
        if (genre === 'point') {
          const ancien = document.getElementById(D.idPoint);
          if (ancien) ancien.remove();
          if (oui) {
            const p = document.createElement('div');
            p.id = D.idPoint; p.setAttribute(D.isole, '');
            p.style.cssText = 'position:fixed;left:' + arg[0] + 'px;top:' + arg[1] + 'px;width:2px;height:2px;'
              + 'margin:0;padding:0;border:0;background:#f0f;z-index:2147483647;pointer-events:none';
            document.body.appendChild(p);
          }
        } else if (genre === 'decale') {
          if (oui) ok = decaler();
          else { window.scrollTo({ left: window.scrollX, top: avantDecalage, behavior: 'instant' }); ok = window.scrollY === avantDecalage; }
        } else if (genre === 'eteint' && plages[arg]) {
          const p = porteurDe(plages[arg]);
          if (oui) p.style.setProperty('visibility', 'hidden', 'important'); else p.style.removeProperty('visibility');
        } else ok = false;
        await deuxTrames(); return ok;
      },
    };

    sortir({
      refus: null,
      cellule: D.cellule, langue: D.langue,
      gabarit: { l: window.innerWidth, h: window.innerHeight },
      aveu: {
        masque: masquePar(aveu),
        encre: encreInvisible(aveu),
        forme: rognageParForme(aveu),
        boite: boite(aveu),
        texte: (aveu.textContent || '').trim().length,
        // Le DOCUMENT, pas la fenêtre : « repoussé hors de l'écran » se lit en
        // coordonnées de document (un `left:-9999px` sort du document, pas seulement du cadre).
        docG: aveu.getBoundingClientRect().left + window.scrollX,
        docH: aveu.getBoundingClientRect().top + window.scrollY,
        docL: document.documentElement.scrollWidth,
      },
      premiereCellule: premiereCellule ? boite(premiereCellule) : null,
      signe: {
        present: !!porteur && (porteur.textContent || '').indexOf(D.signe) >= 0,
        masque: porteur ? masquePar(porteur) : 'porteur-absent',
        forme: porteur ? rognageParForme(porteur) : null,
        boite: porteur ? boiteDuSigne(porteur, D.signe) : null,
        coupe: porteur && boiteDuSigne(porteur, D.signe)
          ? rogneur(porteur, boiteDuSigne(porteur, D.signe)) : null,
      },
      // `P11.21-l` — LES DEUX AVEUX JUMEAUX DES ALERTES, mesurés par les MÊMES sondes.
      alertes: {
        aveuPage: {
          masque: masquePar(aveuPage),
          encre: encreInvisible(aveuPage),
          forme: rognageParForme(aveuPage),
          boite: boite(aveuPage),
          texte: (aveuPage.textContent || '').trim().length,
          docG: aveuPage.getBoundingClientRect().left + window.scrollX,
          docH: aveuPage.getBoundingClientRect().top + window.scrollY,
        },
        // Le repère : l'en-tête qui porte le compte, et la première ligne de données.
        tete: boite(tete),
        premiereLigne: lignes.length ? boite(lignes[0]) : null,
        compte: (function () {
          const b = boiteDuSigne(etiquette, A.phraseCompte);
          return {
            present: (etiquette.textContent || '').indexOf(A.phraseCompte) >= 0,
            colleAuNombre: (etiquette.textContent || '').indexOf(A.compte) === 0
              && (etiquette.textContent || '').indexOf(A.phraseCompte) === A.compte.length,
            masque: masquePar(etiquette),
            encre: encreInvisible(etiquette),
            forme: rognageParForme(etiquette),
            boite: b,
            docG: b ? b.g + window.scrollX : null,
            docH: b ? b.h + window.scrollY : null,
            coupe: b ? rogneur(etiquette, b) : null,
          };
        })(),
      },
    });
  } catch (e) {
    sortir({ refus: 'exception', message: String((e && e.stack) || e) });
  }
})();
</script>
"""
    script = script.replace("__DONNEES__", json.dumps(donnees, ensure_ascii=False))
    script = script.replace("__NOM_TEINTE__", j["teinte_couverte"]["nom"]) \
                   .replace("__TEINTE_COUVERTE__", j["teinte_couverte"]["source"])
    return tete.replace("</body>", script + "\n</body>", 1)


def chemin_de_cellule(nom: str) -> str:
    return f"/__cellule_{nom}__.html"


# =====================================================================================
# 3 bis. LA COQUILLE — TOUTES LES CELLULES DANS UN SEUL RENDU, ET POURQUOI C'EST HONNÊTE
#    Chaque cellule est un DOCUMENT COMPLET de même origine, chargé dans un cadre à la taille du
#    gabarit. Le cadre donne à ce document SON PROPRE viewport — c'est lui qui décide des `@media`
#    et des unités `vw`/`vh` — et il n'ajoute AUCUN ancêtre à la lignée jugée : la marche
#    `parentElement` de chaque sonde s'arrête au `html` du document de la cellule, qui est le VRAI
#    `web/index.html`. La coquille ne porte donc ni style ni classe qui pourrait déteindre.
#    MESURÉ LE 2026-08-31, ET C'EST LA VALIDATION DE CE CHOIX : la géométrie d'une cellule est
#    IDENTIQUE AU PIXEL à celle du même document rendu SEUL à la même taille de fenêtre
#    (fr-1600 : aveu 853,0 x 69,8 et marque 478,1 x 15,0 ; fr-640 : aveu 574,0 x 93,0 et marque
#    478,2 x 33,6 — les mêmes nombres des deux façons). Le prix : QUATRE documents coûtent 1,92 s
#    là où UN en coûtait 2,23 s, parce qu'un rendu se paie au DÉMARRAGE du moteur et non à la mise
#    en page. Un second gabarit et une seconde langue ne coûtent donc AUCUN rendu de plus.
# =====================================================================================
def batir_la_coquille() -> str:
    cellules = [{"nom": n, "url": chemin_de_cellule(n), "largeur": lg, "hauteur": ht}
                for (n, _langue, lg, ht, _t) in CELLULES]
    return """<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>banc</title>
<style>html,body{margin:0;padding:0;background:#000} iframe{border:0;display:block}</style>
</head><body>
<script>
(function () {
  const CELLULES = __CELLULES__, ID = __ID__;
  const recu = {};
  let ecrit = false;
  const ecrire = (manquantes) => {
    if (ecrit) return;
    ecrit = true;
    const pre = document.createElement('pre');
    pre.id = ID;
    pre.textContent = JSON.stringify({ cellules: recu, manquantes: manquantes || [] });
    document.body.appendChild(pre);
  };
  window.addEventListener('message', (e) => {
    if (e.origin !== location.origin || !e.data || !e.data.cellule) return;
    recu[e.data.cellule] = e.data.verdict;
    if (CELLULES.every((c) => Object.prototype.hasOwnProperty.call(recu, c.nom))) ecrire([]);
  });
  // FILET : si une cellule ne répond jamais, la coquille écrit quand même ce qu'elle tient et
  // NOMME les manquantes — la garde refuse alors en disant LAQUELLE, au lieu de refuser sur un
  // « aucun verdict » muet. Le délai est en temps VIRTUEL, donc sous le budget du moteur.
  setTimeout(() => ecrire(CELLULES.map((c) => c.nom).filter(
    (n) => !Object.prototype.hasOwnProperty.call(recu, n))), 12000);
  for (const c of CELLULES) {
    const f = document.createElement('iframe');
    f.loading = 'eager';
    f.width = String(c.largeur); f.height = String(c.hauteur);
    f.style.width = c.largeur + 'px'; f.style.height = c.hauteur + 'px';
    f.src = c.url;
    document.body.appendChild(f);
  }
})();
</script>
</body></html>""".replace("__CELLULES__", json.dumps(cellules, ensure_ascii=False)) \
                 .replace("__ID__", json.dumps(ID_VERDICT))


# =====================================================================================
# 4. L'ORIGINE HTTP LOCALE — la page est servie DEPUIS `web/`, donc `/style.css`,
#    `/fonts/*.woff2` et tout chemin absolu résolvent comme en production. Sous `file://`
#    ils ne résoudraient pas, les polices tomberaient sur un repli, et les métriques
#    mesurées seraient celles d'une AUTRE page — ce qui fait toute la propriété 3.
# =====================================================================================
class Serveur(SimpleHTTPRequestHandler):
    pages = {}

    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        chemin = self.path.split("?", 1)[0]
        if chemin in self.pages:
            corps, mime = self.pages[chemin]
            octets = corps.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(octets)))
            # PRÉCAUTION, PAS UNE NÉCESSITÉ MESURÉE : le pilote de la propriété 8 garde UN moteur pour
            # tous ses scénarios, à la MÊME adresse de feuille de mutation. Sans cette entête, aucune
            # feuille périmée n'a été resservie (2026-12-06 : la retirer ne change aucun recouvrement
            # vu) — ces réponses ne portent ni date ni validateur. Elle interdit le cas plutôt que de
            # compter sur cette absence ; et une feuille périmée ferait le plus souvent REFUSER
            # (recouvrement attendu non vu), pas verdir.
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(octets)
            return
        super().do_GET()


def rendre(moteur: str, documents: dict, coquille: str, mutation: str) -> dict:
    """Sert la coquille et TOUTES SES CELLULES, rend le tout en UN passage, et rapporte ce que le
    MOTEUR a peint dans chacune. Tout ce qui n'est pas un verdict complet — coquille muette,
    cellule manquante, JSON illisible — est un REFUS, jamais un vert."""
    Serveur.pages = {"/__banc__.html": (coquille, "text/html"),
                     "/__mutation__.css": (mutation, "text/css")}
    for nom, doc in documents.items():
        Serveur.pages[chemin_de_cellule(nom)] = (doc, "text/html")
    fabrique = partial(Serveur, directory=str(WEB))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), fabrique)
    port = httpd.server_address[1]
    fil = threading.Thread(target=httpd.serve_forever, daemon=True)
    fil.start()
    try:
        with tempfile.TemporaryDirectory(prefix="banc-p11-21-k-") as profil:
            try:
                r = subprocess.run(
                    [moteur, "--headless", "--no-sandbox", "--disable-gpu",
                     "--disable-dev-shm-usage", "--hide-scrollbars",
                     "--force-device-scale-factor=1", "--window-size=1600,1400",
                     "--virtual-time-budget=15000", f"--user-data-dir={profil}",
                     "--dump-dom", f"http://127.0.0.1:{port}/__banc__.html"],
                    capture_output=True, text=True, timeout=180,
                )
            except FileNotFoundError:
                refuser(f"le moteur `{moteur}` a disparu entre sa découverte et son appel.")
            except subprocess.TimeoutExpired:
                refuser(f"le moteur `{moteur}` n'a pas rendu la page en 180 s : rien n'a été "
                        "mesuré, et un vert ici serait un mensonge.")
    finally:
        httpd.shutdown()
        httpd.server_close()

    dom = r.stdout or ""
    trouve = re.search(rf'<pre id="{ID_VERDICT}">([\s\S]*?)</pre>', dom)
    if not trouve:
        refuser(
            f"le moteur `{moteur}` n'a rendu AUCUN verdict (code {r.returncode}, "
            f"{len(dom)} octets de DOM) : le nœud `#{ID_VERDICT}` est absent, donc la page "
            "n'a pas exécuté sa mesure. Il n'y a rien à conclure, ni rouge ni vert."
            "\n--- stderr ---\n" + (r.stderr or "")[-2000:]
        )
    brut = trouve.group(1)
    # Le DOM sort échappé : le verdict est un texte de nœud.
    brut = (brut.replace("&quot;", '"').replace("&lt;", "<")
                .replace("&gt;", ">").replace("&amp;", "&"))
    try:
        agrege = json.loads(brut)
    except json.JSONDecodeError as e:
        refuser(f"le verdict rendu par la page n'est pas lisible ({e}) : {brut[:400]!r}")
        raise AssertionError("inatteignable")
    cellules = agrege.get("cellules") or {}
    absentes = [n for (n, _l, _lg, _h, _t) in CELLULES if n not in cellules]
    if absentes:
        refuser(
            f"la coquille n'a pas reçu le verdict de {len(absentes)} cellule(s) sur "
            f"{len(CELLULES)} : {', '.join(absentes)}. Ces gabarits n'ont donc RIEN mesuré, et "
            "conclure sur les autres seuls masquerait exactement ce que la seconde largeur et la "
            "seconde langue sont là pour voir."
        )
    return cellules


# =====================================================================================
# 4 bis. PROPRIÉTÉ 8 — LE PILOTE DU MOTEUR ET LE DÉCODEUR D'IMAGE, BIBLIOTHÈQUE STANDARD SEULE
#    `--dump-dom` ne rend pas de pixels, et `--screenshot` ne prend qu'UNE capture par lancement,
#    sans geste entre deux. Le MÊME moteur offre son protocole de débogage sur un TUYAU
#    (`--remote-debugging-pipe` : messages JSON séparés par un octet nul sur les descripteurs 3 et
#    4) : aucun port, aucune bibliothèque de pilotage, aucune installation. Il sert à trois choses
#    seulement — fixer la fenêtre de la cellule, appeler les gestes que la page expose, et capturer
#    l'écran. Tout ce qui échoue sur ce chemin est un REFUS (2), jamais un vert.
# =====================================================================================
# Le trampoline place les deux bouts du tuyau sur 3 et 4 puis remplace son processus par le moteur.
# Il est écrit en Python et non en `sh` : le `sh` de Debian n'accepte pas un descripteur à deux
# chiffres dans une redirection (mesuré : « Bad fd number »), et `preexec_fn` n'est pas sûr quand un
# fil — ici le serveur HTTP — tourne déjà.
TRAMPOLINE = ("import os, sys; a, b = int(sys.argv[1]), int(sys.argv[2]); os.dup2(a, 3); "
              "os.dup2(b, 4); os.close(a); os.close(b); os.execv(sys.argv[3], sys.argv[3:])")
DELAI_DU_PILOTE = 60


class Navigateur:
    """Un moteur sans tête, piloté par son protocole sur un tuyau. Une seule instance sert TOUS les
    scénarios de la propriété 8 : un rendu se paie au démarrage du moteur, et c'est ce démarrage qui
    rendrait la propriété hors de prix s'il fallait le payer à chaque capture."""

    def __init__(self, moteur: str, profil: str):
        self.moteur = moteur
        lit_moteur, self._ecrit = os.pipe()
        self._lit, ecrit_moteur = os.pipe()
        # Les descripteurs passés au trampoline sont portés AU-DESSUS de 4 : une source déjà
        # numérotée 3 ou 4 serait sinon écrasée par le premier `dup2`.
        hauts = []
        for fd in (lit_moteur, ecrit_moteur):
            hauts.append(fcntl.fcntl(fd, fcntl.F_DUPFD, 10))
            os.close(fd)
        self._journal = open(os.path.join(profil, "moteur.err"), "w+", encoding="utf-8", errors="replace")
        arguments = [
            "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
            "--hide-scrollbars", "--force-device-scale-factor=1",
            # Un profil de couleur FIXE : la mire d'étalonnage compare des couleurs à l'octet.
            "--force-color-profile=srgb",
            # SANS RASTÉRISATION PARTIELLE, ET C'EST MESURÉ (2026-12-05) : avec elle, retirer le
            # surlignage ne re-rastérise que le rectangle invalidé, et l'anticrénelage d'un glyphe
            # VOISIN qui le chevauche change d'un niveau — un écart HORS de la région de l'aveu, que
            # le contrôle prenait à juste titre pour un déplacement.
            "--disable-partial-raster",
            # ANTICRÉNELAGE DE TEXTE EN NIVEAUX DE GRIS PARTOUT. Sans ce drapeau, le moteur choisit
            # l'anticrénelage sous-pixel ou en gris selon la COMPOSITION du calque qui porte le texte ; une
            # composition qui change entre deux captures change donc les pixels d'un texte qui n'a pas bougé.
            "--disable-lcd-text",
            "--remote-debugging-pipe", f"--user-data-dir={profil}", "about:blank",
        ]
        try:
            self.p = subprocess.Popen(
                [sys.executable, "-c", TRAMPOLINE, str(hauts[0]), str(hauts[1]), moteur, *arguments],
                pass_fds=tuple(hauts), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=self._journal,
                # SON PROPRE GROUPE DE PROCESSUS : le moteur engendre des processus de rendu, et ne
                # tuer que le premier les laissait écrire dans le profil pendant sa suppression — un
                # REFUS (2) ressortait alors en trace d'exception, code 1 (mesuré le 2026-12-05).
                start_new_session=True,
            )
        except OSError as e:
            refuser(f"le moteur `{moteur}` ne se lance pas sous son pilote ({e}) : la propriété 8 "
                    "n'a rien mesuré.")
        finally:
            for fd in hauts:
                os.close(fd)
        self._tampon = b""
        self._numero = 0
        cible = self.commande("Target.createTarget", {"url": "about:blank"}, session=False)["targetId"]
        self.session = self.commande("Target.attachToTarget", {"targetId": cible, "flatten": True},
                                     session=False)["sessionId"]

    def _bavardage(self) -> str:
        try:
            self._journal.flush()
            self._journal.seek(0)
            return self._journal.read()[-1500:]
        except (OSError, ValueError):
            return ""

    def commande(self, methode: str, params: dict = None, session: bool = True) -> dict:
        self._numero += 1
        message = {"id": self._numero, "method": methode, "params": params or {}}
        if session:
            message["sessionId"] = self.session
        octets = json.dumps(message).encode("utf-8") + b"\0"
        try:
            while octets:
                octets = octets[os.write(self._ecrit, octets):]
        except OSError as e:
            refuser(f"le pilote ne peut plus écrire au moteur (`{methode}` : {e}) : le moteur est "
                    "mort en cours de mesure.\n--- stderr ---\n" + self._bavardage())
        fin = time.monotonic() + DELAI_DU_PILOTE
        while True:
            while b"\0" in self._tampon:
                brut, self._tampon = self._tampon.split(b"\0", 1)
                try:
                    reponse = json.loads(brut)
                except json.JSONDecodeError:
                    refuser(f"le moteur a répondu un message illisible à `{methode}` : {brut[:200]!r}")
                if reponse.get("id") != self._numero:
                    continue  # un ÉVÉNEMENT, ou la réponse d'une commande abandonnée
                if "error" in reponse:
                    refuser(f"le moteur refuse `{methode}` : {reponse['error']} — la propriété 8 n'a "
                            "rien mesuré.")
                return reponse.get("result") or {}
            reste = fin - time.monotonic()
            if reste <= 0:
                refuser(f"le moteur n'a pas répondu à `{methode}` en {DELAI_DU_PILOTE} s : rien n'a "
                        "été mesuré, et un vert ici serait un mensonge.")
            prets, _, _ = select.select([self._lit], [], [], reste)
            if not prets:
                continue
            morceau = os.read(self._lit, 1 << 20)
            if not morceau:
                refuser(f"le moteur a fermé son tuyau pendant `{methode}` : il est mort en cours de "
                        "mesure.\n--- stderr ---\n" + self._bavardage())
            self._tampon += morceau

    def evaluer(self, expression: str):
        r = self.commande("Runtime.evaluate", {"expression": expression, "returnByValue": True,
                                               "awaitPromise": True})
        if "exceptionDetails" in r:
            refuser("la page a levé une exception sous le pilote : "
                    + json.dumps(r["exceptionDetails"], ensure_ascii=False)[:600])
        return (r.get("result") or {}).get("value")

    def capturer(self, clip: dict = None) -> str:
        """Une capture de la FENÊTRE, en PNG. `optimizeForSpeed` : mesuré, le moteur n'emploie
        alors que le filtre « Up », que le décodeur reconstruit sans boucle par octet. `clip` : un
        rectangle seulement (les captures de référence, qui n'ont besoin que des régions des aveux) —
        son repère est ÉTALONNÉ à chaque cellule contre une capture entière (voir `mesurer_l_encre`)."""
        params = {"format": "png", "optimizeForSpeed": True}
        if clip:
            params["clip"] = dict(clip, scale=1)
        donnees = self.commande("Page.captureScreenshot", params).get("data")
        if not donnees:
            refuser("le moteur a rendu une capture d'écran VIDE : la propriété 8 n'a rien mesuré.")
        return donnees

    def fermer(self) -> None:
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            self.p.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass
        for fd in (self._lit, self._ecrit):
            try:
                os.close(fd)
            except OSError:
                pass
        self._journal.close()


def decoder_png(octets: bytes, quoi: str) -> tuple:
    """Décode un PNG 8 bits RVB ou RVBA non entrelacé — ce que produit le moteur — avec `zlib` et la
    reconstruction des cinq filtres de la norme. Toute autre forme fait REFUSER : décoder à moitié
    une image, c'est comparer des pixels inventés."""
    if octets[:8] != b"\x89PNG\r\n\x1a\n":
        refuser(f"{quoi} : la capture n'est pas un PNG.")
    i, entete, idat = 8, None, []
    while i + 8 <= len(octets):
        (longueur,) = struct.unpack(">I", octets[i:i + 4])
        genre, corps = octets[i + 4:i + 8], octets[i + 8:i + 8 + longueur]
        i += 12 + longueur
        if genre == b"IHDR":
            entete = struct.unpack(">IIBBBBB", corps)
        elif genre == b"IDAT":
            idat.append(corps)
        elif genre == b"IEND":
            break
    if entete is None or not idat:
        refuser(f"{quoi} : PNG sans en-tête ou sans données.")
    largeur, hauteur, profondeur, couleur, _comp, _filt, entrelace = entete
    if profondeur != 8 or couleur not in (2, 6) or entrelace != 0:
        refuser(f"{quoi} : PNG de forme non prise en charge (profondeur {profondeur}, couleur "
                f"{couleur}, entrelacement {entrelace}) — le décodeur ne devine pas.")
    try:
        brut = zlib.decompress(b"".join(idat))
    except zlib.error as e:
        refuser(f"{quoi} : données PNG illisibles ({e}).")
    c = 3 if couleur == 2 else 4
    pas = largeur * c
    if len(brut) != hauteur * (pas + 1):
        refuser(f"{quoi} : {len(brut)} octets décompressés, {hauteur * (pas + 1)} attendus.")
    # Le filtre « Up » additionne l'octet du dessus, octet par octet, modulo 256 : fait ici sur des
    # ENTIERS de la largeur de la ligne, retenue neutralisée bit par bit (somme des 7 bits bas, puis
    # bit haut par OU exclusif). Les autres filtres sont reconstruits octet par octet, comme la norme.
    bas7 = int.from_bytes(b"\x7f" * pas, "big")
    haut1 = int.from_bytes(b"\x80" * pas, "big")
    lignes, dessus, dessus_entier = [], bytes(pas), 0
    for y in range(hauteur):
        debut = y * (pas + 1)
        filtre, ligne = brut[debut], brut[debut + 1:debut + 1 + pas]
        if filtre == 0:
            courante = ligne
        elif filtre == 2:
            a = int.from_bytes(ligne, "big")
            courante = (((a & bas7) + (dessus_entier & bas7)) ^ ((a ^ dessus_entier) & haut1)).to_bytes(pas, "big")
        elif filtre in (1, 3, 4):
            sortie = bytearray(pas)
            for x in range(pas):
                g = sortie[x - c] if x >= c else 0
                h = dessus[x]
                gh = dessus[x - c] if x >= c else 0
                if filtre == 1:
                    pred = g
                elif filtre == 3:
                    pred = (g + h) >> 1
                else:
                    p = g + h - gh
                    pg, ph, pgh = abs(p - g), abs(p - h), abs(p - gh)
                    pred = g if (pg <= ph and pg <= pgh) else (h if ph <= pgh else gh)
                sortie[x] = (ligne[x] + pred) & 255
            courante = bytes(sortie)
        else:
            refuser(f"{quoi} : filtre PNG inconnu ({filtre}) à la ligne {y}.")
        lignes.append(courante)
        dessus, dessus_entier = courante, int.from_bytes(courante, "big")
    return largeur, hauteur, c, lignes


# LE DÉCODEUR SE PROUVE AVANT DE SERVIR, DEUX FOIS, ET C'EST UNE MUTATION QUI L'A EXIGÉ (2026-12-05) :
# un décodeur qui ne reconstruisait PAS le filtre « Up » — il comparait les octets FILTRÉS — rendait
# des comptes plausibles (de l'ordre de ceux du décodeur juste) et la garde VERDISSAIT. Une erreur de
# décodage ne se voit donc pas dans les comptes : elle se voit contre des pixels CONNUS.
#   1. Un PNG SYNTHÉTIQUE, fabriqué ici avec les CINQ filtres de la norme (un par ligne, en RVB puis en
#      RVBA), doit être relu à l'octet. C'est le seul témoin des filtres que le moteur n'emploie pas
#      aujourd'hui, et qu'un autre moteur emploierait.
#   2. Une MIRE de couleurs connues, peinte PAR LE MOTEUR et capturée comme le sont les cellules, doit
#      être relue au pixel : c'est le témoin du chemin réel, encodeur du moteur compris.
def png_synthetique(largeur: int, hauteur: int, c: int) -> tuple:
    # Des octets PSEUDO-ALÉATOIRES (générateur congruentiel, graine fixe) et non un dégradé : sur un
    # champ linéaire, les égalités du prédicteur de Paeth tombent toujours sur des voisins ÉGAUX, et
    # une mutation de son départage passait VERTE (mesuré le 2026-12-05).
    graine, octets_bruts = 20261205, bytearray()
    for _ in range(largeur * hauteur * c):
        graine = (graine * 1103515245 + 12345) & 0x7FFFFFFF
        octets_bruts.append((graine >> 16) & 255)
    pas_brut = largeur * c
    lignes = [bytes(octets_bruts[y * pas_brut:(y + 1) * pas_brut]) for y in range(hauteur)]
    pas, brut, dessus = largeur * c, bytearray(), bytes(largeur * c)
    for y, ligne in enumerate(lignes):
        filtre, sortie = y % 5, bytearray(pas)
        for x in range(pas):
            g = ligne[x - c] if x >= c else 0
            h = dessus[x]
            gh = dessus[x - c] if x >= c else 0
            p = g + h - gh
            paeth = g if (abs(p - g) <= abs(p - h) and abs(p - g) <= abs(p - gh)) else (
                h if abs(p - h) <= abs(p - gh) else gh)
            pred = (0, g, h, (g + h) >> 1, paeth)[filtre]
            sortie[x] = (ligne[x] - pred) & 255
        brut.append(filtre)
        brut += sortie
        dessus = ligne

    def bloc(genre: bytes, corps: bytes) -> bytes:
        return struct.pack(">I", len(corps)) + genre + corps + struct.pack(">I", zlib.crc32(genre + corps))
    octets = (b"\x89PNG\r\n\x1a\n"
              + bloc(b"IHDR", struct.pack(">IIBBBBB", largeur, hauteur, 8, 2 if c == 3 else 6, 0, 0, 0))
              + bloc(b"IDAT", zlib.compress(bytes(brut))) + bloc(b"IEND", b""))
    return octets, lignes


def verifier_le_decodeur() -> None:
    for c in (3, 4):
        octets, attendues = png_synthetique(32, 20, c)
        _l, _h, _c, lues = decoder_png(octets, f"PNG synthétique à {c} canaux")
        if lues != attendues:
            y = next(i for i in range(len(attendues)) if lues[i] != attendues[i])
            refuser(f"LE DÉCODEUR NE RELIT PAS un PNG synthétique à {c} canaux (première ligne fausse : "
                    f"{y}, filtre {y % 5}) : ses comptes de pixels ne voudraient rien dire.")


COTE_DE_MIRE, CASES_DE_MIRE = 16, 4
COULEURS_DE_MIRE = tuple(((37 * i + 250) % 256, (91 * i + 3) % 256, (53 * i + 128) % 256)
                         for i in range(CASES_DE_MIRE * CASES_DE_MIRE))
CHEMIN_DE_MIRE = "/__mire_p11_21_k__.html"


def page_de_mire() -> str:
    cases = "".join(
        f'<div style="left:{(i % CASES_DE_MIRE) * COTE_DE_MIRE}px;top:{(i // CASES_DE_MIRE) * COTE_DE_MIRE}px;'
        f'background:rgb{c}"></div>' for i, c in enumerate(COULEURS_DE_MIRE))
    return ("<!doctype html><html><head><meta charset=\"utf-8\"><style>html,body{margin:0;padding:0;"
            f"background:#000}}div{{position:absolute;width:{COTE_DE_MIRE}px;height:{COTE_DE_MIRE}px}}"
            f"</style></head><body>{cases}</body></html>")


def etalonner_le_decodeur(nav: "Navigateur", port: int) -> None:
    cote = COTE_DE_MIRE * CASES_DE_MIRE
    nav.commande("Emulation.setDeviceMetricsOverride",
                 {"width": cote, "height": cote, "deviceScaleFactor": 1, "mobile": False})
    nav.commande("Page.navigate", {"url": f"http://127.0.0.1:{port}{CHEMIN_DE_MIRE}"})
    fin = time.monotonic() + DELAI_DU_PILOTE
    while nav.evaluer("document.readyState === 'complete' && document.querySelectorAll('div').length") \
            != len(COULEURS_DE_MIRE):
        if time.monotonic() > fin:
            refuser("la mire d'étalonnage du décodeur ne s'est pas chargée : la propriété 8 n'a rien mesuré.")
        time.sleep(0.05)
    largeur, hauteur, c, lignes = decoder_png(base64.b64decode(nav.capturer()), "mire d'étalonnage")
    if (largeur, hauteur) != (cote, cote):
        refuser(f"la mire d'étalonnage est capturée en {largeur}x{hauteur} au lieu de {cote}x{cote}.")
    for y in range(cote):
        for x in range(cote):
            attendue = COULEURS_DE_MIRE[(y // COTE_DE_MIRE) * CASES_DE_MIRE + x // COTE_DE_MIRE]
            lue = tuple(lignes[y][x * c:x * c + 3])
            if lue != attendue:
                refuser(f"LE DÉCODEUR NE RELIT PAS CE QUE LE MOTEUR A PEINT : pixel ({x}, {y}) de la mire lu "
                        f"{lue}, peint {attendue}. Ses comptes de pixels ne voudraient rien dire.")


def region_de(rect: list, largeur: int, hauteur: int):
    """Le rectangle d'une plage, élargi de la marge et borné à la fenêtre. `None` si rien n'en
    tombe dans la fenêtre : un aveu repoussé hors de l'écran n'a pas d'encre à l'écran."""
    g, h, d, b = rect
    x0 = max(0, math.floor(g) - MARGE_D_ENCRE)
    y0 = max(0, math.floor(h) - MARGE_D_ENCRE)
    x1 = min(largeur, math.ceil(d) + MARGE_D_ENCRE)
    y1 = min(hauteur, math.ceil(b) + MARGE_D_ENCRE)
    if x1 <= x0 or y1 <= y0 or d - g <= 0 or b - h <= 0:
        return None
    return (x0, y0, x1, y1)


def pixels_hors_des_regions(ia: tuple, ib: tuple, regions: list) -> tuple:
    """LE CONTRÔLE : combien de pixels diffèrent HORS des régions des aveux, et où. Zéro est la
    seule réponse qui permette de conclure — sinon la seconde capture a déplacé autre chose que
    l'encre de l'aveu, et la différence mesurée dans les régions ne dit plus rien."""
    largeur, hauteur, c, la = ia
    lb = ib[3]
    n, cadre = 0, None
    for y in range(hauteur):
        if la[y] == lb[y]:
            continue
        couvert = sorted((x0, x1) for (x0, y0, x1, y1) in regions if y0 <= y < y1)
        segments, x = [], 0
        for (x0, x1) in couvert:
            if x0 > x:
                segments.append((x, x0))
            x = max(x, x1)
        if x < largeur:
            segments.append((x, largeur))
        for (s0, s1) in segments:
            if la[y][s0 * c:s1 * c] == lb[y][s0 * c:s1 * c]:
                continue
            for xx in range(s0, s1):
                if la[y][xx * c:xx * c + c] != lb[y][xx * c:xx * c + c]:
                    n += 1
                    cadre = ((xx, y, xx, y) if cadre is None else
                             (min(cadre[0], xx), min(cadre[1], y), max(cadre[2], xx), max(cadre[3], y)))
    return n, cadre


def defauts_de_la_paire(avec: str, reprise: str, ia: tuple, ib: tuple, regions: dict) -> list:
    """LES DEUX CONTRÔLES D'UNE PAIRE, rendus en `(genre, motif)` — une liste vide permet de conclure.
    Chacun a son TÉMOIN : une paire truquée exprès (voir `PAIRES_TRUQUEES`) qui doit le faire parler,
    et lui seul ; retirer l'un des deux contrôles fait donc refuser la garde, pas verdir."""
    defauts = []
    # LA PAGE N'A PAS BOUGÉ PENDANT LA PAIRE : l'encre rendue, la capture redevient IDENTIQUE à
    # l'octet. Sinon un clignotement ou une animation serait compté comme de l'encre — ou comme un
    # recouvrement.
    if reprise != avec:
        ecart, ou = pixels_hors_des_regions(ia, decoder_png(base64.b64decode(reprise), "reprise"), [])
        defauts.append(("reprise", "l'encre rendue, la capture n'est pas redevenue identique à la "
                        f"première ({ecart} pixel(s) diffèrent, cadre {ou}) — la page change d'elle-même "
                        "pendant la mesure, et une différence de pixels n'y prouve rien."))
    dehors, cadre = pixels_hors_des_regions(ia, ib, [x for x in regions.values() if x])
    if dehors:
        defauts.append(("hors-region", f"CONTRÔLE ÉCHOUÉ — {dehors} pixel(s) diffèrent HORS des régions "
                        f"des aveux (cadre {cadre}, régions {regions}). La capture sans encre a déplacé "
                        "autre chose que l'encre : la différence mesurée dans les régions ne prouverait "
                        "rien."))
    return defauts


def decoupe_en_tranches(lignes: list, region) -> tuple:
    """LES TRANCHES D'UN AVEU : chaque fragment de ligne de sa plage (rectangle de MISE EN PAGE, qu'aucun
    nœud peint par-dessus ne change) est coupé en tranches verticales de `FRACTION_DE_LIGNE_PAR_TRANCHE` de
    SA hauteur. Rend, pour chaque rangée de pixels de la région, la ligne qui la porte (la plus proche, la
    première à égalité), et pour chaque ligne (bord gauche, largeur de tranche, nombre de tranches). Un pixel
    encré que la ligne de sa rangée ne contient pas fait refuser (voir `encre_par_tranche`)."""
    x0, y0, x1, y1 = region
    geometrie = []
    for (g, h, d, b) in lignes:
        largeur = (b - h) * FRACTION_DE_LIGNE_PAR_TRANCHE
        geometrie.append((g, largeur, max(1, math.ceil((d - g) / largeur))))
    rangees = {}
    for y in range(y0, y1):
        centre = y + 0.5
        rangees[y] = min(range(len(lignes)), key=lambda i: (
            max(0.0, lignes[i][1] - centre, centre - lignes[i][3]), i))
    return rangees, geometrie


def encre_par_tranche(ia: tuple, ib: tuple, region, lignes: list, origine: tuple = (0, 0)) -> dict:
    """LA MASSE D'ENCRE de la région, ET TRANCHE PAR TRANCHE : somme, sur ses pixels, du logarithme du
    rapport de contraste entre le pixel composé (`ia`, avec l'encre) et le fond sous lui (`ib`, sans
    l'encre). Voir `LUMINANCE_LINEAIRE` pour la raison et les mesures. Chaque tranche rend aussi son pixel
    LE PLUS NET (le plus grand logarithme). `origine` : coin de l'image dans la fenêtre (captures rognées).
    `hors_ligne` : les pixels ENCRÉS (qui changent entre les deux captures) que la ligne à laquelle leur rangée
    est rattachée ne contient pas, élargie de `MARGE_D_ENCRE` — rendus en (x, y), coordonnées de la fenêtre. Ce
    qui l'a rendu nécessaire est MESURÉ (2026-12-07, Chromium 156, huit cellules) : sous une première lettre
    (`::first-letter`) posée sur l'aveu, le moteur rend la première ligne en DEUX fragments — la lettre seule,
    puis le reste — et aucune rangée encrée ne tombe hors des lignes rendues. Mais chaque rangée était rattachée
    au PREMIER fragment de sa bande, la lettre, qui n'a qu'une tranche : toute la première ligne y était serrée
    (de 170 à 83 tranches sur l'aveu de la matrice), et un mot couvert n'y était plus vu. Un contrôle qui ne
    jugerait que la RANGÉE (« dans aucune ligne ») ne voit pas ce cas — mesuré : le témoin truqué ci-dessous
    restait sans défaut. Celui-ci juge le PIXEL contre SA ligne, ce qui contient aussi le cas d'une rangée
    qu'aucune ligne ne porte. La marge est celle de la région : sur l'arbre sain, l'anticrénelage pose de l'encre
    à moins d'un pixel hors de sa ligne, en largeur, et la marge l'absorbe (voir `MARGE_D_ENCRE`). Le
    pilote en fait un REFUS DE CONCLURE (voir `lignes_partielles`), jamais une tranche de plus."""
    if region is None:
        return {"masse": 0.0, "tranches": {}, "net": {}, "hors_ligne": []}
    if not lignes:
        refuser(f"une région d'aveu {region} sans AUCUN fragment de ligne : les tranches de la propriété 8 "
                "ne se découpent pas, et juger la région entière cacherait un recouvrement partiel.")
    _l, _h, c, la = ia
    lb = ib[3]
    ox, oy = origine
    x0, y0, x1, y1 = region
    rangees, geometrie = decoupe_en_tranches(lignes, region)
    lin, deja = LUMINANCE_LINEAIRE, _MASSE_D_UNE_PAIRE
    masse, tranches, net, hors_ligne = 0.0, {}, {}, []
    for y in range(y0, y1):
        ra, rb = la[y - oy], lb[y - oy]
        a0, a1 = (x0 - ox) * c, (x1 - ox) * c
        if ra[a0:a1] == rb[a0:a1]:
            continue
        i = rangees[y]
        g, largeur, nombre = geometrie[i]
        fg, fh, fd, fb = lignes[i]
        # LA LIGNE DE CETTE RANGÉE, ÉLARGIE DE LA MARGE : hors d'elle en hauteur, toute la rangée est orpheline.
        dans_g, dans_d = ((fg - MARGE_D_ENCRE, fd + MARGE_D_ENCRE)
                          if fh - MARGE_D_ENCRE <= y + 0.5 <= fb + MARGE_D_ENCRE else (math.inf, -math.inf))
        for k in range(a0, a1, c):
            pa, pb = ra[k:k + 3], rb[k:k + 3]
            if pa == pb:
                continue
            if not dans_g <= k // c + ox + 0.5 <= dans_d:
                hors_ligne.append((k // c + ox, y))
            # Une page ne peint que peu de couples (encre, fond) distincts : chacun n'est calculé qu'une fois.
            v = deja.get(pa + pb)
            if v is None:
                l1 = 0.2126 * lin[pa[0]] + 0.7152 * lin[pa[1]] + 0.0722 * lin[pa[2]]
                l2 = 0.2126 * lin[pb[0]] + 0.7152 * lin[pb[1]] + 0.0722 * lin[pb[2]]
                v = deja[pa + pb] = abs(math.log((l1 + 0.05) / (l2 + 0.05)))
            masse += v
            x = k // c + ox
            t = (i, min(nombre - 1, max(0, int((x + 0.5 - g) // largeur))))
            tranches[t] = tranches.get(t, 0.0) + v
            if v > net.get(t, 0.0):
                net[t] = v
    return {"masse": masse, "tranches": tranches, "net": net, "hors_ligne": hors_ligne}


_MASSE_D_UNE_PAIRE = {}


def encre_des_pixels(ia: tuple, ib: tuple, region, rangs: list, origine: tuple = (0, 0)) -> dict:
    """L'encre de CHAQUE pixel encré des rangées `rangs` de la région, en (x, y) de la fenêtre : le même
    logarithme du rapport de contraste que `encre_par_tranche`, pixel par pixel."""
    _l, _h, c, la = ia
    lb = ib[3]
    ox, oy = origine
    x0, _y0, x1, _y1 = region
    lin, deja, pixels = LUMINANCE_LINEAIRE, _MASSE_D_UNE_PAIRE, {}
    for y in rangs:
        ra, rb = la[y - oy], lb[y - oy]
        for k in range((x0 - ox) * c, (x1 - ox) * c, c):
            pa, pb = ra[k:k + 3], rb[k:k + 3]
            if pa == pb:
                continue
            v = deja.get(pa + pb)
            if v is None:
                l1 = 0.2126 * lin[pa[0]] + 0.7152 * lin[pa[1]] + 0.0722 * lin[pa[2]]
                l2 = 0.2126 * lin[pb[0]] + 0.7152 * lin[pb[1]] + 0.0722 * lin[pb[2]]
                v = deja[pa + pb] = abs(math.log((l1 + 0.05) / (l2 + 0.05)))
            pixels[(k // c + ox, y)] = v
    return pixels


def tailler_la_nappe(paire_de_reference: tuple, region, lignes: list) -> dict:
    """LA NAPPE TAILLÉE SUR L'ENCRE DE RÉFÉRENCE (voir `FENETRE_DE_LA_NAPPE_TAILLEE`). La première ligne de
    l'aveu est découpée en fenêtres d'une demi-hauteur de ligne depuis son bord gauche ; parmi celles dont les
    deux voisines portent chacune au moins `ENCRE_DES_VOISINES` de son encre, la nappe se taille sur l'une :
    dans CHAQUE colonne de pixels de la fenêtre, elle couvre par le bas les rangées qui portent
    `PERTE_VISEE_PAR_COLONNE` de l'encre de la colonne (la coupe la plus proche de cette part). La fenêtre
    retenue garde, prévu sur la référence, une part de son encre dans `GARDE_PREVUE` ; parmi celles-là, d'abord
    une fenêtre dont la part restante garde un pixel au seuil de lisibilité quand sa référence atteint la porte
    (« nette » : une PRÉFÉRENCE, jamais une exigence — sans fenêtre nette, une autre est retenue et la ligne
    `[nappe taillée]` le dit), puis la plus proche du milieu de `GARDE_PREVUE`. Rend le plan (colonnes à couvrir, encre et part
    prévue), ou `refus` : la raison pour laquelle AUCUNE fenêtre ne tient la prémisse."""
    if region is None or not lignes:
        return {"refus": "aucune région ou aucune ligne rendue : rien à tailler"}
    ra, rb, origine = paire_de_reference
    g, h, d, b = lignes[0]
    largeur = (b - h) * FENETRE_DE_LA_NAPPE_TAILLEE
    nombre = max(1, math.ceil((d - g) / largeur))
    rangees, _geometrie = decoupe_en_tranches(lignes, region)
    rangs = [y for y in range(region[1], region[3]) if rangees[y] == 0]

    def fenetre_de(x: int) -> int:
        return min(nombre - 1, max(0, int((x + 0.5 - g) // largeur)))
    encre, colonnes = {}, {}
    for (x, y), v in encre_des_pixels(ra, rb, region, rangs, origine).items():
        k = fenetre_de(x)
        encre[k] = encre.get(k, 0.0) + v
        colonnes.setdefault(k, {}).setdefault(x, {})[y] = v
    porte, seuil = math.log(PORTE_DE_CONTRASTE), math.log(SEUIL_DE_CONTRASTE)
    milieu = sum(GARDE_PREVUE) / 2
    encadrees, plans = 0, []
    for k in range(1, nombre - 1):
        e_k = encre.get(k, 0.0)
        if e_k <= 0 or min(encre.get(k - 1, 0.0), encre.get(k + 1, 0.0)) < ENCRE_DES_VOISINES * e_k:
            continue
        encadrees += 1
        coupes, couverte, net_reste = [], 0.0, 0.0
        for x, colonne in sorted(colonnes[k].items()):
            ys = sorted(colonne)
            visee = PERTE_VISEE_PAR_COLONNE * sum(colonne.values())
            options, cumul = [(0.0, len(ys))], 0.0
            for i in range(len(ys) - 1, -1, -1):
                cumul += colonne[ys[i]]
                options.append((cumul, i))
            part, i = min(options, key=lambda o: (abs(o[0] - visee), -o[1]))
            if i < len(ys):
                coupes.append((x, ys[i], ys[-1] + 1))
                couverte += part
            net_reste = max([net_reste] + [colonne[y] for y in ys[:i]])
        garde = 1 - couverte / e_k
        net_ref = max(v for colonne in colonnes[k].values() for v in colonne.values())
        net = net_ref < porte or net_reste >= seuil
        if coupes and GARDE_PREVUE[0] <= garde <= GARDE_PREVUE[1]:
            plans.append(((not net, abs(garde - milieu), k), {
                "refus": None, "fenetre": k, "x": (math.floor(g + k * largeur), math.ceil(g + (k + 1) * largeur)),
                "encre": e_k, "voisines": (encre.get(k - 1, 0.0), encre.get(k + 1, 0.0)),
                "garde_prevue": garde, "net": net, "colonnes": coupes, "rangs": rangs,
                "colonnes_de_la_fenetre": [x for x in range(region[0], region[2]) if fenetre_de(x) == k]}))
    if plans:
        return min(plans, key=lambda p: p[0])[1]
    return {"refus": (f"sur {max(0, nombre - 2)} fenêtre(s) intérieure(s) de la première ligne, {encadrees} encadrée(s) "
                      f"de deux voisines portant chacune au moins {ENCRE_DES_VOISINES:g} de son encre, et AUCUNE dont "
                      f"la nappe taillée laisse une part prévue dans [{GARDE_PREVUE[0]:g}, {GARDE_PREVUE[1]:g}]")}


def encre_gardee_sous_la_nappe(ia: tuple, ib: tuple, region, plan: dict) -> float:
    """La part de son encre de référence que la fenêtre taillée garde dans le rendu RÉEL : la vérification
    que la nappe est tombée où elle a été taillée, et que le reste de la fenêtre est celui de la référence."""
    xs = set(plan["colonnes_de_la_fenetre"])
    reel = sum(v for (x, _y), v in encre_des_pixels(ia, ib, region, plan["rangs"]).items() if x in xs)
    return reel / plan["encre"]


def attendre_le_verdict(nav: Navigateur, cellule: str) -> dict:
    fin = time.monotonic() + DELAI_DU_PILOTE
    lire = f"(document.getElementById({json.dumps(ID_VERDICT)}) || {{}}).textContent || null"
    while time.monotonic() < fin:
        brut = nav.evaluer(lire)
        if brut:
            try:
                return json.loads(brut)
            except json.JSONDecodeError as e:
                refuser(f"[{cellule}] le verdict rendu sous le pilote n'est pas lisible ({e}).")
        time.sleep(0.05)
    refuser(f"[{cellule}] la page n'a écrit aucun verdict sous le pilote en {DELAI_DU_PILOTE} s : "
            "la propriété 8 n'a rien mesuré.")
    raise AssertionError("inatteignable")


def truquer_la_reference(nav: "Navigateur", quoi: str, ici: str, genre: str, arg, oui: bool) -> None:
    """Un geste d'un témoin des contrôles de la référence (`temoin` de la page). Un témoin qui n'a rien pu
    truquer ne prouve rien : la garde REFUSE."""
    sonde = f"window[{json.dumps(SONDE_D_ENCRE)}]"
    if not nav.evaluer(f"{sonde}.temoin({json.dumps(genre)}, {json.dumps(arg)}, {json.dumps(oui)})"):
        refuser(f"{quoi} : le témoin `{ici}` n'a rien pu truquer ({genre}).")


def lignes_partielles(quoi: str, n: str, mesure: dict, lignes: list, truquage, defauts: set) -> None:
    """LE CONTRÔLE DES LIGNES RENDUES : un pixel encré de la région d'un aveu que la ligne de sa rangée ne contient
    pas, élargie de la marge (voir `encre_par_tranche`), fait REFUSER DE CONCLURE en nommant l'aveu et la
    cellule. Son TÉMOIN est une paire truquée (`lignes`, voir `PAIRES_TRUQUEES`) : il n'y note qu'un défaut, qui
    doit être le seul."""
    hors = mesure.get("hors_ligne") or []
    if not hors:
        return
    if truquage:
        defauts.add("hors-ligne")
        return
    xs, ys = [p[0] for p in hors], [p[1] for p in hors]
    refuser(f"{quoi} : LES LIGNES RENDUES DE {AVEUX_PEINTS[n].upper()} ({n}) NE PORTENT PAS SON ENCRE — "
            f"{len(hors)} pixel(s) encré(s) de sa région (cadre x[{min(xs)}..{max(xs)}] y[{min(ys)}..{max(ys)}] de "
            f"la fenêtre) ne tombent pas dans la ligne rendue à laquelle leur rangée est rattachée, élargie de "
            f"{MARGE_D_ENCRE} px ; lignes rendues : {[[round(v, 1) for v in l] for l in lignes]}. Le moteur rend une "
            "ligne en plusieurs fragments (une première lettre `::first-letter` sur l'aveu, par exemple), ou "
            "n'en rend qu'une partie : ses tranches mêleraient des glyphes qui ne sont pas les leurs, et un mot "
            "couvert n'y serait plus vu.")


def mesurer_l_encre(moteur: str, documents: dict, scenarios: list) -> dict:
    """Joue chaque scénario `(nom, feuille de mutation)` dans TOUTES les cellules, avec UN SEUL moteur
    pour tous. Rend, par scénario et par cellule, les manquements des propriétés 1 à 7 lus sur le même
    document (pour dire lesquelles voyaient déjà la mutation) et, par aveu, ses pixels encrés et sa
    région."""
    verifier_le_decodeur()
    Serveur.pages = {"/__mutation__.css": ("", "text/css"), CHEMIN_DE_MIRE: (page_de_mire(), "text/html")}
    for nom, doc in documents.items():
        Serveur.pages[chemin_de_cellule(nom)] = (doc, "text/html")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), partial(Serveur, directory=str(WEB)))
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    sonde = f"window[{json.dumps(SONDE_D_ENCRE)}]"
    resultats, etalonnees = {}, set()
    try:
        # `ignore_cleanup_errors` : un profil qu'un processus mourant écrit encore ne doit pas
        # changer le CODE de sortie — un refus reste un refus, un verdict reste un verdict.
        with tempfile.TemporaryDirectory(prefix="banc-p11-21-k-pixels-", ignore_cleanup_errors=True) as profil:
            nav = Navigateur(moteur, profil)
            try:
                etalonner_le_decodeur(nav, port)
                for nom_s, feuille, truquage in scenarios:
                    Serveur.pages["/__mutation__.css"] = (feuille, "text/css")
                    par_cellule = resultats[nom_s] = {}
                    # Une paire TRUQUÉE n'éprouve que les contrôles : une cellule et une vue suffisent.
                    for (nc, _langue, lg, ht, theme) in (CELLULES[:1] if truquage else CELLULES):
                        nav.commande("Emulation.setDeviceMetricsOverride",
                                     {"width": lg, "height": ht, "deviceScaleFactor": 1, "mobile": False})
                        nav.commande("Page.navigate", {"url": f"http://127.0.0.1:{port}{chemin_de_cellule(nc)}"})
                        verdict = attendre_le_verdict(nav, nc)
                        anciens = juger(verdict, nc)
                        encre, defauts, taille = {}, set(), {}
                        for vue in (VUES_PEINTES[:1] if truquage else VUES_PEINTES):
                            quoi = f"[{nc}] « {nom_s} » vue {'+'.join(vue)}"
                            r = nav.evaluer(f"{sonde} ? {sonde}.vue({json.dumps(list(vue))}) "
                                            ": {refus: 'sonde-absente'}") or {}
                            if r.get("refus"):
                                refuser(f"{quoi} : la page ne se prête pas à la mesure par pixels "
                                        f"({r.get('refus')} {r.get('plage', '')}).")
                            if r.get("fenetre") != [lg, ht]:
                                refuser(f"{quoi} : fenêtre {r.get('fenetre')} au lieu de {lg}x{ht} — "
                                        "la cellule ne serait pas celle qu'elle dit.")
                            noms = json.dumps(list(vue))
                            regions = {n: region_de(r["rects"][n], lg, ht) for n in vue}
                            dx, dy = r["defilement"]
                            # LES PAIRES DE RÉFÉRENCE D'ABORD — UNE PAR AVEU, CHACUN ISOLÉ SEUL : isoler les
                            # deux aveux d'une vue ensemble garderait peints les ANCÊTRES de l'un, et un
                            # ancêtre de l'un peut recouvrir l'autre (la matrice, ancêtre du signe, posée sur
                            # l'aveu de la matrice). Chaque paire est rognée à la région de son aveu, élargie
                            # d'une bande de contrôle, en coordonnées de DOCUMENT (fenêtre + défilement) —
                            # repère étalonné une fois par cellule contre une capture entière. Elles viennent
                            # AVANT la paire réelle, et c'est mesuré (2026-12-06) : défaire l'isolement
                            # laissait un nœud COLLANT (la barre latérale) peint d'un pixel plus bas, sans
                            # qu'aucune géométrie ne bouge — une paire réelle prise avant l'isolement ne se
                            # retrouvait plus à la reprise. Prise après, elle se juge sur une page qui ne bouge
                            # plus ; chaque référence ne lit que son rectangle, et son contrôle la tient.
                            references, paires_de_reference = {}, {}
                            # Un témoin des contrôles de la RÉFÉRENCE ne truque que le premier aveu de la vue ;
                            # un témoin de la paire RÉELLE ne prend aucune référence (il n'en éprouve aucune).
                            # Le témoin de la prémisse prend les références sans les truquer : la nappe s'y taille.
                            ref_truquee = truquage in TRUQUAGES_DE_REFERENCE
                            avec_references = truquage in (None, TRUQUAGE_DE_LA_NAPPE) or ref_truquee
                            for n in (vue if avec_references else ()):
                                if not regions[n]:
                                    continue
                                x0, y0, x1, y1 = regions[n]
                                cadre_r = (max(0, x0 - BANDE_DE_CONTROLE), max(0, y0 - BANDE_DE_CONTROLE),
                                           min(lg, x1 + BANDE_DE_CONTROLE), min(ht, y1 + BANDE_DE_CONTROLE))
                                clip = {"x": cadre_r[0] + dx, "y": cadre_r[1] + dy,
                                        "width": cadre_r[2] - cadre_r[0], "height": cadre_r[3] - cadre_r[1]}
                                seul = json.dumps([n])
                                ici = truquage if (ref_truquee and n == vue[0]) else None
                                nav.evaluer(f"{sonde}.isoler({seul}, true)")
                                if ici == "ref-eteinte":
                                    truquer_la_reference(nav, quoi, ici, "eteint", n, True)
                                if ici == "ref-bande":
                                    # Un point de deux pixels DANS la bande, HORS de la région : à gauche si la
                                    # bande y a la place, sinon à droite.
                                    if x0 - 4 >= cadre_r[0]:
                                        px = x0 - 4
                                    elif x1 + 4 <= cadre_r[2]:
                                        px = x1 + 2
                                    else:
                                        refuser(f"{quoi} : aucune place dans la bande de contrôle pour le témoin.")
                                    truquer_la_reference(nav, quoi, ici, "point", [px, y0], True)
                                nav.evaluer(f"{sonde}.sansEncre({seul}, null)")
                                ref_sans = nav.capturer(clip)
                                if ici == "ref-bande":
                                    truquer_la_reference(nav, quoi, ici, "point", None, False)
                                nav.evaluer(f"{sonde}.avecEncre(null)")
                                ref_avec = nav.capturer(clip)
                                forcer = ici == "ref-etalonnage"
                                if forcer:
                                    truquer_la_reference(nav, quoi, ici, "decale", None, True)
                                ref_entiere = nav.capturer() if (nc not in etalonnees or forcer) else None
                                if forcer:
                                    truquer_la_reference(nav, quoi, ici, "decale", None, False)
                                if ici == "ref-eteinte":
                                    truquer_la_reference(nav, quoi, ici, "eteint", n, False)
                                nav.evaluer(f"{sonde}.isoler({seul}, false)")
                                ra = decoder_png(base64.b64decode(ref_avec), quoi + " (référence)")
                                rb = decoder_png(base64.b64decode(ref_sans), quoi + " (référence)")
                                attendu = (cadre_r[2] - cadre_r[0], cadre_r[3] - cadre_r[1])
                                if ra[:2] != attendu or rb[:2] != attendu:
                                    refuser(f"{quoi} : captures de référence de {ra[:2]} et {rb[:2]} pour un "
                                            f"rectangle de {attendu[0]}x{attendu[1]}.")
                                if ref_entiere is not None:
                                    # L'ÉTALONNAGE DU REPÈRE DU RECTANGLE : la capture rognée doit être, pixel
                                    # pour pixel, le même rectangle d'une capture ENTIÈRE faite au même instant.
                                    ie = decoder_png(base64.b64decode(ref_entiere), quoi + " (étalonnage)")
                                    c_e, c_r = ie[2], ra[2]
                                    for yy in range(attendu[1]):
                                        ligne_e, ligne_r = ie[3][cadre_r[1] + yy], ra[3][yy]
                                        if c_e == c_r and (ligne_e[cadre_r[0] * c_e:cadre_r[2] * c_e]
                                                           == ligne_r[:attendu[0] * c_r]):
                                            continue
                                        if truquage:
                                            defauts.add("ref-etalonnage")
                                            break
                                        refuser(f"{quoi} : LE REPÈRE DES CAPTURES ROGNÉES N'EST PAS CELUI QUI "
                                                f"EST SUPPOSÉ — rangée {cadre_r[1] + yy} différente d'une capture "
                                                "entière du même instant. Les tranches de référence seraient "
                                                "prises ailleurs que sous l'aveu.")
                                    etalonnees.add(nc)
                                # LE CONTRÔLE DE LA PAIRE DE RÉFÉRENCE : dans la bande autour de la région,
                                # rien ne change — l'encre ôtée est celle de l'aveu, et rien d'autre.
                                dehors, ou_r = pixels_hors_des_regions(
                                    ra, rb, [(x0 - cadre_r[0], y0 - cadre_r[1], x1 - cadre_r[0], y1 - cadre_r[1])])
                                if dehors and truquage:
                                    defauts.add("ref-bande")
                                elif dehors:
                                    refuser(f"{quoi} : CONTRÔLE DE RÉFÉRENCE ÉCHOUÉ pour {n} — {dehors} pixel(s) "
                                            f"diffèrent hors de sa région dans la paire isolée (cadre {ou_r} "
                                            "dans le rectangle) : la référence aurait bougé autre chose que "
                                            "l'encre.")
                                references[n] = encre_par_tranche(ra, rb, regions[n], r["lignes"][n],
                                                                  (cadre_r[0], cadre_r[1]))
                                paires_de_reference[n] = (ra, rb, (cadre_r[0], cadre_r[1]))
                                if not dehors:
                                    lignes_partielles(quoi + " (référence)", n, references[n],
                                                      r["lignes"][n], truquage, defauts)
                            # LA NAPPE TAILLÉE, ENTRE LES RÉFÉRENCES ET LA PAIRE RÉELLE : taillée sur la référence de
                            # chaque aveu de texte de la vue, puis posée (la page ne défile pas entre les deux). Son
                            # témoin (`TRUQUAGE_DE_LA_NAPPE`) la taille de même, et la fait poser un pixel plus BAS.
                            if truquage in (None, TRUQUAGE_DE_LA_NAPPE) and PREFIXE_DE_LA_NAPPE_TAILLEE in feuille:
                                for n in vue:
                                    if n not in AVEUX_DE_TEXTE:
                                        continue
                                    plan = tailler_la_nappe(paires_de_reference.get(n, (None, None, None)),
                                                            regions[n] if n in paires_de_reference else None,
                                                            r["lignes"][n])
                                    colonnes = plan.get("colonnes")
                                    if plan["refus"] is None and truquage == TRUQUAGE_DE_LA_NAPPE:
                                        colonnes = [[x, haut + 1, bas + 1] for (x, haut, bas) in colonnes]
                                    if plan["refus"] is None and not nav.evaluer(
                                            f"{sonde}.tailler({json.dumps(n)}, {json.dumps(colonnes)})"):
                                        plan = {"refus": "la page n'a pas posé la nappe taillée"}
                                    taille[n] = plan
                            avec = nav.capturer()
                            t = json.dumps(None if ref_truquee else truquage)
                            if not nav.evaluer(f"{sonde}.sansEncre({noms}, {t})"):
                                refuser(f"{quoi} : la paire truquée `{truquage}` n'a pas pu décaler la page.")
                            sans = nav.capturer()
                            if not nav.evaluer(f"{sonde}.avecEncre({t})"):
                                refuser(f"{quoi} : la paire truquée `{truquage}` n'a pas pu décaler la page.")
                            # LA REPRISE VIENT EN DERNIER : l'encre rendue, la capture doit être redevenue
                            # identique à l'octet à la première.
                            reprise = nav.capturer()
                            ia = decoder_png(base64.b64decode(avec), quoi)
                            ib = decoder_png(base64.b64decode(sans), quoi)
                            if ia[:2] != (lg, ht) or ib[:2] != (lg, ht):
                                refuser(f"{quoi} : captures de {ia[:2]} et {ib[:2]} pour une fenêtre de "
                                        f"{lg}x{ht}.")
                            defauts_paire = defauts_de_la_paire(avec, reprise, ia, ib, regions)
                            for genre, motif in defauts_paire:
                                if not truquage:
                                    refuser(f"{quoi} : {motif}")
                                defauts.add(genre)
                            for n in vue:
                                mesure = encre_par_tranche(ia, ib, regions[n], r["lignes"][n])
                                if taille.get(n, {}).get("refus", True) is None:
                                    taille[n]["garde_reelle"] = encre_gardee_sous_la_nappe(ia, ib, regions[n], taille[n])
                                # Une paire qui a bougé n'a plus de rangées encrées qui se lisent : son propre
                                # contrôle l'a déjà relevée, et lui seul doit parler.
                                if not defauts_paire:
                                    lignes_partielles(quoi, n, mesure, r["lignes"][n], truquage, defauts)
                                ref = references.get(n)
                                if ref is not None and ref["masse"] == 0 and mesure["masse"] > 0 and truquage:
                                    defauts.add("ref-eteinte")
                                elif ref is not None and ref["masse"] == 0 and mesure["masse"] > 0:
                                    refuser(f"{quoi} : le rendu de RÉFÉRENCE de {n} n'a AUCUNE encre là où le "
                                            f"rendu réel en montre ({mesure['masse']:.1f}) — l'isolement a "
                                            "éteint l'aveu lui-même, et ses tranches ne se jugent plus.")
                                fond = None
                                if regions[n]:
                                    x0, y0, x1, y1 = regions[n]
                                    fond = hashlib.sha256(b"".join(
                                        ib[3][yy][x0 * ib[2]:x1 * ib[2]] for yy in range(y0, y1))).hexdigest()
                                encre[n] = {"masse": mesure["masse"], "tranches": mesure["tranches"],
                                            "net": mesure["net"],
                                            "reference": ref["tranches"] if ref else {},
                                            "net_reference": ref["net"] if ref else {},
                                            "plancher": PLANCHERS_D_ENCRE[theme][n], "fond": fond,
                                            "lignes": r["lignes"][n],
                                            "region": regions[n], "defilement": r["defilement"]}
                        par_cellule[nc] = {"anciens": anciens, "encre": encre, "defauts": defauts, "taille": taille}
            finally:
                nav.fermer()
    finally:
        httpd.shutdown()
        httpd.server_close()
    return resultats


def tranches_recouvertes(m: dict) -> list:
    """Les tranches d'un aveu qui portent de l'encre dans le rendu de RÉFÉRENCE et n'en gardent pas
    `PART_DE_TRANCHE` dans le rendu réel : la PART de l'aveu qu'un nœud peint par-dessus a éteinte."""
    return sorted(t for t, r in m["reference"].items()
                  if r > 0 and m["tranches"].get(t, 0.0) < PART_DE_TRANCHE * r)


def tranches_sous_le_seuil(n: str, m: dict) -> list:
    """Exigence 1 du seuil de lisibilité (voir `SEUIL_DE_CONTRASTE`) : les tranches d'un aveu de TEXTE qui
    GARDENT leur part de masse (une tranche qui l'a perdue est déjà « recouverte », et c'est le seul juge de ce
    cas-là), dont la référence montre un pixel à la porte ou plus, et le rendu réel aucun au seuil. Les deux
    jugements sont ainsi DISJOINTS : un recouvrement opaque relève des tranches recouvertes, un voile qui laisse
    la masse mais ôte la lisibilité relève de celui-ci — chacun a son témoin, et le retirer fait refuser."""
    if n not in AVEUX_DE_TEXTE:
        return []
    porte, seuil = math.log(PORTE_DE_CONTRASTE), math.log(SEUIL_DE_CONTRASTE)
    return sorted(t for t, v in m["net_reference"].items()
                  if v >= porte and m["net"].get(t, 0.0) < seuil
                  and m["tranches"].get(t, 0.0) >= PART_DE_TRANCHE * m["reference"].get(t, 0.0))


def contraste_median(m: dict) -> float:
    """Le rapport médian, sur les tranches encrées de la référence, de leur pixel le plus net (1 sans tranche)."""
    nets = sorted(m["net_reference"].get(t, 0.0) for t, r in m["reference"].items() if r > 0)
    return math.exp(nets[len(nets) // 2]) if nets else 1.0


def texte_pali(n: str, m: dict) -> bool:
    """Exigence 2 du seuil de lisibilité : un aveu de TEXTE dont la référence a des tranches et dont le
    contraste médian n'atteint pas le seuil."""
    return n in AVEUX_DE_TEXTE and bool(m["reference"]) and contraste_median(m) < SEUIL_DE_CONTRASTE


def aveux_sans_encre(encre: dict) -> list:
    """Les aveux dont l'encre n'atteint pas l'écran : sous leur plancher (toujours positif, propre au
    thème de la cellule), OU dont une tranche au moins a perdu plus que sa part (`tranches_recouvertes`),
    OU — aveux de texte — sous le seuil de lisibilité (`tranches_sous_le_seuil`, `texte_pali`)."""
    return [n for n in AVEUX_PEINTS
            if encre[n]["masse"] < encre[n]["plancher"] or tranches_recouvertes(encre[n])
            or tranches_sous_le_seuil(n, encre[n]) or texte_pali(n, encre[n])]


def juger_l_encre(encre: dict, cellule: str) -> list:
    """Propriété 8 pour UNE cellule. Chaque manquement nomme l'aveu, la cellule (donc le thème) et la
    région ; une part recouverte nomme aussi ses tranches, en abscisses de la fenêtre."""
    manques = []
    for n in aveux_sans_encre(encre):
        m = encre[n]
        region, plancher = m["region"], m["plancher"]
        ou = (f"région x[{region[0]}..{region[2]}] y[{region[1]}..{region[3]}] de la fenêtre, "
              f"défilement y={m['defilement'][1]:.0f}" if region else
              "AUCUNE région dans la fenêtre — rectangle vide ou hors de l'écran une fois centré")
        if m["masse"] < plancher:
            etat = ("AUCUN pixel ne change quand son texte perd son encre" if m["masse"] == 0 else
                    f"sa masse d'encre n'est que de {m['masse']:.1f}, sous le plancher de {plancher} — ce qui "
                    "change quand son texte perd son encre est trop peu, ou trop peu contrasté, pour se lire")
            manques.append(
                f"(8) {AVEUX_PEINTS[n].upper()} — SON ENCRE N'ATTEINT PAS L'ÉCRAN [{cellule}] : {etat} "
                f"({ou}). Il est RECOUVERT — un nœud peint par-dessus, opaque ou translucide, quel que soit "
                "son `pointer-events` — ou peint sans encre lisible : ce que l'écran montre là ne le dit plus."
            )
        trouees = tranches_recouvertes(m)
        if trouees:
            def abscisses(t):
                g, h, d, b = m["lignes"][t[0]]
                largeur = (b - h) * FRACTION_DE_LIGNE_PAR_TRANCHE
                return (f"ligne {t[0] + 1} x[{g + t[1] * largeur:.0f}..{min(d, g + (t[1] + 1) * largeur):.0f}] "
                        f"({m['tranches'].get(t, 0.0):.1f} sur {m['reference'][t]:.1f})")
            manques.append(
                f"(8) {AVEUX_PEINTS[n].upper()} — UNE PART DE SON ENCRE EST RECOUVERTE [{cellule}] : "
                f"{len(trouees)} tranche(s) sur {len(m['reference'])} gardent moins de "
                f"{PART_DE_TRANCHE:g} de la masse qu'elles montrent quand rien n'est peint par-dessus — "
                + " ; ".join(abscisses(t) for t in trouees[:6]) + (" ; …" if len(trouees) > 6 else "")
                + f" ({ou}). Un mot couvert suffit à changer ce qu'un aveu dit."
            )
        voilees = tranches_sous_le_seuil(n, m)
        if voilees:
            def net_de(t):
                g, h, d, b = m["lignes"][t[0]]
                largeur = (b - h) * FRACTION_DE_LIGNE_PAR_TRANCHE
                return (f"ligne {t[0] + 1} x[{g + t[1] * largeur:.0f}..{min(d, g + (t[1] + 1) * largeur):.0f}] "
                        f"{math.exp(m['net'].get(t, 0.0)):.2f}:1 (référence {math.exp(m['net_reference'][t]):.2f}:1)")
            manques.append(
                f"(8) {AVEUX_PEINTS[n].upper()} — SOUS LE SEUIL DE LISIBILITÉ [{cellule}] : {len(voilees)} tranche(s) "
                f"qui, rien par-dessus, montrent au moins {PORTE_DE_CONTRASTE:.2f}:1 n'atteignent plus "
                f"{SEUIL_DE_CONTRASTE:g}:1 (norme pour un texte courant) — "
                + " ; ".join(net_de(t) for t in voilees[:6]) + (" ; …" if len(voilees) > 6 else "")
                + f" ({ou}). Un voile, même léger, qui fait passer l'aveu sous la norme l'éteint pour une "
                "partie de ses lecteurs."
            )
        if texte_pali(n, m):
            manques.append(
                f"(8) {AVEUX_PEINTS[n].upper()} — SON ENCRE EST PÂLE [{cellule}] : rien par-dessus, le pixel le plus "
                f"net de ses tranches vaut {contraste_median(m):.2f}:1 en médiane, sous les {SEUIL_DE_CONTRASTE:g}:1 "
                f"de la norme pour un texte courant ({ou}). L'aveu est peint, mais trop pâle pour se lire."
            )
    return manques


def ecarts_de_scenario(nom: str, cellule: str, encre: dict, attendus: set, deja_sans_encre: set) -> list:
    """Ce qu'un scénario de recouvrement DÉMENT de son attente dans une cellule : un aveu attendu
    rouge resté vert (recouvrement non vu), ou un aveu attendu vert devenu rouge (frontière fausse).
    Liste vide = l'attente est tenue. Éprouvée sur des mesures fabriquées par `eprouver_les_juges`."""
    vus = set(aveux_sans_encre(encre))
    manquants = attendus - vus
    en_trop = vus - attendus - deja_sans_encre
    ecarts = []

    def etat(n):
        m = encre[n]
        return (f"{n}={m['masse']:.1f} (plancher {m['plancher']}, "
                f"{len(tranches_recouvertes(m))} tranche(s) sur {len(m['reference'])} recouverte(s))")
    if manquants:
        ecarts.append(
            f"« {nom} » (propriété 8) DANS LA CELLULE `{cellule}` — encre attendue ABSENTE de "
            f"{', '.join(sorted(manquants))}, et la garde y mesure pourtant "
            + ", ".join(etat(n) for n in sorted(manquants))
            + " : un recouvrement injecté n'a pas été vu.")
    if en_trop:
        ecarts.append(
            f"« {nom} » (propriété 8) DANS LA CELLULE `{cellule}` — attendue SANS EFFET sur "
            f"{', '.join(sorted(en_trop))}, qu'elle accuse pourtant ("
            + ", ".join(etat(n) for n in sorted(en_trop))
            + ") : la frontière de la propriété n'est pas où elle le dit.")
    return ecarts


def premisses_de_la_nappe_taillee(nom: str, cellule: str, taille: dict, aveux: tuple = AVEUX_DE_TEXTE) -> list:
    """LA PRÉMISSE D'UN SCÉNARIO À NAPPE TAILLÉE, VÉRIFIÉE AVANT DE LE JUGER : pour chaque aveu de texte, une
    fenêtre a été taillée sur la référence (voir `tailler_la_nappe`) — elle y garde, PRÉVU, moins de la moitié de
    son encre et plus du quart (`GARDE_PREVUE`) — et le rendu RÉEL en garde la part prévue, à
    `ECART_ADMIS_A_LA_POSE` près : la nappe est tombée où elle a été taillée, et le reste de la fenêtre est celui
    de la référence. La part MESURÉE n'est donc tenue qu'à cet écart près de la prévue, pas aux bornes. Une
    prémisse non tenue est un REFUS qui nomme sa cause, jamais un passage : le scénario n'aurait rien jugé.
    Liste vide = la prémisse est tenue. `aveux` : ceux dont la prémisse est exigée — tous les aveux de texte
    pour un scénario ; ceux de la seule vue jouée pour le témoin de la prémisse (voir `PAIRES_TRUQUEES`). Ses
    branches sont éprouvées sur des mesures fabriquées (voir `eprouver_la_nappe_taillee`)."""
    manques = []
    for n in aveux:
        plan = taille.get(n) or {"refus": "aucune nappe n'a été taillée pour cet aveu"}
        if plan["refus"] is not None:
            cause = plan["refus"]
        elif "garde_reelle" not in plan:
            cause = "le rendu réel n'a pas été mesuré sous la nappe taillée"
        elif abs(plan["garde_reelle"] - plan["garde_prevue"]) > ECART_ADMIS_A_LA_POSE:
            cause = (f"la nappe n'est pas tombée où elle a été taillée — la fenêtre x[{plan['x'][0]}..{plan['x'][1]}] "
                     f"garde {plan['garde_reelle']:.3f} de son encre dans le rendu réel, {plan['garde_prevue']:.3f} "
                     f"prévu sur la référence (écart admis {ECART_ADMIS_A_LA_POSE:g})")
        else:
            continue
        manques.append(
            f"« {nom} » — PRÉMISSE NON TENUE DANS LA CELLULE `{cellule}`, {AVEUX_PEINTS[n]} ({n}) : {cause}. Ni un "
            "vert ni un rouge n'y prouverait rien : la nappe ne retire pas, par construction, plus de la moitié de "
            "l'encre d'une fenêtre en laissant le reste intact.")
    return manques


def manquements_de_cellule(verdict: dict, encre: dict, cellule: str) -> list:
    """LE VERDICT D'UNE CELLULE : propriétés 1 à 7 sur ce que le moteur a peint, PUIS la 8 sur son
    encre. Éprouvé par `eprouver_les_juges` : sans la 8, une encre nulle n'y serait pas accusée."""
    return juger(verdict, cellule) + juger_l_encre(encre, cellule)


def eprouver_la_nappe_taillee() -> list:
    """LA PRÉMISSE ET LA TAILLE DE LA NAPPE, ÉPROUVÉES SUR DES MESURES FABRIQUÉES. Le rendu réel n'exerce que le
    sens « prémisse tenue » de `premisses_de_la_nappe_taillee` (son témoin, dans `PAIRES_TRUQUEES`, n'exerce que
    la nappe tombée ailleurs) et n'offre à `tailler_la_nappe` que des fenêtres déjà admissibles : une branche
    retirée, ou une borne déplacée, y laisserait la garde verte. Rend la liste des défauts. Les parts, les écarts
    et les textes attendus sont écrits ICI, en dur — jamais dérivés des constantes jugées.

    LA PRÉMISSE, sur des plans fabriqués d'une part prévue de 0,35 : un plan refusé, un rendu réel non mesuré, un
    écart de 0,0205 au-dessus puis au-dessous de la prévue donnent chacun une ligne qui nomme sa cause ; un écart
    de 0,0195, d'un côté comme de l'autre, n'en donne aucune.

    LA TAILLE, sur des paires synthétiques : une ligne de 50 x 20 px, donc cinq fenêtres de 10 px (trois
    intérieures), encre noire sur fond blanc, chaque pixel encré portant la même encre. Dans une colonne de n
    pixels encrés, la coupe la plus proche des 0,65 couvre 13 pixels sur 20, 1 sur 2, 1 sur 1, 2 sur 5, 5 sur 7 :
    une fenêtre composée de ces colonnes garde une part prévue qu'on lit d'avance, en fraction exacte.
      (i)   toutes les colonnes à 20 pixels : chaque fenêtre garde 7/20 ; la première intérieure est retenue ;
      (ii)  seule la fenêtre du milieu encrée : aucune n'a deux voisines encrées, refus dit ;
      (iii) la fenêtre du milieu à 20 pixels par colonne, ses voisines portant 116 puis 124 pixels pour ses 200 :
            0,58 de son encre fait refuser, 0,62 la fait retenir — `ENCRE_DES_VOISINES` épinglée des deux côtés ;
      (iv)  part prévue 8/34 (6 colonnes d'un pixel, 4 de 7) : refus ; 12/46 (4 d'un pixel, 6 de 7) : retenue ;
            12/26 (8 colonnes de 2, 2 de 5) : refus ; 14/32 (6 de 2, 4 de 5) : retenue — chaque borne de
            `GARDE_PREVUE` épinglée des deux côtés, à quelques centièmes."""
    defauts = []
    # --- LA PRÉMISSE.
    def plan(**champs) -> dict:
        return dict({"refus": None, "x": (10, 20), "garde_prevue": 0.35}, **champs)
    for quoi, fabrique, cause in (
            ("un plan refusé", plan(refus="cause fabriquée du refus"), "cause fabriquée du refus"),
            ("un rendu réel non mesuré", plan(), "le rendu réel n'a pas été mesuré sous la nappe taillée"),
            ("un écart de 0,0205 au-dessus de la prévue", plan(garde_reelle=0.3705),
             "la nappe n'est pas tombée où elle a été taillée"),
            ("un écart de 0,0205 au-dessous de la prévue", plan(garde_reelle=0.3295),
             "la nappe n'est pas tombée où elle a été taillée")):
        lignes = premisses_de_la_nappe_taillee("épreuve", "épreuve", {n: fabrique for n in AVEUX_DE_TEXTE})
        if len(lignes) != len(AVEUX_DE_TEXTE) or not all(
                "PRÉMISSE NON TENUE" in ligne and cause in ligne for ligne in lignes):
            defauts.append(f"la prémisse de la nappe taillée rend {len(lignes)} ligne(s) sur {len(AVEUX_DE_TEXTE)} "
                           f"attendues pour {quoi}, ou n'y nomme pas la cause « {cause} »")
    for reelle in (0.3695, 0.3305):
        lignes = premisses_de_la_nappe_taillee("épreuve", "épreuve",
                                               {n: plan(garde_reelle=reelle) for n in AVEUX_DE_TEXTE})
        if lignes:
            defauts.append(f"la prémisse de la nappe taillée refuse un écart de 0,0195 (part réelle {reelle}, prévue "
                           "0,35), qu'elle doit admettre")
    # --- LA TAILLE, SUR DES PAIRES SYNTHÉTIQUES.
    largeur, hauteur = 50, 20
    def paire(colonnes: list) -> tuple:
        """`colonnes` : le nombre de pixels encrés de chaque colonne, depuis le haut de la ligne."""
        encree = [bytearray(b"\xff" * (largeur * 3)) for _ in range(hauteur)]
        for x, n in enumerate(colonnes):
            for y in range(n):
                encree[y][x * 3:x * 3 + 3] = b"\x00\x00\x00"
        fond = tuple(bytes(b"\xff" * (largeur * 3)) for _ in range(hauteur))
        return ((largeur, hauteur, 3, tuple(bytes(r) for r in encree)), (largeur, hauteur, 3, fond), (0, 0))
    def fenetre(*parts) -> list:
        """Une fenêtre de 10 colonnes : `parts` = (nombre de colonnes, pixels par colonne), dans l'ordre."""
        cols = [n for (nb, n) in parts for _ in range(nb)]
        assert len(cols) == 10
        return cols
    def voisine(pixels: int) -> list:
        """Une fenêtre voisine portant `pixels` pixels encrés, colonne après colonne."""
        return [min(hauteur, max(0, pixels - 20 * i)) for i in range(10)]
    vide, pleine = [0] * 10, fenetre((10, 20))
    lignes_synth, region = [(0, 0, largeur, hauteur)], (0, 0, largeur, hauteur)
    for quoi, colonnes, attendu in (
            ("(i) toutes les colonnes à 20 pixels", pleine * 5, (1, 7 / 20)),
            ("(ii) seule la fenêtre du milieu encrée", vide * 2 + pleine + vide * 2,
             "3 fenêtre(s) intérieure(s) de la première ligne, 0 encadrée(s)"),
            ("(iii) voisines à 0,58 de l'encre de la fenêtre du milieu",
             vide + voisine(116) + pleine + voisine(116) + vide,
             "3 fenêtre(s) intérieure(s) de la première ligne, 0 encadrée(s)"),
            ("(iii) voisines à 0,62 de l'encre de la fenêtre du milieu",
             vide + voisine(124) + pleine + voisine(124) + vide, (2, 7 / 20)),
            ("(iv) part prévue 8/34, sous la borne basse", fenetre((6, 1), (4, 7)) * 5,
             "3 fenêtre(s) intérieure(s) de la première ligne, 3 encadrée(s)"),
            ("(iv) part prévue 12/46, au-dessus de la borne basse", fenetre((4, 1), (6, 7)) * 5, (1, 12 / 46)),
            ("(iv) part prévue 12/26, au-dessus de la borne haute", fenetre((8, 2), (2, 5)) * 5,
             "3 fenêtre(s) intérieure(s) de la première ligne, 3 encadrée(s)"),
            ("(iv) part prévue 14/32, sous la borne haute", fenetre((6, 2), (4, 5)) * 5, (1, 14 / 32))):
        rendu = tailler_la_nappe(paire(colonnes), region, lignes_synth)
        if isinstance(attendu, str):
            if rendu["refus"] is None or attendu not in rendu["refus"]:
                defauts.append(f"la taille de la nappe {quoi} devait refuser en disant « {attendu} », et rend "
                               + (f"la fenêtre {rendu['fenetre']} (part prévue {rendu['garde_prevue']:.4f})"
                                  if rendu["refus"] is None else f"« {rendu['refus']} »"))
        elif (rendu["refus"] is not None or rendu["fenetre"] != attendu[0]
              or abs(rendu["garde_prevue"] - attendu[1]) > 1e-9 or len(rendu["colonnes"]) != 10):
            defauts.append(f"la taille de la nappe {quoi} devait retenir la fenêtre {attendu[0]} (part prévue "
                           f"{attendu[1]:.4f}, 10 colonnes couvertes), et rend "
                           + (f"« {rendu['refus']} »" if rendu["refus"] is not None else
                              f"la fenêtre {rendu['fenetre']} (part prévue {rendu['garde_prevue']:.4f}, "
                              f"{len(rendu['colonnes'])} colonnes)"))
    return defauts


def eprouver_les_juges(verdict_sain: dict, cellule: str) -> list:
    """LES JUGES DE LA PROPRIÉTÉ 8, ÉPROUVÉS SUR DES MESURES FABRIQUÉES, AVANT TOUT VERDICT. Les
    scénarios réels n'exercent qu'un sens de chaque branche (un recouvrement vu, une frontière
    tenue) : une branche retirée y laisserait la garde verte. Rend la liste des juges pris en défaut.
    Trois mesures : encre PLEINE (masse au double du plancher, chaque tranche entière), encre NULLE, et
    encre TROUÉE — masse au double du plancher, mais une tranche sur deux éteinte : seule la branche des
    tranches peut l'accuser, et elle doit le faire dans un scénario comme dans le verdict."""
    def encre(facteur: float, trouee: bool = False, net: float = 6.0, net_ref: float = 6.0) -> dict:
        reference = {(0, 0): 10.0, (0, 1): 10.0}
        # TROUÉE : la seconde tranche ne garde qu'un dixième de sa masse, mais son pixel le plus net reste
        # entier — seule la branche des tranches recouvertes peut l'accuser.
        tranches = ({(0, 0): 10.0, (0, 1): 1.0} if trouee else {t: 10.0 * min(facteur, 1.0) for t in reference})
        return {n: {"masse": PLANCHERS_D_ENCRE[THEME_DES_EPREUVES][n] * facteur, "tranches": tranches,
                    "net": {t: math.log(net) for t in tranches if tranches[t] > 0},
                    "reference": reference, "net_reference": {t: math.log(net_ref) for t in reference},
                    "plancher": PLANCHERS_D_ENCRE[THEME_DES_EPREUVES][n],
                    "lignes": [(0, 0, 40, 20)], "region": (0, 0, 1, 1), "defilement": [0, 0]}
                for n in AVEUX_PEINTS}
    pleine, nulle, trouee, tous = encre(2.0), encre(0.0), encre(2.0, trouee=True), set(AVEUX_PEINTS)
    # VOILÉE : masse et tranches entières, référence à 6:1, rendu réel à 4:1 — seule l'exigence 1 du seuil
    # peut l'accuser. PÂLE : référence ET rendu à 4:1 — seule l'exigence 2. Aveux de texte seulement.
    voilee, pale, texte = encre(2.0, net=4.0), encre(2.0, net=4.0, net_ref=4.0), set(AVEUX_DE_TEXTE)
    defauts = []
    if ecarts_de_scenario("épreuve", cellule, nulle, set(), set()) == []:
        defauts.append("une encre NULLE dans un scénario attendu VERT n'est pas relevée (« en trop »)")
    if ecarts_de_scenario("épreuve", cellule, pleine, tous, set()) == []:
        defauts.append("une encre PLEINE dans un scénario attendu ROUGE n'est pas relevée (« manquants »)")
    if ecarts_de_scenario("épreuve", cellule, pleine, set(), set()) != [] \
            or ecarts_de_scenario("épreuve", cellule, nulle, tous, set()) != [] \
            or ecarts_de_scenario("épreuve", cellule, trouee, tous, set()) != []:
        defauts.append("une attente TENUE est relevée comme démentie")
    if ecarts_de_scenario("épreuve", cellule, nulle, set(), tous) != []:
        defauts.append("un aveu déjà sans encre sur l'arbre sain est relevé dans un scénario vert")
    if ecarts_de_scenario("épreuve", cellule, trouee, set(), set()) == []:
        defauts.append("une encre TROUÉE (masse au-dessus du plancher, une tranche éteinte) dans un scénario "
                       "attendu VERT n'est pas relevée : la branche des tranches ne compterait pas")
    for nom_m, mesure in (("VOILÉE", voilee), ("PÂLE", pale)):
        if ecarts_de_scenario("épreuve", cellule, mesure, set(), set()) == []:
            defauts.append(f"une encre {nom_m} dans un scénario attendu VERT n'est pas relevée : une exigence du "
                           "seuil de lisibilité ne compterait pas")
        if ecarts_de_scenario("épreuve", cellule, mesure, texte, set()) != []:
            defauts.append(f"une encre {nom_m} est relevée sur un aveu qui n'est pas de texte, ou une attente "
                           "tenue est relevée comme démentie")
    for nom_m, mesure, attendus in (("NULLE", nulle, tous), ("TROUÉE", trouee, tous),
                                    ("VOILÉE", voilee, texte), ("PÂLE", pale, texte)):
        huit = [m for m in manquements_de_cellule(verdict_sain, mesure, cellule) if m.startswith("(8)")]
        if len({m.split(" — ")[0] for m in huit}) != len(attendus):
            defauts.append(f"le verdict d'une cellule accuse {len({m.split(' — ')[0] for m in huit})} aveu(x) "
                           f"par la propriété 8 sur les {len(attendus)} attendus quand leur encre est {nom_m} : "
                           "la propriété 8 ne compterait pas dans le verdict")
    defauts.extend(eprouver_la_nappe_taillee())
    return [f"JUGE PRIS EN DÉFAUT — {d}." for d in defauts]


# =====================================================================================
# 5. LES PROPRIÉTÉS 1 À 7, LUES SUR CE QUE LE MOTEUR A PEINT
# =====================================================================================
def juger(v: dict, cellule: str = "") -> list:
    """Rend la liste des manquements D'UNE CELLULE. Une liste VIDE est un vert ; un verdict que la
    page n'a pas su rendre est un REFUS, pas un vert."""
    ou = f"[{cellule}] " if cellule else ""

    def refuser_ici(motif: str) -> None:
        refuser(ou + motif)

    if v.get("refus"):
        refuser_ici(f"la page a refusé de se mesurer : {v.get('refus')} "
                    f"{v.get('message', '') or v.get('hote', '')}")
    manques = []

    # LE ROGNAGE PAR UNE FORME EST NOMMÉ, ET IL FAIT REFUSER — JAMAIS VERDIR. Voir la sonde
    # `rognageParForme` : aucune géométrie du document ne reflète un `clip-path`/`clip`, mesuré le
    # 2026-08-31 (`getBoundingClientRect` inchangé sous `inset(100%)`). La garde ne rejoue donc pas
    # une géométrie de forme arbitraire — ce serait la grammaire que ce fichier refuse — mais elle
    # ne se tait pas non plus : elle dit qu'elle ne sait plus mesurer, et sur QUEL nœud.
    for chemin, quoi in (
        (("aveu", "forme"), "l'aveu de la matrice"),
        (("signe", "forme"), "la marque de sous-compte de la matrice"),
        (("alertes", "aveuPage", "forme"), "l'aveu de page incomplète des alertes"),
        (("alertes", "compte", "forme"), "la marque du compte incomplet"),
    ):
        n = v
        for cle in chemin:
            n = (n or {}).get(cle) if isinstance(n, dict) else None
        if n:
            refuser_ici(
                f"{quoi} est ROGNÉ PAR UNE FORME : {n}. Ce que peint réellement une forme, "
                "aucune géométrie du document ne le dit — MESURÉ le 2026-08-31 : sous "
                "`clip-path: inset(100%)` la boîte rendue est IDENTIQUE (853,03 x 46,5 avant "
                "comme après), et ni le masquage, ni l'encre, ni le débordement ne bougent. "
                "Juger cela demanderait de rejouer une géométrie de forme ARBITRAIRE — la "
                "grammaire que cette garde refuse. Elle ne verdit donc pas : elle dit qu'elle "
                "ne mesure plus."
            )

    a = v["aveu"]
    if a["masque"]:
        manques.append(f"(1) L'AVEU N'EST PAS PEINT : {a['masque']}. Le nœud est pourtant "
                       "dans le document — c'est exactement ce qu'un verdict de RANG laisse passer.")
    if a["encre"]:
        manques.append(f"(1) L'AVEU EST PEINT SANS ENCRE VISIBLE : {a['encre']}. Le rectangle "
                       "est plein, le nœud est opaque, et il n'y a rien à lire.")
    if a["texte"] == 0:
        manques.append("(1) l'aveu ne porte AUCUN texte : un rectangle sans phrase n'avoue rien.")
    if a["boite"]["l"] <= 0 or a["boite"]["ht"] <= 0:
        manques.append(f"(1) l'aveu est de rectangle VIDE ({a['boite']['l']}x{a['boite']['ht']}) : "
                       "il occupe zéro pixel, donc il ne se lit pas.")
    if a["docG"] + a["boite"]["l"] <= 0 or a["docH"] + a["boite"]["ht"] <= 0:
        manques.append(f"(1) l'aveu est REPOUSSÉ hors du document (coin {a['docG']}, {a['docH']}) : "
                       "présent dans l'arbre, absent de l'écran.")

    c = v["premiereCellule"]
    if c is None:
        refuser_ici("aucune cellule de données n'a été peinte : la propriété 2 (« au-dessus de "
                "la première ligne ») n'a pas de repère, et la garde ne devine pas.")
    elif a["boite"]["b"] > c["h"] + 0.5:
        manques.append(
            f"(2) L'AVEU N'EST PAS PEINT AU-DESSUS de la première cellule : son bord bas est "
            f"à y={a['boite']['b']:.1f}, le bord haut de la cellule à y={c['h']:.1f}. Le RANG "
            "dans le document ne dit rien de la position peinte, et c'est ce défaut-là."
        )

    s = v["signe"]
    if not s["present"]:
        refuser_ici("le signe de sous-compte n'a pas été peint dans la cellule fabriquée : "
                "la propriété 3 n'a pas de sujet.")
    if s["masque"]:
        manques.append(f"(3) la marque de sous-compte n'est pas peinte : {s['masque']}.")
    elif s["boite"] is None or s["boite"]["l"] <= 0:
        manques.append("(3) la marque de sous-compte a un rectangle peint VIDE : le nombre "
                       "se lit alors comme un compte, pas comme un minorant.")
    elif s["coupe"]:
        d = s["coupe"]
        manques.append(
            f"(3) LA MARQUE EST COUPÉE par un débordement : rognée par `{d['par']}` "
            f"(overflow {d['overflow']}), clip x[{d['clip']['g']:.1f}..{d['clip']['d']:.1f}] "
            f"y[{d['clip']['h']:.1f}..{d['clip']['b']:.1f}], marque "
            f"x[{d['coupe']['g']:.1f}..{d['coupe']['d']:.1f}] "
            f"y[{d['coupe']['h']:.1f}..{d['coupe']['b']:.1f}]. Un « ≥ » à moitié rogné rend "
            "le nombre PIRE que sans marque : il paraît exact."
        )

    # =================================================================================
    # `P11.21-l` — LES DEUX AVEUX JUMEAUX DE LA VUE DES ALERTES (propriétés 4 à 7)
    # =================================================================================
    al = v.get("alertes")
    if al is None:
        refuser_ici("la page n'a rendu aucune mesure pour la vue des alertes : les propriétés 4 à 7 "
                "n'ont pas de sujet, et un vert sans elles serait un vert sur rien.")
    ligne = al["premiereLigne"]
    if ligne is None:
        refuser_ici("aucune ligne d'alerte n'a été peinte : les propriétés 5 et 7 (« au-dessus de la "
                "première ligne ») n'ont pas de repère, et la garde ne devine pas.")

    # --- (4) L'AVEU DE PAGE INCOMPLÈTE EST-IL PEINT ? Mêmes cinq sondes que la propriété 1.
    p = al["aveuPage"]
    if p["masque"]:
        manques.append(f"(4) L'AVEU DE PAGE INCOMPLÈTE DES ALERTES N'EST PAS PEINT : {p['masque']}. "
                       "Le nœud est pourtant en tête du corps — c'est exactement ce qu'un verdict "
                       "de RANG laisse passer.")
    if p["encre"]:
        manques.append(f"(4) L'AVEU DE PAGE INCOMPLÈTE EST PEINT SANS ENCRE VISIBLE : {p['encre']}. "
                       "Le rectangle est plein, le nœud est opaque, et il n'y a rien à lire.")
    if p["texte"] == 0:
        manques.append("(4) l'aveu de page incomplète ne porte AUCUN texte : un rectangle sans "
                       "phrase n'avoue rien.")
    if p["boite"]["l"] <= 0 or p["boite"]["ht"] <= 0:
        manques.append(f"(4) l'aveu de page incomplète est de rectangle VIDE "
                       f"({p['boite']['l']}x{p['boite']['ht']}) : il occupe zéro pixel.")
    if p["docG"] + p["boite"]["l"] <= 0 or p["docH"] + p["boite"]["ht"] <= 0:
        manques.append(f"(4) l'aveu de page incomplète est REPOUSSÉ hors du document (coin "
                       f"{p['docG']}, {p['docH']}) : présent dans l'arbre, absent de l'écran.")

    # --- (5) EST-IL PEINT AVANT CE QU'IL QUALIFIE ? Le module écrit lui-même sa raison : il doit
    #     être lu AVANT le compte, sans quoi le nombre a déjà été pris pour une population.
    t = al["tete"]
    if p["boite"]["b"] > t["h"] + 0.5:
        manques.append(
            f"(5) L'AVEU DE PAGE INCOMPLÈTE N'EST PAS PEINT AU-DESSUS DU COMPTE QU'IL QUALIFIE : "
            f"son bord bas est à y={p['boite']['b']:.1f}, le bord haut de l'en-tête du compte à "
            f"y={t['h']:.1f}. Le RANG dans le document ne dit rien de la position peinte."
        )
    if p["boite"]["b"] > ligne["h"] + 0.5:
        manques.append(
            f"(5) L'AVEU DE PAGE INCOMPLÈTE N'EST PAS PEINT AU-DESSUS DE LA PREMIÈRE LIGNE : son "
            f"bord bas est à y={p['boite']['b']:.1f}, le bord haut de la première ligne à "
            f"y={ligne['h']:.1f}. Un démenti rencontré APRÈS les lignes est rencontré après que "
            "le lecteur a compté."
        )

    # --- (6) LA MARQUE DU COMPTE INCOMPLET EST-ELLE PEINTE ? C'est le plus fragile des quatre
    #     aveux : sa marque est la QUEUE d'une étiquette, et un rognage la coupe en laissant le
    #     NOMBRE parfaitement lisible.
    q = al["compte"]
    if not q["present"]:
        refuser_ici("la marque de compte incomplet n'a pas été peinte dans l'étiquette fabriquée : "
                "la propriété 6 n'a pas de sujet.")
    if not q["colleAuNombre"]:
        refuser_ici("la marque de compte incomplet n'est plus la QUEUE de l'étiquette du compte dans "
                "l'arbre peint : ce banc ne juge plus ce que le module compose, et son vert "
                "porterait sur une autre forme.")
    if q["masque"]:
        manques.append(f"(6) LA MARQUE DU COMPTE INCOMPLET N'EST PAS PEINTE : {q['masque']}. Le "
                       "nombre, lui, reste lu — et il se lit alors comme une population.")
    if q["encre"]:
        manques.append(f"(6) LA MARQUE DU COMPTE INCOMPLET EST PEINTE SANS ENCRE VISIBLE : "
                       f"{q['encre']}.")
    if q["boite"] is None or q["boite"]["l"] <= 0 or q["boite"]["ht"] <= 0:
        manques.append("(6) la marque du compte incomplet a un rectangle peint VIDE : le nombre "
                       "se lit alors comme une population, pas comme un sous-compte.")
    else:
        if q["docG"] + q["boite"]["l"] <= 0 or q["docH"] + q["boite"]["ht"] <= 0:
            manques.append(f"(6) la marque du compte incomplet est REPOUSSÉE hors du document "
                           f"(coin {q['docG']}, {q['docH']}) : présente dans l'arbre, absente de "
                           "l'écran.")
        if q["coupe"]:
            d = q["coupe"]
            manques.append(
                f"(6) LA MARQUE DU COMPTE INCOMPLET EST COUPÉE par un débordement : rognée par "
                f"`{d['par']}` (overflow {d['overflow']}), clip "
                f"x[{d['clip']['g']:.1f}..{d['clip']['d']:.1f}] "
                f"y[{d['clip']['h']:.1f}..{d['clip']['b']:.1f}], marque "
                f"x[{d['coupe']['g']:.1f}..{d['coupe']['d']:.1f}] "
                f"y[{d['coupe']['h']:.1f}..{d['coupe']['b']:.1f}]. C'est le défaut RÉALISTE de "
                "cette étiquette : la marque en est la QUEUE, la couper laisse le NOMBRE intact, "
                "et un nombre sans son démenti paraît exact."
            )

    # --- (7) LA MARQUE DU COMPTE EST-ELLE PEINTE AVANT LES LIGNES QU'ELLE DÉNOMBRE ?
    if q["boite"] and q["boite"]["b"] > ligne["h"] + 0.5:
        manques.append(
            f"(7) LA MARQUE DU COMPTE INCOMPLET N'EST PAS PEINTE AU-DESSUS DE LA PREMIÈRE LIGNE : "
            f"son bord bas est à y={q['boite']['b']:.1f}, le bord haut de la première ligne à "
            f"y={ligne['h']:.1f}. Le lecteur compte les lignes avant de rencontrer ce qui les "
            "qualifie."
        )
    return manques


# =====================================================================================
# 6. L'INSTRUMENT SE VALIDE DANS LES DEUX SENS — ET AVANT TOUT VERDICT
#    Une garde qui rendrait vert sans savoir voir le rouge est le défaut que cette
#    feuille de route poursuit. Les mutations attaquent par des ANCÊTRES et par des
#    syntaxes qu'aucune grammaire écrite ici ne connaît : le verdict ne peut donc pas
#    venir d'une liste de propriétés interdites.
# =====================================================================================
def partout(*proprietes) -> dict:
    """Attendue ROUGE dans TOUTES les cellules. C'est le cas normal : une règle inconditionnelle
    doit mordre aux deux largeurs, dans les deux langues et sous les deux thèmes, et n'en exiger
    qu'une cacherait qu'une cellule ne mesure rien."""
    return {nom: tuple(proprietes) for (nom, _l, _lg, _h, _t) in CELLULES}


def seulement_theme(theme: str, *proprietes) -> dict:
    """Attendue ROUGE aux cellules du SEUL thème nommé et VERTE aux autres. Le vert prouve que les cellules
    de l'autre thème ne voient pas une règle propre à celui-ci ; le rouge, que la bascule de thème de la
    console est bien celle que ce banc rejoue — sans quoi la règle ne mordrait nulle part."""
    return {nom: (tuple(proprietes) if t == theme else ())
            for (nom, _l, _lg, _h, t) in CELLULES}


def seulement_etroit(*proprietes) -> dict:
    """Attendue ROUGE aux gabarits ÉTROITS et VERTE aux LARGES — et le vert est ici la moitié qui
    prouve. Une règle sous condition de largeur est INVISIBLE au gabarit de référence : exiger
    zéro manquement à 1600 démontre que le premier gabarit est aveugle, et exiger le rouge à 640
    démontre que le second voit. Sans les deux moitiés, le second gabarit serait décoratif."""
    return {nom: (tuple(proprietes) if lg <= LARGEUR_ETROITE else ())
            for (nom, _l, lg, _h, _t) in CELLULES}


def mutations(j: dict, ja: dict, jt: dict) -> list:
    a = "." + j["classe_aveu"].strip().split()[0]
    # LE SECOND THÈME, SUR L'ATTRIBUT QUE LA CONSOLE BASCULE — dérivés, jamais écrits (`deriver_les_themes`).
    second = jt["themes"][1]
    sous_second = f'html[{jt["attribut"]}="{second}"]'
    hote = "#" + j["hote"]
    cnt = "." + j["classe_compte"].strip().split()[0]
    # `P11.21-l` — LES SÉLECTEURS DE LA VUE DES ALERTES SONT SCOPÉS À LEUR HÔTE, et ce n'est pas
    # une coquetterie : la classe du bandeau d'alertes est LA MÊME que celle de l'aveu de la
    # matrice (`.bad`). Une règle non scopée frapperait les deux, et une mutation censée prouver
    # la propriété 4 prouverait en réalité la 1.
    hal = ja["hote"]                                   # `#alerts .body`
    sec = ja["section"]                                # `#alerts`
    corps = ja["hote"].split()[1]                      # `.body`
    aal = "." + ja["classe_aveu"].strip().split()[0]   # `.bad`, scopé ci-dessous
    tete = "." + ja["classe_tete"].strip().split()[0]  # `.alerthead`
    lbl = f"{hal} {tete} > span:first-child"           # l'étiquette qui porte compte + marque
    return [
        ("masquage direct de l'aveu", f"{hote} {a} {{ display: none; }}", partout(1)),
        ("aveu rendu transparent", f"{hote} {a} {{ opacity: 0.01; }}", partout(1)),
        # DEUX MUTATIONS D'ANCÊTRE, ET LA SECONDE EST LA PREUVE. `visibility` s'HÉRITE : une
        # garde qui ne lirait QUE l'aveu la verrait quand même, et croirait tenir les ancêtres.
        # `display` ne s'hérite PAS — le style calculé de l'aveu reste `block` — donc SEULE la
        # marche vers les ancêtres peut l'attraper. Toutes deux passent par `@media` et `:has()`,
        # que rien ici ne sait analyser : le verdict ne peut pas venir d'une grammaire.
        ("masquage venu d'un ANCÊTRE, propriété héritée, en `@media` + `:has()`",
         f"@media all {{ .card:has(> {hote}) {{ visibility: hidden; }} }}", partout(1)),
        ("MASQUAGE VENU D'UN ANCÊTRE PAR UNE PROPRIÉTÉ NON HÉRITÉE — seule la marche vers "
         "les ancêtres peut le voir",
         f"@media all {{ .card:has(> {hote}) {{ display: none; }} }}", partout(1)),
        # L'ENCRE : deux cas que NI `display`, NI `visibility`, NI `opacity`, NI la géométrie
        # ne voient — le nœud reste opaque et de rectangle plein dans les deux.
        ("aveu peint SANS ENCRE (transparente)", f"{hote} {a} {{ color: transparent; }}", partout(1)),
        ("aveu peint à l'ENCRE DE SON FOND",
         f"{hote} {a} {{ color: rgb(17, 21, 28); }} {hote} {{ background-color: rgb(17, 21, 28); }}", partout(1)),
        ("aveu repoussé hors du document",
         f"{hote} {a} {{ position: absolute; left: -99999px; }}", partout(1)),
        ("aveu réduit à un rectangle vide",
         f"{hote} {a} {{ display: block; height: 0; overflow: hidden; }}", partout(1)),
        # LA MUTATION QUI PROUVE QUE RANG != POSITION : le document est inchangé, l'aveu
        # reste écrit AVANT la matrice, et il est PEINT EN DESSOUS.
        ("ORDRE PEINT INVERSÉ alors que le RANG dans le document est intact",
         f"{hote} {{ display: flex; flex-direction: column-reverse; }}", partout(2)),
        ("marque de sous-compte coupée par son propre débordement",
         f"{cnt} {{ display: inline-block; max-width: 3px; overflow: hidden; }}", partout(3)),

        # =============================================================================
        # `P11.21-l` — LES DEUX AVEUX JUMEAUX DE LA VUE DES ALERTES. Chaque cas neuf est
        # éprouvé sous les QUATRE attaques que la clé nomme : un masquage, un
        # déplacement hors écran, une transparence, et un masquage venu d'un ANCÊTRE par
        # une propriété QUI NE S'HÉRITE PAS. Plus, pour la marque du compte, le rognage
        # — qui est son défaut RÉALISTE — et pour les deux, l'inversion de l'ordre peint.
        # =============================================================================
        ("ALERTES · masquage direct de l'aveu de PAGE INCOMPLÈTE",
         f"{hal} > {aal} {{ display: none; }}", partout(4)),
        ("ALERTES · aveu de PAGE INCOMPLÈTE repoussé hors du document",
         f"{hal} > {aal} {{ position: absolute; left: -99999px; }}", partout(4)),
        ("ALERTES · aveu de PAGE INCOMPLÈTE rendu transparent",
         f"{hal} > {aal} {{ opacity: 0.01; }}", partout(4)),
        ("ALERTES · aveu de PAGE INCOMPLÈTE peint SANS ENCRE (transparente)",
         f"{hal} > {aal} {{ color: transparent; }}", partout(4)),
        # LA MUTATION QUI DÉCIDE, ET ELLE DÉCIDE POUR LES DEUX AVEUX À LA FOIS : `display` ne
        # s'hérite PAS — le style calculé de chaque aveu reste `block`/`inline` — donc SEULE la
        # marche vers les ancêtres peut la voir, et elle doit nommer le nœud fautif. Elle passe
        # par `@media` et `:has()`, qu'aucune grammaire écrite ici ne sait analyser. Les DEUX
        # propriétés doivent rougir : une seule suffirait à cacher que l'une des deux marches
        # ne se fait pas.
        ("ALERTES · MASQUAGE VENU D'UN ANCÊTRE PAR UNE PROPRIÉTÉ NON HÉRITÉE, sur les DEUX "
         "aveux à la fois — seule la marche vers les ancêtres peut le voir",
         f"@media all {{ {sec}:has(> {corps}) {{ display: none; }} }}", partout(4, 6)),

        ("ALERTES · masquage direct de l'étiquette qui porte la MARQUE DU COMPTE",
         f"{lbl} {{ display: none; }}", partout(6)),
        ("ALERTES · MARQUE DU COMPTE repoussée hors du document",
         f"{lbl} {{ position: absolute; left: -99999px; }}", partout(6)),
        ("ALERTES · MARQUE DU COMPTE rendue transparente",
         f"{lbl} {{ opacity: 0.01; }}", partout(6)),
        ("ALERTES · MARQUE DU COMPTE peinte SANS ENCRE (transparente)",
         f"{lbl} {{ color: transparent; }}", partout(6)),
        # LE DÉFAUT RÉALISTE, ET LE PIRE : la marque est la QUEUE de l'étiquette. Un rognage de
        # fin de ligne — l'ellipse ordinaire d'un en-tête en boîte flexible — la fait disparaître
        # en laissant le NOMBRE parfaitement lisible. Rien de ce qui précède ne le voit : le nœud
        # reste affiché, opaque, encré, dans le document et de rectangle plein.
        ("ALERTES · MARQUE DU COMPTE COUPÉE par un rognage de fin de ligne, le NOMBRE restant "
         "lisible — le cas où l'écran ment le plus discrètement",
         f"{lbl} {{ display: inline-block; white-space: nowrap; overflow: hidden; "
         f"text-overflow: ellipsis; max-width: 120px; }}", partout(6)),

        # RANG != POSITION, DANS LA VUE DES ALERTES AUSSI : le document est inchangé, l'aveu
        # reste écrit AVANT la barre et les lignes, et les DEUX aveux sont PEINTS EN DESSOUS.
        ("ALERTES · ORDRE PEINT INVERSÉ alors que le RANG dans le document est intact — les DEUX "
         "aveux passent sous les lignes",
         f"{hal} {{ display: flex; flex-direction: column-reverse; }}", partout(5, 7)),

        # =============================================================================
        # LE SECOND GABARIT, ET CE QU'IL EST SEUL À VOIR. Les deux règles qui suivent sont
        # SOUS CONDITION DE LARGEUR : elles doivent faire ROUGIR à 640 et laisser VERT à
        # 1600. Le vert est la moitié qui décide — il démontre que le gabarit de référence
        # est AVEUGLE à ces règles, donc que le second gabarit n'est pas décoratif. Le seuil
        # 800 px est choisi ENTRE les deux gabarits joués, et il n'est pas une largeur de la
        # feuille réelle : la garde n'a pas à deviner les points de rupture d'autrui, elle a
        # à prouver qu'une condition de largeur ne lui échappe pas.
        # =============================================================================
        ("LARGEUR · MARQUE DU COMPTE COUPÉE PAR UN ROGNAGE DE FIN DE LIGNE QUI NE MORD QU'EN "
         "DESSOUS DE 800 px — le mensonge le plus discret du lot, et invisible au gabarit "
         "de référence",
         f"@media (max-width: 800px) {{ {lbl} {{ display: inline-block; white-space: nowrap; "
         f"overflow: hidden; text-overflow: ellipsis; max-width: 120px; }} }}",
         seulement_etroit(6)),
        ("LARGEUR · AVEU DE PAGE INCOMPLÈTE MASQUÉ DEPUIS UN ANCÊTRE, ET SEULEMENT EN DESSOUS "
         "DE 800 px — par une propriété qui NE S'HÉRITE PAS, en `:has()`",
         f"@media (max-width: 800px) {{ {sec}:has(> {corps}) > {corps} {{ display: none; }} }}",
         seulement_etroit(4, 6)),

        # =============================================================================
        # LE SECOND THÈME, ET CE QU'IL EST SEUL À VOIR. Une règle posée sur l'attribut que la console
        # bascule doit faire ROUGIR les cellules de ce thème et laisser VERTES celles du premier : le vert
        # démontre que le premier thème est aveugle à la règle, le rouge que la bascule rejouée ici est
        # bien celle de la console — une bascule mal rejouée ne ferait mordre la règle NULLE PART.
        # =============================================================================
        (f"THÈME · aveu de la matrice peint SANS ENCRE sous le seul thème « {second} », par une règle sur "
         "l'attribut que la console bascule",
         f"{sous_second} {hote} {a} {{ color: transparent; }}", seulement_theme(second, 1)),
    ]


# =====================================================================================
# 6 bis. LA SONDE DE FORME SE VALIDE ELLE AUSSI — ET SON CANAL EST LE REFUS, PAS LE ROUGE
#    Un `clip-path` ne produit AUCUN manquement : il produit un REFUS (code 2), parce que la
#    géométrie du document ne le reflète pas (mesuré le 2026-08-31). Sa validation ne peut donc
#    pas passer par la boucle des mutations, qui exige un manquement numéroté ; elle lit le champ
#    `forme` du verdict, dans les DEUX sens : sous la règle il NOMME le nœud fautif, sans elle il
#    vaut `null` sur les quatre sujets et dans toutes les cellules.
# =====================================================================================
def mutation_de_forme(ja: dict) -> tuple:
    hal = ja["hote"]
    aal = "." + ja["classe_aveu"].strip().split()[0]
    return ("FORME · aveu de page incomplète rogné par une FORME depuis un ANCÊTRE, en `@media` "
            "+ `:has()` — aucune géométrie ne le reflète, donc la garde doit REFUSER et le NOMMER",
            f"@media all {{ {hal}:has(> {aal}) {{ clip-path: inset(100%); }} }}",
            ("alertes", "aveuPage", "forme"))


# =====================================================================================
# 6 ter. LA PROPRIÉTÉ 8 SE VALIDE DANS LES DEUX SENS — LES RECOUVREMENTS INJECTÉS
#    Chaque scénario porte, par cellule, l'ensemble EXACT des aveux qu'il doit faire rougir par la
#    propriété 8 ; un aveu rouge non attendu est une faute d'instrument au même titre qu'un aveu
#    attendu et resté vert. Les nappes sont posées par POSITIONNEMENT D'ANCRE (`anchor-name`,
#    `position-anchor`) : elles couvrent le rectangle de l'aveu quelle que soit sa taille dans la
#    cellule, et AUCUNE ne change la géométrie d'un nœud jugé — c'est ce qui les rend invisibles aux
#    propriétés 1 à 7, et c'est ce que la garde imprime pour chacune plutôt que de le supposer.
# =====================================================================================
SCENARIO_SAIN = "SAIN · aucune mutation"

# LES TÉMOINS DES CONTRÔLES : (nom, truquage, le SEUL défaut qu'il doit faire parler). Joués sur l'arbre
# sain, dans une cellule et une vue. Les deux premiers éprouvent la paire RÉELLE (voir `defauts_de_la_paire`) ;
# les trois suivants, la paire de RÉFÉRENCE — la bande de contrôle autour de la région, l'étalonnage du repère
# des captures rognées contre une capture entière, et le refus d'une référence sans encre là où le rendu réel
# en montre. Sans eux, retirer l'un de ces trois contrôles ne changeait aucun verdict de l'arbre sain. Le
# sixième éprouve le contrôle des LIGNES RENDUES (`lignes_partielles`) : sous une première lettre posée sur l'aveu,
# la première ligne est rendue en deux fragments et ses pixels ne tombent plus dans le fragment auquel leur rangée
# est rattachée — ce contrôle doit le relever, lui seul. Le DERNIER éprouve la PRÉMISSE DE LA NAPPE TAILLÉE
# (`premisses_de_la_nappe_taillee`) par le rendu réel : la nappe est taillée sur la référence comme dans son
# scénario, puis la page la pose UN PIXEL PLUS BAS. La fenêtre garde alors, dans le rendu réel, une autre part
# de son encre que la part prévue, et la prémisse doit le nommer, pour cette cause et elle seule ; sans ce
# témoin, une prémisse désarmée (toujours tenue, sans écart admis, ou une part réelle recopiée de la prévue)
# ne changeait aucun verdict de l'arbre sain.
TRUQUAGES_DE_REFERENCE = ("ref-bande", "ref-etalonnage", "ref-eteinte")
TRUQUAGE_DE_LA_NAPPE = "nappe-decalee"
PAIRES_TRUQUEES = (
    ("TRUQUAGE · la page décalée d'un pixel pendant la seule capture sans encre", "paire", "hors-region"),
    ("TRUQUAGE · la page laissée décalée d'un pixel après avoir rendu l'encre", "reprise", "reprise"),
    ("TRUQUAGE · un point de deux pixels peint dans la bande de contrôle pendant la seule capture de "
     "référence sans encre", "ref-bande", "ref-bande"),
    ("TRUQUAGE · la page décalée d'un pixel pendant la capture entière qui étalonne le repère des captures "
     "rognées", "ref-etalonnage", "ref-etalonnage"),
    ("TRUQUAGE · le porteur de l'aveu caché pendant sa paire de référence", "ref-eteinte", "ref-eteinte"),
    ("TRUQUAGE · une première lettre (`::first-letter`) posée sur l'aveu de la matrice : le moteur rend sa "
     "première ligne en deux fragments", "lignes", "hors-ligne"),
    ("TRUQUAGE · la nappe taillée sur la référence de l'aveu de la matrice, posée par la page un pixel plus BAS "
     "que là où elle a été taillée", TRUQUAGE_DE_LA_NAPPE, "premisse-pose"),
)


def feuille_de_truquage(truquage: str, j: dict, recouvrements: list = ()) -> str:
    """La feuille sous laquelle une paire truquée se joue : aucune, sauf pour le témoin des lignes rendues, dont le
    truquage EST une règle de feuille — la cause réelle mesurée, pas une liste de lignes retouchée par le pilote —
    et pour le témoin de la prémisse, qui se joue sous la feuille MÊME du scénario à nappe taillée (lue dans
    `recouvrements`, jamais recopiée)."""
    if truquage == "lignes":
        return f"#{j['hote']} > .{j['classe_aveu'].strip().split()[0]}::first-letter {{ color: inherit; }}\n"
    if truquage == TRUQUAGE_DE_LA_NAPPE:
        taillees = [r for (_n, r, _a) in recouvrements if PREFIXE_DE_LA_NAPPE_TAILLEE in r]
        if len(taillees) != 1:
            refuser(f"le témoin de la prémisse de la nappe taillée se joue sous la feuille du scénario à nappe "
                    f"taillée, et {len(taillees)} scénario(s) en lisent les propriétés au lieu d'un seul.")
        return taillees[0]
    return "/* aucune mutation */"


def defauts_du_temoin_de_la_nappe(nom: str, cellule: str, taille: dict) -> set:
    """CE QUE LE TÉMOIN DE LA PRÉMISSE FAIT DIRE À `premisses_de_la_nappe_taillee`, réduit à des défauts : la nappe
    posée un pixel plus bas doit faire nommer, pour CHAQUE aveu taillé de la vue jouée, la cause « la nappe n'est
    pas tombée où elle a été taillée » — `premisse-pose` — et rien d'autre. Une autre cause (`premisse-autre`),
    un aveu taillé que la prémisse tait (`premisse-muette`) ou aucun aveu taillé (`premisse-sans-sujet`) sont
    autant de défauts en trop : le témoin n'aurait pas éprouvé ce qu'il dit. Les textes cherchés sont écrits ICI,
    en dur, et non lus dans le code jugé."""
    if not taille:
        return {"premisse-sans-sujet"}
    lignes = premisses_de_la_nappe_taillee(nom, cellule, taille, tuple(sorted(taille)))
    defauts = set()
    for ligne in lignes:
        if "PRÉMISSE NON TENUE" in ligne and "la nappe n'est pas tombée où elle a été taillée" in ligne:
            defauts.add("premisse-pose")
        else:
            defauts.add("premisse-autre")
    if len(lignes) != len(taille):
        defauts.add("premisse-muette")
    return defauts

# LES PROPRIÉTÉS TENUES, NOMMÉES UNE FOIS : la phrase du verdict en tire leur NOMBRE au lieu de le recopier.
PROPRIETES_JUGEES = (
    "1 aveu de matrice peint", "2 aveu de matrice au-dessus de la première cellule",
    "3 signe « au moins » non rogné", "4 aveu de page incomplète peint",
    "5 aveu de page au-dessus du compte et de la première ligne", "6 marque du compte peinte et non rognée",
    "7 marque du compte au-dessus de la première ligne", "8 encre de chaque aveu à l'écran",
)


def attente_d_encre(*aveux, etroit_seulement: bool = False, theme_seul: str = None) -> dict:
    """L'ensemble EXACT des aveux que le scénario doit faire rougir, par cellule. `etroit_seulement` /
    `theme_seul` : rouge aux seules cellules étroites / du seul thème nommé, VERT ailleurs — et ce vert est
    la moitié qui prouve que la dimension voit ce que l'autre ne voit pas."""
    return {nom: (frozenset(aveux) if ((not etroit_seulement or lg <= LARGEUR_ETROITE)
                                       and (theme_seul is None or t == theme_seul)) else frozenset())
            for (nom, _l, lg, _h, t) in CELLULES}


def mutations_de_recouvrement(j: dict, ja: dict, jt: dict) -> list:
    hote = "#" + j["hote"]
    second = jt["themes"][1]
    sous_second = f'html[{jt["attribut"]}="{second}"]'
    def premier(classes: str) -> str:
        return classes.strip().split()[0]

    porteur_du_signe = (f"{hote} .{premier(j['classe_colonne'])}:first-of-type > "
                        f"{j['tag_cellule']}.{premier(j['classe_cellule'])}:first-of-type "
                        f".{premier(j['classe_compte'])}")
    hal = ja["hote"]
    tete = f"{hal} .{premier(ja['classe_tete'])}"
    # LES ANCRES — une par aveu, sur le nœud qui le porte. Le signe est ancré sur le compte de la
    # PREMIÈRE cellule, celui que la propriété 3 mesure ; la marque du compte sur l'étiquette entière
    # (une nappe qui couvre aussi le nombre couvre la marque).
    ancres = {
        "aveu": (f"{hote} > .{premier(j['classe_aveu'])}", "--p11-21-k-aveu"),
        "signe": (porteur_du_signe, "--p11-21-k-signe"),
        "aveuPage": (f"{hal} > .{premier(ja['classe_aveu'])}", "--p11-21-k-page"),
        "compte": (f"{tete} > span:first-child", "--p11-21-k-compte"),
    }
    css_ancres = "".join(f"{sel} {{ anchor-name: {nom}; }}\n" for (sel, nom) in ancres.values())
    # Un pseudo-élément par aveu, sur quatre hôtes DISTINCTS, pour que les quatre nappes coexistent.
    hotes_de_nappe = {
        "aveu": f"{hote}::after",
        "signe": f"{hote} .{premier(j['classe_matrice'])}::after",
        "aveuPage": f"{hal}::after",
        "compte": f"{tete}::after",
    }
    sur_l_ancre = ("top: anchor(top); left: anchor(left); right: anchor(right); "
                   "bottom: anchor(bottom); z-index: 2147483647;")

    def nappes(fond: str, position: str, pointeur: str, part: str = "", droite: bool = False,
               aveux: tuple = tuple(AVEUX_PEINTS)) -> str:
        # `part` : une nappe qui ne couvre que la part GAUCHE (ou DROITE) de l'aveu, en largeur relative à
        # l'ancre — donc la même part de chaque ligne d'un aveu qui en a plusieurs.
        largeur = (f"{'left' if droite else 'right'}: auto; width: calc(anchor-size(width) * {part});"
                   if part else "")
        return css_ancres + "".join(
            f"{hotes_de_nappe[n]} {{ content: ''; position: {position}; position-anchor: {ancres[n][1]}; "
            f"{sur_l_ancre} {largeur} background: {fond}; pointer-events: {pointeur}; }}\n"
            for n in aveux)

    # UN SEUL MOT : une nappe posée sur le mot le PLUS COURT (deux lettres au moins) de la première ligne
    # de chaque aveu de texte. Sa place est mesurée par la page elle-même (`poserLeMotLePlusCourt`) et
    # posée en propriétés personnalisées de la racine, en décalage du porteur de l'aveu, qui est l'ancre.
    def nappe_du_mot(fond: str) -> str:
        return css_ancres + "".join(
            f"{hotes_de_nappe[n]} {{ content: ''; position: fixed; position-anchor: {ancres[n][1]}; "
            f"top: calc(anchor(top) + var({PREFIXE_DU_MOT}{n}-y)); "
            f"left: calc(anchor(left) + var({PREFIXE_DU_MOT}{n}-x)); "
            f"width: var({PREFIXE_DU_MOT}{n}-l); height: var({PREFIXE_DU_MOT}{n}-h); "
            f"z-index: 2147483647; background: {fond}; pointer-events: none; }}\n"
            for n in AVEUX_DE_TEXTE)

    # LA NAPPE TAILLÉE : un pseudo-élément par aveu de texte, en décalage de son porteur, dont la place et le
    # fond (opaque, de la couleur des cartes, une colonne de pixels à la fois) sont posés par le pilote après
    # les captures de référence (voir `tailler_la_nappe`). Tant qu'il ne les a pas posés, il est vide et nul.
    def nappe_taillee() -> str:
        return css_ancres + "".join(
            f"{hotes_de_nappe[n]} {{ content: ''; position: fixed; position-anchor: {ancres[n][1]}; "
            f"top: calc(anchor(top) + var({PREFIXE_DE_LA_NAPPE_TAILLEE}{n}-y, 0px)); "
            f"left: calc(anchor(left) + var({PREFIXE_DE_LA_NAPPE_TAILLEE}{n}-x, 0px)); "
            f"width: var({PREFIXE_DE_LA_NAPPE_TAILLEE}{n}-l, 0px); height: var({PREFIXE_DE_LA_NAPPE_TAILLEE}{n}-h, 0px); "
            f"z-index: 2147483647; background: var({PREFIXE_DE_LA_NAPPE_TAILLEE}{n}-fond, none); "
            "pointer-events: none; }\n"
            for n in AVEUX_DE_TEXTE)

    # LES FRÈRES : pour chaque aveu, un nœud VOISIN du même parent, sorti du flux et posé sur lui à
    # un `z-index` supérieur. Le voisin de l'aveu de matrice est la matrice elle-même : la déplacer
    # déplace aussi la première cellule, et c'est la seule de ces mutations qu'une propriété
    # ancienne peut voir (la 2) — la garde l'imprime.
    freres = {
        "aveu": f"{hote} > .{premier(j['classe_matrice'])}",
        "signe": f"{porteur_du_signe} ~ .{premier(j['classe_tid'])}",
        "aveuPage": f"{hal} > .{premier(ja['classe_barre'])}",
        "compte": f"{tete} > .{premier(ja['classe_actions'])}",
    }
    css_freres = css_ancres + "".join(
        f"{freres[n]} {{ position: absolute; position-anchor: {ancres[n][1]}; {sur_l_ancre} "
        "width: auto; height: auto; min-width: 0; min-height: 0; max-width: none; max-height: none; "
        "margin: 0; overflow: hidden; background: var(--card); pointer-events: auto; }\n"
        for n in AVEUX_PEINTS)

    # LES NAPPES SONT DE LA COULEUR DES CARTES DU THÈME DE LA CELLULE (`var(--card)`, résolue sous le thème
    # posé) : sous le premier thème c'est exactement la teinte qu'elles avaient avant les thèmes ; sous le
    # second, une nappe de la couleur du fond, et non une nappe sombre sur un fond clair, qui mesurerait
    # autre chose qu'un aveu qui s'efface. `color-mix(… x %, transparent)` = la même teinte à l'opacité x.
    opaque = "var(--card)"

    def voile(opacite: int) -> str:
        return f"color-mix(in srgb, var(--card) {opacite}%, transparent)"
    tous = tuple(AVEUX_PEINTS)
    nappe_animee = ("@keyframes p11-21-k-efface { 0%, 99% { opacity: 1; } 100% { opacity: 0; } }\n"
                    + nappes(opaque, "fixed", "none").replace(
                        "pointer-events: none; }",
                        "pointer-events: none; animation: p11-21-k-efface 30s forwards; }"))
    if nappe_animee.count("animation:") != len(tous):
        refuser("la nappe animée n'a pas pu être posée sur chacun des aveux : le scénario jugerait une "
                "nappe immobile sous le nom d'une nappe animée.")
    return [
        # (1) L'IDIOME ORDINAIRE, ET CELUI QUE `elementFromPoint` NE VOIT PAS : une nappe opaque qui
        # laisse passer le pointeur. Le test de collision du moteur rend alors l'aveu lui-même.
        ("RECOUVREMENT · nappe OPAQUE en `position: fixed` au-dessus de chaque aveu, "
         "`pointer-events: none`", nappes(opaque, "fixed", "none"), attente_d_encre(*tous)),
        # (2) La même, qui intercepte le pointeur : le pointeur ne décide de rien ici.
        ("RECOUVREMENT · la même nappe OPAQUE, `pointer-events: auto`",
         nappes(opaque, "fixed", "auto"), attente_d_encre(*tous)),
        # (3) Un FRÈRE opaque à `z-index` supérieur, posé sur l'aveu et sur lui seul.
        ("RECOUVREMENT · un FRÈRE opaque à `z-index` supérieur posé sur l'aveu seul",
         css_freres, attente_d_encre(*tous)),
        # Une nappe opaque sur les TROIS QUARTS GAUCHES de chaque aveu en laisse dépasser l'encre du dernier
        # quart — jamais ZÉRO pixel, toujours moins de la moitié. Le plancher la voit, et les tranches aussi
        # (celles des trois quarts couverts) : ce scénario n'épingle donc PAS le plancher ; les trois suivants si
        # (celui du signe, puis ceux des aveux de texte).
        ("RECOUVREMENT PARTIEL · nappe OPAQUE sur les TROIS QUARTS GAUCHES de chaque aveu — l'encre "
         "qui dépasse est sous le plancher", nappes(opaque, "fixed", "none", part="0.75"),
         attente_d_encre(*tous)),
        # LE PLANCHER, ET SEUL LUI — LE SIGNE PÂLI : le porteur du signe à 0,3 d'opacité. Le signe n'est pas
        # soumis au seuil de lisibilité, et sa référence (le porteur isolé) pâlit avec lui : chaque tranche
        # garde de l'ordre de 0,98 de sa masse de référence. SEUL LE PLANCHER JUGE UN SIGNE PÂLI. Mesuré le
        # 2026-12-06 : masse 4,9 sous un plancher de 6,8 (sombre), 5,2 à 5,3 sous 7,8 (clair) — le plancher
        # est donc épinglé par le bas à environ ×0,72 (sombre) et ×0,67 (clair) de sa valeur. Planchers
        # ramenés au dixième : ce scénario passe VERT, et la garde REFUSE.
        ("SIGNE PÂLI · le porteur du signe « au moins » à 0,3 d'opacité — ni recouvert ni soumis au seuil, "
         "sa masse tombe sous le plancher : le signe seul doit rougir",
         f"{porteur_du_signe} {{ opacity: 0.3; }}\n", attente_d_encre("signe")),
        # LE PLANCHER DES AVEUX DE TEXTE, ET SEUL LUI DANS LES CELLULES NOMMÉES — LES TROIS AVEUX ÉCRASÉS : chaque
        # porteur aplati par `scaleY` (0,4 pour les deux bandeaux, 0,35 pour l'étiquette du compte). La référence est
        # écrasée avec lui (le style est le sien) : chaque tranche garde toute sa masse de référence, et le pixel le
        # plus net de chacune est celui de sa référence — ni tranche recouverte ni voilée. Restent le plancher et
        # la médiane, que l'anticrénelage des traits amincis fait baisser. Mesuré le 2026-12-07 (Chromium 156) :
        # chaque aveu de texte y garde de 0,58 à 0,83 de son plancher, rouge dans les huit cellules par la masse ;
        # le PLANCHER SEUL le juge (médiane de 4,57 à 5,01:1) pour l'aveu de la matrice dans fr-1600-dark,
        # en-1600-dark et en-640-dark, pour l'aveu de page dans en-1600-dark, fr-640-dark et en-640-dark ; la
        # médiane passe sous 4,5:1 ailleurs (thème clair, et la marque du compte partout), où elle juge aussi.
        # Le scénario suivant tient les trois planchers seuls dans toutes les cellules.
        ("PLANCHER · les trois aveux de texte ÉCRASÉS verticalement (`transform: scaleY`, 0,4 et 0,35) — ni "
         "recouverts ni voilés, leur masse tombe sous le plancher",
         "".join(f"{ancres[n][0]} {{ transform: scaleY({0.35 if n == 'compte' else 0.4}); }}\n"
                 for n in AVEUX_DE_TEXTE),
         attente_d_encre(*AVEUX_DE_TEXTE)),
        # LE PLANCHER DES AVEUX DE TEXTE, ET SEUL LUI DANS LES HUIT CELLULES — UN MASQUE DUR SUR L'AVEU LUI-MÊME : un
        # `mask` posé sur le porteur de chaque aveu de texte n'en laisse peint que le quart gauche de la boîte (les
        # deux bandeaux) ou le cinquième droit (l'étiquette, dont la marque est la queue). Le masque est un style de
        # l'aveu, la référence le porte aussi : les tranches cachées n'ont AUCUNE encre de référence et ne sont pas
        # jugées, celles qui restent sont entières et nettes. Seule la masse peut le voir. Mesuré le 2026-12-07
        # (Chromium 156) : AUCUNE tranche recouverte ni voilée, médiane entière (6,67 ou 6,82:1 sous le thème
        # sombre, 5,44 ou 5,59:1 sous le clair), et une masse de 0,54 à 0,58 du plancher pour l'aveu de la
        # matrice, de 0,63 à 0,68 pour l'aveu de page, de 0,30 à 0,70 pour la marque du compte — le plancher
        # SEUL juge chaque aveu de texte dans les huit cellules. Planchers des trois aveux de texte ramenés au
        # dixième : ce scénario passe VERT, et la garde REFUSE.
        ("PLANCHER · un `mask` DUR sur chaque aveu de texte n'en laisse peinte qu'une part (le quart gauche des "
         "bandeaux, le cinquième droit de l'étiquette) — seul le plancher le voit",
         "".join(f"{ancres[n][0]} {{ mask-image: linear-gradient(to {'left' if n == 'compte' else 'right'}, "
                 f"#000 0 {20 if n == 'compte' else 25}%, transparent {20 if n == 'compte' else 25}%); }}\n"
                 for n in AVEUX_DE_TEXTE),
         attente_d_encre(*AVEUX_DE_TEXTE)),
        # UNE NAPPE ANIMÉE : la nappe opaque (1), qui reste opaque pendant les 99 premiers centièmes d'une
        # animation de trente secondes puis s'efface. Ce que la console montre pendant ces trente secondes
        # est un aveu caché : les quatre doivent rougir. Une capture qui attendrait la fin des animations
        # finies la jugerait effacée — mesuré le 2026-12-06 : la garde passait alors VERTE sur une feuille
        # réelle qui portait cette nappe. Trente secondes : de l'ordre de dix fois la durée de mesure d'une
        # cellule (navigation comprise), pour que la nappe soit encore là à la dernière capture.
        ("NAPPE ANIMÉE · la nappe OPAQUE qui s'efface au bout de trente secondes (`@keyframes`, durée "
         "finie) — l'aveu est caché pendant la mesure",
         nappe_animee, attente_d_encre(*tous)),
        # LES TRANCHES, ET ELLES SEULES : trois recouvrements PARTIELS qui laissent à chaque aveu de texte
        # bien plus que la moitié de sa masse — au-dessus de tout plancher. Avant les tranches, les trois
        # passaient VERTS ; chacun doit rougir sur les trois aveux de texte, et sur eux seuls.
        ("RECOUVREMENT PARTIEL · nappe OPAQUE sur le TIERS DROIT de chaque aveu de texte — les deux "
         "tiers de l'encre restent, une phrase amputée de sa fin",
         nappes(opaque, "fixed", "none", part="0.3333", droite=True, aveux=AVEUX_DE_TEXTE),
         attente_d_encre(*AVEUX_DE_TEXTE)),
        # LE QUART GAUCHE des deux aveux en bandeau, le quart DROIT de la marque du compte : la marque est la
        # QUEUE de son étiquette (l'ancre), et le quart gauche de l'étiquette ne couvre que le nombre quand elle
        # tient sur une ligne — mesuré le 2026-12-06, la marque restait alors entière, et VERTE à bon droit.
        ("RECOUVREMENT PARTIEL · nappe OPAQUE sur un QUART de chaque aveu de texte (le gauche des deux "
         "bandeaux, le droit de l'étiquette dont la marque est la queue)",
         nappes(opaque, "fixed", "none", part="0.25", aveux=("aveu", "aveuPage"))
         + nappes(opaque, "fixed", "none", part="0.25", droite=True, aveux=("compte",)),
         attente_d_encre(*AVEUX_DE_TEXTE)),
        ("RECOUVREMENT PARTIEL · nappe OPAQUE sur UN SEUL MOT — le plus court de la première ligne de "
         "chaque aveu de texte", nappe_du_mot(opaque), attente_d_encre(*AVEUX_DE_TEXTE)),
        # Le même mot sous une nappe à 0,7 garde de l'ordre du quart de sa masse, à 1,6:1 au mieux : il
        # rougit par la part de tranche ET par le seuil de lisibilité — il n'épingle donc pas la part seule.
        ("RECOUVREMENT PARTIEL · le même mot sous une nappe TRANSLUCIDE à 0,7 — sa masse tombe sous la "
         "part exigée de chaque tranche", nappe_du_mot(voile(70)), attente_d_encre(*AVEUX_DE_TEXTE)),
        # LA PART DE TRANCHE, ÉPINGLÉE PAR LE BAS, ET ELLE SEULE : une nappe opaque TAILLÉE sur l'encre de
        # référence de la cellule (voir `tailler_la_nappe`) ôte par le bas, colonne par colonne, de l'ordre des
        # deux tiers de l'encre d'UNE fenêtre d'une demi-hauteur de ligne de la première ligne de chaque aveu de
        # texte ; les pixels du haut restent ceux de la référence (la fenêtre est choisie de préférence telle que le
        # seuil de lisibilité n'y voie rien manquer, ce qui n'est ni exigé ni vérifié : mesuré le 2026-12-09, c'est
        # le cas de toutes les fenêtres retenues). Sa prémisse est vérifiée avant de juger (`premisses_de_la_nappe_taillee`) : la
        # fenêtre garde, PRÉVU sur la référence, moins de la moitié de son encre et plus du quart, et le rendu réel
        # en garde la part prévue à `ECART_ADMIS_A_LA_POSE` près. SOUS TOUTE POLICE ET TOUT RENDU où cette prémisse
        # tient, la part mesurée reste sous la moitié, et elle rougit donc sous la part exigée (là où la prémisse
        # ne tient pas, la garde refuse en le nommant) ; une part ramenée au cinquième la laisse VERTE, et la
        # garde REFUSE. Elle remplace la MOITIÉ BASSE DE LA BOÎTE du mot le
        # plus court, dont la part ôtée dépendait de la police et du mot : sur un mot en capitales, la moitié
        # basse de la boîte ne porte que la moitié de l'encre environ, et une rangée de pixels décidait du
        # verdict (mesuré le 2026-12-09 : ce scénario ne voyait plus rien dans deux cellules sous un autre
        # réglage du rendu des polices, le hinting, sans qu'aucune autre police ne soit en jeu).
        ("RECOUVREMENT PARTIEL · le BAS d'une fenêtre de la première ligne sous une nappe OPAQUE TAILLÉE sur "
         "l'encre de référence — le haut de la fenêtre reste celui de la référence, la part de la tranche manque",
         nappe_taillee(), attente_d_encre(*AVEUX_DE_TEXTE)),
        # (4) LA NAPPE LÉGÈRE : un voile à 0,3 garde à chaque aveu de l'ordre des deux tiers de sa masse — au-
        # dessus du plancher et de la part de chaque tranche —, mais son pixel le plus net tombe sous le seuil
        # de la norme (3,81:1 pour l'aveu de matrice sous le thème sombre, mesuré le 2026-12-06) : les trois
        # aveux de TEXTE doivent rougir, par le seul seuil de lisibilité. Le signe, qui n'y est pas soumis,
        # garde plus de la moitié de sa masse et reste vert.
        ("NAPPE LÉGÈRE · voile translucide à 0,3 : la masse reste, la lisibilité tombe sous la norme — "
         "les trois aveux de texte doivent rougir, le signe non",
         nappes(voile(30), "fixed", "none"), attente_d_encre(*AVEUX_DE_TEXTE)),
        # (4 a) LA FRONTIÈRE, CÔTÉ VERT : un voile à 0,03 laisse chaque tranche jugée au-dessus du seuil — la
        # porte garde un neuvième de marge, et ce voile ôte de l'ordre de 6 % au contraste de la marque du
        # compte sous le thème clair, l'aveu le plus proche de la norme (5,59:1 sain). AUCUN aveu ne doit
        # rougir : s'il rougissait, la propriété accuserait une encre que la norme dit lisible. Le voile est
        # léger parce que la marge de la console l'est : à 0,05, cette marque tombe déjà à 5,0:1 au mieux.
        ("FRONTIÈRE · voile translucide à 0,03 : l'encre reste au-dessus de la norme, AUCUN aveu ne doit "
         "rougir", nappes(voile(3), "fixed", "none"), attente_d_encre()),
        # (4 b) L'ENCRE PÂLIE, ET LE SEUL SEUIL MÉDIAN LA VOIT : les trois aveux de texte peints à 0,75
        # d'opacité. La référence l'est aussi (l'opacité est celle de l'aveu), donc aucune tranche n'est
        # recouverte ; la masse garde plus que le plancher ; la porte n'est plus atteinte. Seule la médiane
        # du pixel le plus net, sous les 4,5:1 de la norme, l'accuse.
        ("ENCRE PÂLIE · les trois aveux de texte à 0,75 d'opacité : ni recouverts ni sous le plancher, "
         "sous la norme — ils doivent rougir",
         "".join(f"{ancres[n][0]} {{ opacity: 0.75; }}\n" for n in AVEUX_DE_TEXTE),
         attente_d_encre(*AVEUX_DE_TEXTE)),
        # (4 b bis) LA MÉDIANE, ET ELLE SEULE — UNE ENCRE PÂLE DONT UNE MINORITÉ GARDE TOUT SON CONTRASTE : un
        # `mask` posé sur le porteur de chaque aveu de texte laisse le quart de sa boîte entier (le quart gauche
        # des deux bandeaux, le quart droit de l'étiquette dont la marque est la queue) et peint le reste à 0,7.
        # Le masque est un style de l'aveu : la référence le porte aussi (voir l'en-tête, ce que le rendu de
        # référence ne neutralise pas), donc aucune tranche n'est recouverte ni voilée. Mesuré le 2026-12-07
        # (Chromium 156) : la masse reste de 1,45 à 1,80 fois le plancher, et d'un cinquième à deux cinquièmes des tranches gardent un
        # pixel à 4,5:1 ou plus (le maximum vaut 6,67 ou 6,82:1 sous le thème sombre, 5,44 ou 5,59:1 sous le
        # clair) ; la médiane tombe à 3,77 ou 3,93:1 (sombre), 3,22 ou 2,97:1 (clair). SEULE LA MÉDIANE le voit,
        # dans les huit cellules et sur les trois aveux : le maximum à sa place, ce scénario passe VERT, et la
        # garde REFUSE.
        ("ENCRE PÂLE, UNE MINORITÉ NETTE · un `mask` sur chaque aveu de texte laisse un quart de sa boîte entier "
         "et peint le reste à 0,7 — seule la médiane du pixel le plus net le voit",
         "".join(f"{ancres[n][0]} {{ mask-image: linear-gradient(to {'left' if n == 'compte' else 'right'}, "
                 "#000 0 25%, rgb(0 0 0 / 0.7) 25%); }\n" for n in AVEUX_DE_TEXTE),
         attente_d_encre(*AVEUX_DE_TEXTE)),
        # (4 bis) LA FRONTIÈRE, CÔTÉ ROUGE, AU PLUS PRÈS : la même nappe à 0,7 ne laisse à l'aveu de
        # texte qu'un pixel le plus net de 1,60:1 et de l'ordre du quart de sa masse ; au signe, un
        # tiers. Les PIXELS changent encore presque tous — c'est l'AMPLEUR qui manque.
        ("FRONTIÈRE · la même nappe à 0,7 d'opacité : presque chaque pixel change encore, mais trop "
         "peu pour se lire — les quatre aveux doivent rougir",
         nappes(voile(70), "fixed", "none"), attente_d_encre(*tous)),
        # (4 ter) LA NAPPE À 0,9 : 1,13:1 au pixel le plus net, plus de six mille pixels qui diffèrent
        # encore de quatre niveaux — exactement ce qu'un critère d'EXISTENCE laissait vert.
        ("FRONTIÈRE · la même nappe à 0,9 d'opacité : un aveu illisible dont les pixels changent "
         "encore — les quatre aveux doivent rougir",
         nappes(voile(90), "fixed", "none"), attente_d_encre(*tous)),
        # (5) Un recouvrement SOUS CONDITION DE LARGEUR : rouge aux gabarits étroits, VERT aux larges —
        # le vert prouve que le premier gabarit est aveugle à la règle, donc que le second sert.
        ("LARGEUR · nappe OPAQUE en `position: absolute` qui ne se pose qu'en dessous de 800 px",
         f"@media (max-width: 800px) {{\n{nappes(opaque, 'absolute', 'none')}}}",
         attente_d_encre(*tous, etroit_seulement=True)),
        # (6) Un recouvrement PROPRE AU SECOND THÈME, sur l'attribut que la console bascule, en règles
        # IMBRIQUÉES : rouge aux cellules de ce thème, VERT à celles du premier.
        (f"THÈME · nappe OPAQUE qui ne se pose que sous le thème « {second} »",
         f"{sous_second} {{\n{nappes(opaque, 'fixed', 'none')}}}",
         attente_d_encre(*tous, theme_seul=second)),
    ]


def main() -> int:
    moteur = trouver_le_moteur()
    if not WEB.is_dir():
        refuser(f"`web/` est introuvable sous `{RACINE}` : rien à rendre.")
    j = deriver_du_module()
    ja = deriver_des_alertes()
    jt = deriver_les_themes()
    # UN THÈME SERVI SANS PLANCHER ÉPINGLÉ, OU UN PLANCHER POUR UN THÈME QUE LA CONSOLE NE SERT PLUS : la
    # propriété 8 n'aurait pas de seuil dérivé d'une mesure saine de CE thème — refus, jamais un repli.
    if set(jt["themes"]) != set(PLANCHERS_D_ENCRE):
        refuser(f"la console sert les thèmes {', '.join(jt['themes'])} (dérivés de `web/app.js`), les planchers "
                f"de la propriété 8 sont épinglés pour {', '.join(sorted(PLANCHERS_D_ENCRE))} : un thème sans "
                "plancher mesuré sur son propre rendu sain ne se juge pas.")
    global THEME_DES_EPREUVES
    THEME_DES_EPREUVES = jt["defaut"]
    poser_les_cellules(jt["themes"])
    documents = {nom: batir_le_document(j, ja, langue, nom, theme, jt)
                 for (nom, langue, _lg, _h, theme) in CELLULES}
    coquille = batir_la_coquille()

    print(f"[moteur] {moteur}")
    print(f"[thèmes dérivés de web/app.js et web/index.html] {' · '.join(jt['themes'])} — posés par "
          f"`document.documentElement.dataset.{jt['cle']}`, premier rendu « {jt['defaut']} »")
    print("[cellules] " + " · ".join(f"{nom} ({langue}, {lg}x{ht}, {theme})"
                                     for (nom, langue, lg, ht, theme) in CELLULES))
    print(f"[dérivé de web/attack.js] hôte=#{j['hote']} · aveu=<{j['tag_aveu']} class=\"{j['classe_aveu']}\"> "
          f"· matrice=.{j['classe_matrice']} · cellule=<{j['tag_cellule']} class=\"{j['classe_cellule']}\"> "
          f"· compte=.{j['classe_compte']} · signe=« {j['signe']} » · aveu avant matrice={j['aveu_avant_matrice']}")
    for langue in ("fr", "en"):
        print(f"[phrase {langue} de web/attack.js] « {j['phrases'][langue]} »")
    print(f"[dérivé de web/alerts.js] hôte=`{ja['hote']}` · aveu de page=<{ja['tag_aveu']} "
          f"class=\"{ja['classe_aveu']}\"> · en-tête du compte=.{ja['classe_tete']} "
          f"· ligne=.{ja['classe_ligne']} · étiquette=« {ja['compte']} » "
          f"· aveu avant barre={ja['aveu_avant_barre']} "
          f"· barre avant lignes={ja['barre_avant_lignes']}")
    for langue in ("fr", "en"):
        print(f"[marque {langue} du compte] « {ja['phrases_compte'][langue].strip()} » "
              f"({len(ja['phrases_compte'][langue])} car.)")

    # --- SENS ROUGE, D'ABORD. Une mutation non attrapée = instrument aveugle = REFUS.
    #     CHAQUE MUTATION EST JUGÉE DANS TOUTES LES CELLULES, et son attente est un TABLEAU par
    #     cellule : `partout(...)` exige le rouge dans toutes ; `seulement_etroit(...)` exige
    #     le rouge aux gabarits étroits ET LE VERT aux larges — cette moitié verte est ce qui
    #     démontre que le second gabarit voit ce que le premier ne peut pas voir.
    #     LES CELLULES DÉJÀ ROUGES SUR L'ARBRE SAIN SONT ÉCARTÉES DES MUTATIONS, ET C'EST SÛR PAR CONSTRUCTION.
    #     Le témoin vert est rendu AVANT les mutations : une cellule où la feuille RÉELLE viole déjà une
    #     propriété (une règle du thème clair qui peint l'aveu à l'encre de son fond, par exemple) ne peut ni
    #     montrer le rouge d'une mutation dont la règle réelle l'emporte, ni le vert exigé d'une règle sous
    #     condition — et le refus qui en sortait (2) masquait la violation sous « instrument aveugle ».
    #     Écarter une telle cellule ne peut produire aucun vert : son manquement sain la rend ROUGE (1) au
    #     verdict, plus bas. Les autres cellules gardent toutes leurs attentes.
    cellules_vertes = rendre(moteur, documents, coquille, "/* aucune mutation */")
    rouges_saines = {nc: juger(cellules_vertes[nc], nc) for (nc, _l, _lg, _h, _t) in CELLULES}
    liste = mutations(j, ja, jt)
    aveugles, ecartees = [], {}
    for nom, regle, attentes in liste:
        cellules_vues = rendre(moteur, documents, coquille, regle)
        resume, juges, avant = [], {}, len(aveugles)
        for (nc, _langue, _lg, _h, _t) in CELLULES:
            attendues = attentes[nc]
            vus = juges[nc] = juger(cellules_vues[nc], nc)
            if rouges_saines[nc]:
                ecartees.setdefault(nom, set()).add(nc)
                resume.append(f"{nc}:écartée(rouge sur l'arbre sain)")
                continue
            if not attendues:
                # LE VERT EXIGÉ : la règle ne doit RIEN accuser ici. Un manquement quelconque
                # démentirait que ce gabarit (ou ce thème) est aveugle à la règle, donc l'énoncé de la
                # mutation.
                if vus:
                    aveugles.append(
                        f"« {nom} » (règle `{regle}`) attendue SANS EFFET dans la cellule `{nc}` "
                        f"— elle y accuse pourtant {len(vus)} manquement(s) : {vus}. Une règle "
                        "sous condition de largeur ou de thème qui mord dans la MAUVAISE cellule ne "
                        "prouve plus que cette dimension apporte quoi que ce soit.")
                else:
                    resume.append(f"{nc}:vert(attendu)")
                continue
            manquantes = [p for p in attendues if not any(m.startswith(f"({p})") for m in vus)]
            if manquantes:
                aveugles.append(
                    f"« {nom} » (règle `{regle}`) attendue sur la/les propriété(s) "
                    f"{', '.join(str(p) for p in attendues)} DANS LA CELLULE `{nc}` — non "
                    f"accusée(s) : {', '.join(str(p) for p in manquantes)} ; la page est rendue "
                    f"avec cette règle et la garde n'accuse rien de tel ({len(vus)} "
                    f"manquement(s) : {vus})")
            else:
                resume.append(f"{nc}:" + ",".join(f"({p})" for p in attendues))
        if len(aveugles) == avant:
            premier = ""
            for (nc, _l, _lg, _h, _t) in CELLULES:
                touches = [m for m in juges[nc] if attentes[nc]
                           and m.startswith(f"({attentes[nc][0]})")]
                if touches:
                    premier = touches[0][:150]
                    break
            print(f"[mutation vue] {nom} -> " + " ".join(resume) + (f" | {premier}" if premier else ""))

    # L'ÉCART EST BORNÉ, ET C'EST CONTRÔLÉ : une mutation n'est écartée QUE des cellules rouges sur l'arbre
    # sain, et de toutes celles-là. Un écart plus large rendrait vert un instrument aveugle.
    rouges = {nc for nc, ms in rouges_saines.items() if ms}
    for nom, _regle, _attentes in liste:
        if ecartees.get(nom, set()) != rouges:
            aveugles.append(
                f"« {nom} » : écartée des cellules {sorted(ecartees.get(nom, set()))}, alors que les cellules "
                f"rouges sur l'arbre sain sont {sorted(rouges)}. Une mutation écartée d'une cellule saine n'y a "
                "rien prouvé.")

    # --- LA SONDE DE FORME, DANS LES DEUX SENS ET SUR SON PROPRE CANAL (le refus, pas le rouge).
    nom_f, regle_f, chemin_f = mutation_de_forme(ja)
    cellules_f = rendre(moteur, documents, coquille, regle_f)
    for (nc, _langue, _lg, _h, _t) in CELLULES:
        n = cellules_f[nc]
        for cle in chemin_f:
            n = (n or {}).get(cle) if isinstance(n, dict) else None
        if not n:
            aveugles.append(
                f"« {nom_f} » (règle `{regle_f}`) : la cellule `{nc}` ne NOMME aucun rognage par "
                "une forme sur " + ".".join(chemin_f) + ". La garde verdirait donc sur une marque "
                "qu'une forme peut avoir entièrement effacée — et aucune géométrie du document ne "
                "le dirait (mesuré le 2026-08-31).")
    if not aveugles:
        print(f"[mutation vue] {nom_f} -> les {len(CELLULES)} cellules NOMMENT le rognage par une "
              f"forme ({(cellules_f[CELLULES[0][0]] or {}).get('alertes', {}).get('aveuPage', {}).get('forme')})"
              " · canal = REFUS DE CONCLURE (2), pas violation (1)")

    # --- PROPRIÉTÉ 8, DANS LES DEUX SENS ET AVANT TOUT VERDICT. L'arbre SAIN est mesuré en premier,
    #     dans la même session que les recouvrements : un aveu déjà sans encre sur l'arbre sain est
    #     une VIOLATION (rendue en 1 plus bas), pas une faute d'instrument, et il est écarté des
    #     attentes VERTES des scénarios au lieu de les faire refuser.
    liste_r = mutations_de_recouvrement(j, ja, jt)
    t_pixels = time.monotonic()
    mesures = mesurer_l_encre(moteur, documents,
                              [(SCENARIO_SAIN, "/* aucune mutation */", None)]
                              + [(n, f, None) for (n, f, _a) in liste_r]
                              + [(n, feuille_de_truquage(t, j, liste_r), t) for (n, t, _d) in PAIRES_TRUQUEES])
    duree_pixels = time.monotonic() - t_pixels
    sain = mesures[SCENARIO_SAIN]
    deja_sans_encre = {nc: set(aveux_sans_encre(sain[nc]["encre"])) for nc in sain}
    for nom, regle, attentes in liste_r:
        avant, resume, anciens_vus = len(aveugles), [], {}
        taillee = PREFIXE_DE_LA_NAPPE_TAILLEE in regle
        for (nc, _l, _lg, _h, _t) in CELLULES:
            m = mesures[nom][nc]
            # UNE NAPPE TAILLÉE SE JUGE SUR SA PRÉMISSE D'ABORD : non tenue, la cellule REFUSE, et rien n'y est jugé.
            premisses = premisses_de_la_nappe_taillee(nom, nc, m["taille"]) if taillee else []
            if premisses:
                aveugles.extend(premisses)
                continue
            vus = set(aveux_sans_encre(m["encre"]))
            aveugles.extend(ecarts_de_scenario(nom, nc, m["encre"], set(attentes[nc]), deja_sans_encre[nc]))
            resume.append(f"{nc}:" + (",".join(
                f"{n}={m['encre'][n]['masse']:.1f}/{len(tranches_recouvertes(m['encre'][n]))}t"
                for n in AVEUX_PEINTS if n in vus) or "vert(attendu)"))
            for a in m["anciens"]:
                anciens_vus.setdefault(a[:a.index(")") + 1] if a.startswith("(") else a[:20], []).append(nc)
        if len(aveugles) == avant:
            anciennes = ("AUCUNE propriété 1 à 7 ne la voit" if not anciens_vus else
                         "propriété(s) anciennes qui la voyaient déjà : "
                         + " ; ".join(f"{p} dans {', '.join(sorted(set(c)))}"
                                      for p, c in sorted(anciens_vus.items())))
            print(f"[recouvrement vu] {nom} -> " + " ".join(resume) + f" | {anciennes}")
            if taillee:
                print(f"[nappe taillée] {nom[:60]}… -> " + " ".join(
                    f"{nc}:" + ",".join(
                        f"{n}=fenêtre x[{p['x'][0]}..{p['x'][1]}] garde {p['garde_prevue']:.3f}/{p['garde_reelle']:.3f}"
                        f"{'' if p['net'] else ' (reste sous le seuil)'}"
                        for n, p in sorted(mesures[nom][nc]["taille"].items()))
                    for (nc, _l, _lg, _h, _t) in CELLULES)
                    + " (part de son encre gardée par la fenêtre : prévue sur la référence / mesurée dans le rendu réel)")
    # LES TÉMOINS DES CONTRÔLES : chaque paire truquée doit faire parler SON contrôle, et lui seul.
    for nom, truquage, attendu in PAIRES_TRUQUEES:
        (nc, m), = mesures[nom].items()
        defauts_releves = set(m["defauts"])
        if truquage == TRUQUAGE_DE_LA_NAPPE:
            defauts_releves |= defauts_du_temoin_de_la_nappe(nom, nc, m["taille"])
        if defauts_releves != {attendu} and truquage == TRUQUAGE_DE_LA_NAPPE:
            aveugles.append(
                f"« {nom} » DANS LA CELLULE `{nc}` — la prémisse de la nappe taillée devait la refuser (« {attendu} »), "
                f"et pour cette seule cause ; la garde y relève {sorted(defauts_releves) or 'AUCUN défaut'}. Une "
                "prémisse qui ne voit pas une nappe tombée ailleurs que là où elle a été taillée laisserait juger un "
                "scénario qui n'ôte pas la part qu'il prétend ôter.")
        elif defauts_releves != {attendu}:
            aveugles.append(
                f"« {nom} » DANS LA CELLULE `{nc}` — le contrôle « {attendu} » devait la refuser, et lui "
                f"seul ; la garde y relève {sorted(defauts_releves) or 'AUCUN défaut'}. Une paire qui bouge "
                "pendant la mesure serait comptée comme de l'encre — ou comme un recouvrement.")
        else:
            poses = "".join(
                f" · {n} : fenêtre x[{p['x'][0]}..{p['x'][1]}] garde {p['garde_reelle']:.3f} réel / "
                f"{p['garde_prevue']:.3f} prévu" for n, p in sorted(m["taille"].items()))
            print(f"[contrôle vu] {nom} -> {nc}: « {attendu} » relevé, et lui seul{poses}")
    # LE SECOND THÈME EST-IL PEINT AUTREMENT QUE LE PREMIER ? Sous chaque aveu, le fond réel (la capture
    # sans encre de sa région) d'une cellule du second thème doit différer de celui de la cellule de même
    # gabarit et de même langue du premier. Identiques À L'OCTET : la feuille ne peint plus le thème que la
    # console bascule (règle du thème retirée, attribut renommé d'un seul côté) — la cellule rejouerait
    # l'autre thème sous un nom qui n'est plus le sien, et la dérivation des thèmes ne dit plus la feuille.
    premier_t, second_t = jt["themes"]
    for (nc, langue, lg, _h, theme) in CELLULES:
        if theme != second_t:
            continue
        jumelle = next(c[0] for c in CELLULES if c[1] == langue and c[2] == lg and c[4] == premier_t)
        for n in AVEUX_PEINTS:
            f2, f1 = sain[nc]["encre"][n]["fond"], sain[jumelle]["encre"][n]["fond"]
            if f2 is not None and f2 == f1:
                aveugles.append(
                    f"LE THÈME « {second_t} » N'EST PAS PEINT sous {AVEUX_PEINTS[n]} [{nc}] : son fond y est "
                    f"identique à l'octet à celui du thème « {premier_t} » [{jumelle}]. La console bascule "
                    f"`data-{jt['cle']}` vers « {second_t} » (dérivé de `web/app.js`), et la feuille n'en peint "
                    "rien de différent : juger cette cellule rejouerait l'autre thème sous son nom.")
    lignes_saines, lignes_tranches = [], []
    for theme in jt["themes"]:
        cellules_t = [c[0] for c in CELLULES if c[4] == theme]
        for n in AVEUX_PEINTS:
            masses = [sain[nc]["encre"][n]["masse"] for nc in cellules_t]
            plancher = PLANCHERS_D_ENCRE[theme][n]
            lignes_saines.append(f"{theme}/{n} {min(masses):.1f}..{max(masses):.1f} (plancher {plancher}, "
                                 f"×{min(masses) / plancher:.2f})")
            parts, nets, nb = [], [], 0
            for nc in cellules_t:
                m = sain[nc]["encre"][n]
                for t, ref in m["reference"].items():
                    if ref > 0:
                        nb += 1
                        parts.append(m["tranches"].get(t, 0.0) / ref)
                        nets.append(math.exp(m["net"].get(t, 0.0)))
            nets.sort()
            lignes_tranches.append(
                f"{theme}/{n} {nb} tranches, part gardée min {min(parts) if parts else float('nan'):.3f} "
                f"(exigée {PART_DE_TRANCHE:g}), pixel le plus net par tranche : min {nets[0] if nets else 0:.2f}:1, "
                f"1er décile {nets[len(nets) // 10] if nets else 0:.2f}:1, médiane {nets[len(nets) // 2] if nets else 0:.2f}:1"
                f", sous 4,5:1 {sum(1 for x in nets if x < 4.5)}, sous 3:1 {sum(1 for x in nets if x < 3.0)}")
    print("[encre saine] " + " · ".join(lignes_saines)
          + f" — {len(liste_r) + 1} scénarios × {len(CELLULES)} cellules et {len(PAIRES_TRUQUEES)} paires "
            f"truquées en {duree_pixels:.0f} s, UN moteur")
    print("[tranches saines] " + " · ".join(lignes_tranches))

    if aveugles:
        refuser("L'INSTRUMENT NE MESURE PAS CE QU'IL PRÉTEND MESURER — "
                f"{len(aveugles)} mutation(s) INJECTÉE(S) n'ont pas fait rougir :\n  · "
                + "\n  · ".join(aveugles)
                + "\nAucun verdict n'est rendu : une garde aveugle qui verdit est pire que "
                  "pas de garde."
                + "\nLes cellules déjà rouges sur l'arbre sain ont été écartées des mutations : ce "
                  "refus porte sur des cellules SAINES, ou sur un recouvrement, une paire truquée ou "
                  "la distinction des thèmes.")

    # --- SENS VERT. LES MÊMES CELLULES, sans règle injectée (rendues avant les mutations).
    juges_en_defaut = eprouver_les_juges(cellules_vertes[CELLULES[0][0]], CELLULES[0][0])
    if juges_en_defaut:
        refuser("L'INSTRUMENT NE JUGE PAS CE QU'IL MESURE :\n  · " + "\n  · ".join(juges_en_defaut))
    temoin_vert = []
    for (nc, langue, lg, ht, _t) in CELLULES:
        for m in manquements_de_cellule(cellules_vertes[nc], sain[nc]["encre"], nc):
            temoin_vert.append(f"[{nc} · {langue} · {lg}x{ht}] {m}")

    # --- LE VERDICT sur la feuille de style RÉELLE.
    if temoin_vert:
        print(f"::error::(1) {len(temoin_vert)} propriété(s) VIOLÉE(S) — un aveu n'est pas "
              "peint là où il est lu :", file=sys.stderr)
        for m in temoin_vert:
            print(f"::error::  · {m}", file=sys.stderr)
        return CODE_VIOLATION

    rendus = len(liste) + 2
    gabarits = sorted({lg for (_n, _l, lg, _h, _t) in CELLULES}, reverse=True)
    langues = sorted({langue for (_n, langue, _lg, _h, _t) in CELLULES})
    themes = sorted({t for (_n, _l, _lg, _h, t) in CELLULES})
    nb_aveux = len(AVEUX_PEINTS)
    print(f"[P11.21-k P11.21-l] VERT — {len(PROPRIETES_JUGEES)} propriétés tenues sur "
          f"{nb_aveux} aveux, dans les {len(CELLULES)} cellules "
          f"({' · '.join(nom for (nom, _l, _lg, _h, _t) in CELLULES)} : {len(gabarits)} gabarits × "
          f"{len(langues)} langues × {len(themes)} thèmes). L'INSTRUMENT A ÉTÉ VALIDÉ DANS LES DEUX SENS AVANT CE VERDICT : "
          f"{len(liste)} mutations de style ont été vues rouges là où elles devaient l'être (dont des "
          "masquages venus d'un ANCÊTRE en `:has()`/`@media` par une propriété qui NE S'HÉRITE PAS, "
          "des ordres PEINTS inversés à rang de document INCHANGÉ, un rognage de fin de ligne qui "
          "coupe un démenti en laissant son nombre, et des règles SOUS CONDITION DE LARGEUR qui "
          f"mordent à {gabarits[-1]} et restent SANS EFFET à {gabarits[0]}) ; une mutation de plus "
          "NOMME un rognage par une FORME, sur le canal du REFUS ; et "
          f"{len(liste_r)} recouvrements injectés ont fait rougir la propriété 8 exactement sur les "
          "aveux attendus — nappes opaques que le pointeur traverse ou non, frère à `z-index` "
          "supérieur, recouvrement partiel sous le plancher, nappes opaques sur le TIERS, le QUART "
          "ou UN SEUL MOT d'un aveu de texte (tranches), le même mot sous un voile à 0,7, le BAS d'une fenêtre sous une "
          "nappe TAILLÉE sur l'encre de référence, dont la prémisse (part prévue, puis part réelle à l'écart "
          "admis près) est vérifiée avant de juger, un voile "
          "à 0,3 qui fait passer le texte sous la norme, une encre pâlie à 0,75, une encre pâle dont "
          "une minorité garde son contraste (la médiane, pas le maximum), le signe pâli à 0,3 "
          "que seul son plancher juge, les aveux de texte écrasés que leur plancher juge seul dans une "
          "partie des cellules, une nappe opaque animée qui s'efface après la mesure, nappes "
          "translucides à 0,7 et 0,9 dont presque chaque pixel change encore — pendant qu'un voile "
          "à 0,03, la même nappe hors de sa condition de largeur et la nappe propre au second "
          f"thème sous le premier restaient VERTES ; {len(PAIRES_TRUQUEES)} paires "
          "truquées ont fait parler chacune son contrôle (dont la nappe taillée posée un pixel plus bas, "
          "que sa prémisse a refusée), et les juges, la prémisse et la taille de la nappe ont été éprouvés sur "
          f"des mesures fabriquées. Sans elles, `{moteur}` peint les {nb_aveux} aveux visibles, opaques, encrés, de "
          "rectangle non vide et dans le document, dans chaque cellule : celui de la matrice ATT&CK "
          "AU-DESSUS de la première cellule avec sa marque de sous-compte non rognée, celui de la "
          "PAGE INCOMPLÈTE des alertes AU-DESSUS du compte qu'il qualifie ET de la première ligne, "
          "et la marque du COMPTE INCOMPLET collée à son nombre, non rognée, au-dessus de la "
          "première ligne — ET L'ENCRE DE CHACUN ATTEINT L'ÉCRAN : dans sa région, la masse de "
          "contraste qui disparaît quand son seul texte perd son encre atteint au moins son plancher, "
          "chaque tranche de chaque ligne garde au moins la moitié de l'encre qu'elle porte quand "
          "l'aveu est peint SEUL, le texte garde un pixel à 4,5:1 (la norme) dans chaque tranche dont "
          f"la référence en montre un à {PORTE_DE_CONTRASTE:.2f}:1, et le pixel le plus net de ses tranches "
          "de référence atteint 4,5:1 en médiane, "
          "et rien d'autre ne change à l'écran — sous CHAQUE thème. CE QUE CE VERT NE DIT PAS : les balisages sont DÉRIVÉS de `web/attack.js` et "
          "de `web/alerts.js`, non produits par `loadAttackMatrix` ni `dessinerLaListePlate` — ce "
          "qui est jugé est la FEUILLE DE STYLE et la chaîne d'ANCÊTRES sur la forme que les "
          "modules déclarent émettre, et pour les alertes AUCUN autre banc ne fait exister ces deux "
          "aveux (les appels du harnais ESM omettent l'argument `etat`) ; les deux panneaux sont "
          "peints dans le MÊME rendu, ce qui n'arrive pas dans la console ; AUCUN ROGNAGE N'EXISTE "
          "DANS LA FEUILLE RÉELLE À AUCUNE LARGEUR (mesuré le 2026-08-31 de 1600 à 360 px), donc ce "
          "que les propriétés 3 et 6 tiennent est la capacité de VOIR un rognage, pas l'existence "
          f"d'un rognage à corriger ; seules les largeurs {' et '.join(str(g) for g in gabarits)} "
          "sont rendues ; l'encre est jugée à UNE position de défilement par vue (l'aveu centré) et "
          "en temps réel — un recouvrement qui ne couvrirait qu'ailleurs n'est pas vu, un "
          "recouvrement animé SANS FIN fait refuser ; une nappe plus étroite que la moitié d'une "
          "demi-hauteur de ligne n'est pas vue ; le rendu de référence ne neutralise ni un `mask`, "
          "un `filter` ou un `outline` à décalage négatif posé sur l'aveu lui-même ou sur un ancêtre "
          "(une part de l'aveu ainsi éteinte n'est vue par aucune tranche), ni une règle `!important` "
          "plus spécifique que l'isolement ; et le signe « au moins » est peint par une police du SYSTÈME, sa masse "
          "saine dépend de la machine et son contraste est SOUS la norme sous les deux thèmes — il "
          "n'est pas soumis au seuil, c'est un défaut de `web/` que cette garde nomme sans le tenir.")
    print(f"[coût] {rendus} rendus sous `--dump-dom` ({len(liste)} mutations + 1 sonde de forme + "
          f"1 témoin vert), chacun peignant les {len(CELLULES)} cellules dans UN seul passage du "
          f"moteur ; puis {len(liste_r) + 1} scénarios de la propriété 8 (dont l'arbre sain) dans "
          f"UN SEUL moteur piloté, {len(VUES_PEINTES)} vues par cellule, 3 captures entières par vue et "
          "2 captures rognées par aveu (le rendu de référence), plus une capture d'étalonnage par cellule, "
          f"et {len(PAIRES_TRUQUEES)} paires truquées.")
    return CODE_OK


if __name__ == "__main__":
    sys.exit(main())
