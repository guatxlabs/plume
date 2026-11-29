#!/usr/bin/env python3
"""Un texte de déclencheur ou de vue que le démon a publié ne disparaît jamais sans être consigné (`P10.34-t`).

LE DÉFAUT QUE CETTE GARDE REND NON-ÉCRIVABLE
--------------------------------------------
La restauration juge le corps d'un déclencheur ou d'une vue de l'archive contre l'ensemble de référence que CE binaire
crée (`migrate::declencheurs_et_vues_de_reference`, couples nom et texte, à l'octet). Une archive porte les textes de la
version qui l'a écrite : le jour où une version change le texte d'un déclencheur (dans `db/schema.sql`, la chaîne de
migrations ou l'entretien), toute archive d'avant serait refusée, et rien ne le signalait. Le remède est un ensemble
NOMMÉ de textes historiques, `DECLENCHEURS_ET_VUES_HISTORIQUES` (`daemon/src/backup/restauration_liste_fermee.rs`), que
la restauration admet exactement comme un membre de la référence. Cette garde rend impossible d'oublier d'y consigner
l'ancien texte, et impossible d'y glisser un texte qu'aucune version n'a écrit.

CE QUI EST LU
-------------
Deux constantes, dans l'arbre de travail ET dans chaque révision de l'histoire qui a touché leur fichier :
  - `DECLENCHEURS_ET_VUES_PUBLIES` (`daemon/src/tests/restauration_textes_historiques_des_declencheurs_et_des_vues.rs`) : les textes
    de référence que la révision publie, qu'un témoin Rust tient égaux à l'ensemble de référence dérivé du binaire
    (`les_textes_publies_sont_l_ensemble_de_reference`). Un texte changé dans les sources rougit ce témoin ; le remettre
    d'accord retire l'ancien texte de cette liste, et c'est ici que ce retrait est jugé ;
  - `DECLENCHEURS_ET_VUES_HISTORIQUES` : l'ensemble historique consigné.
Chaque entrée s'écrit `("<nom>", r#"<texte>"#)` ; la lecture est TOTALE : une entrée d'une autre forme, une constante
déclarée deux fois, ou un compte d'entrées différent de la longueur déclarée rendent la constante illisible, et la garde
refuse de conclure plutôt que de juger une liste amputée. Une constante absente d'une révision passée veut dire qu'elle
n'existait pas encore ; absente de l'arbre, c'est un refus de conclure.

CE QUI EST JUGÉ
---------------
  (1) Tout couple qu'une révision passée a publié OU consigné est encore, dans l'arbre, publié ou consigné : un texte
      changé ou retiré sans que l'ancien entre dans l'ensemble historique rougit, et un texte historique retiré aussi.
  (2) Tout couple de l'ensemble historique de l'arbre a été PUBLIÉ par une révision passée : une entrée que rien n'a
      jamais porté élargirait ce que la restauration admet, elle rougit.
Le nom compte autant que le texte : un même texte sous un autre nom est un autre couple.

L'INSTRUMENT SE VALIDE AVANT DE RENDRE UN VERDICT
--------------------------------------------------
`epreuves()` joue le jugement et la lecture sur des corpus fabriqués, dans les deux sens (texte changé sans
consignation : rouge ; changé avec : vert ; entrée historique que rien n'a porté : rouge ; entrée consignée par le
passé que rien n'a publiée : rouge ; texte historique retiré : rouge ; texte retiré tout entier : rouge ; même texte
publié sous un autre nom, rien de consigné : rouge), la lecture sur
ses formes refusées, et la lecture de l'histoire dans un dépôt git jetable (texte publié par une révision antérieure à
la tête puis perdu : rouge ; consigné : vert ; clone superficiel, dépôt sans révision qui publie et révision passée à
constante illisible : refus de conclure). Une épreuve qui ne rend pas l'attendu fait refuser la garde.
Mutants éprouvés rouges (chacun seul, l'épreuve nommée échoue et la garde sort en 2) :
  - jugement (1) retiré (la garde aveugle à un changement) : « texte changé sans consignation » ;
  - jugement (1) sur le texte seul, sans le nom : « même texte publié sous un autre nom » ;
  - jugement (2) retiré : « entrée historique que rien n'a porté » ;
  - jugement (2) contre tout ce qui a été consigné au lieu de ce qui a été publié : « entrée consignée par le passé
    que rien n'a publiée » ;
  - constante illisible d'une révision passée lue comme absente : « révision passée illisible » ;
  - textes historiques passés ignorés dans (1) : « texte historique retiré » ;
  - lecture qui admet aussi une entrée en chaîne ordinaire : « entrée hors forme » ;
  - lecture sans le contrôle de la longueur déclarée : « longueur déclarée » ;
  - histoire réduite à la seule tête (`git log -1`) : « publié par une révision antérieure à la tête » ;
  - contrôle du clone superficiel retiré : « clone superficiel ».

CODES DE SORTIE
---------------
`0` rien de perdu, rien d'inventé ; `1` un texte perdu ou inventé ; `2` rien de probant : instrument faux, constante
absente ou illisible, histoire tronquée ou sans aucune révision qui publie.

CE QU'ELLE NE TIENT PAS
-----------------------
Elle ne dérive pas elle-même l'ensemble de référence : l'égalité entre la liste publiée et ce que le binaire crée est
tenue par le témoin Rust nommé ci-dessus, joué par la suite. Elle ne juge pas l'écrivain de la sauvegarde.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.realpath(os.path.join(ICI, "..", ".."))

PUBLIES = ("daemon/src/tests/restauration_textes_historiques_des_declencheurs_et_des_vues.rs", "DECLENCHEURS_ET_VUES_PUBLIES")
HISTORIQUES = ("daemon/src/backup/restauration_liste_fermee.rs", "DECLENCHEURS_ET_VUES_HISTORIQUES")

ENTREE = re.compile(r'\(\s*"([^"\\]*)"\s*,\s*r#"(.*?)"#\s*\)\s*,?', re.S)
INTERVALLE = re.compile(r"(?:\s+|//[^\n]*)*")


class Illisible(Exception):
    pass


def refus(msg):
    print(f"::error::{msg} — la garde REFUSE DE CONCLURE", file=sys.stderr)
    sys.exit(2)


def extraire(texte, nom):
    """Les couples de la constante `nom` dans `texte` ; None si elle n'y est pas déclarée ; Illisible si sa forme
    n'est pas celle que cette garde lit."""
    entete = re.compile(r"\bconst\s+" + nom + r"\s*:\s*\[\s*\(\s*&str\s*,\s*&str\s*\)\s*;\s*(\d+)\s*\]\s*=\s*\[")
    trouvees = list(entete.finditer(texte))
    if not trouvees:
        if re.search(r"\bconst\s+" + nom + r"\b", texte):
            raise Illisible(f"`{nom}` est déclarée sous une autre forme que `[(&str, &str); N] = [`")
        return None
    if len(trouvees) > 1:
        raise Illisible(f"`{nom}` est déclarée {len(trouvees)} fois")
    declaree = int(trouvees[0].group(1))
    i = trouvees[0].end()
    couples = []
    while True:
        i = INTERVALLE.match(texte, i).end()
        if texte.startswith("]", i):
            break
        e = ENTREE.match(texte, i)
        if not e:
            raise Illisible(f"`{nom}` porte une entrée hors de la forme (\"<nom>\", r#\"<texte>\"#) (octet {i})")
        couples.append((e.group(1), e.group(2)))
        i = e.end()
    if len(couples) != declaree:
        raise Illisible(f"`{nom}` déclare {declaree} entrée(s) et en porte {len(couples)}")
    return couples


def juger(passes, publies, historiques):
    """(perdus, inventes). `passes` : [(révision, publiés passés ou None, historiques passés ou None)] ; `publies`,
    `historiques` : les couples de l'arbre. Un perdu est (couple, révision qui l'a porté)."""
    courant = set(publies) | set(historiques)
    deja_publies, deja = {}, {}
    for revision, p, h in passes:
        for couple in p or []:
            deja_publies.setdefault(couple, revision)
            deja.setdefault(couple, revision)
        for couple in h or []:
            deja.setdefault(couple, revision)
    perdus = sorted((c, r) for c, r in deja.items() if c not in courant)
    inventes = sorted(c for c in set(historiques) if c not in deja_publies)
    return perdus, inventes


def git(racine, *args):
    return subprocess.run(["git", "-C", racine, *args], capture_output=True, text=True)


def revisions(racine, chemin):
    fait = git(racine, "log", "--format=%H", "--", chemin)
    if fait.returncode != 0:
        return []
    return fait.stdout.split()


def lire_a(racine, revision, chemin, nom):
    """Les couples de `nom` à la révision `revision` ; None si le fichier n'y est pas. Une constante illisible dans
    une révision passée REMONTE : la passer sous silence ferait oublier tout ce que cette révision a publié."""
    fait = git(racine, "show", f"{revision}:{chemin}")
    if fait.returncode != 0:
        return None
    try:
        return extraire(fait.stdout, nom)
    except Illisible as e:
        raise Illisible(f"révision {revision[:8]} : {e}")


def analyser(racine):
    """(code, messages) sur le dépôt `racine`. Illisible remonte à l'appelant."""
    if git(racine, "rev-parse", "--is-shallow-repository").stdout.strip() == "true":
        return 2, ["l'historique est TRONQUÉ (clone superficiel) : les textes publiés par les révisions passées ne se "
                   "lisent pas, et un vert serait aveugle. Le pas de CI doit poser `fetch-depth: 0`."]
    courants = []
    for chemin, nom in (PUBLIES, HISTORIQUES):
        p = os.path.join(racine, chemin)
        if not os.path.isfile(p):
            return 2, [f"`{chemin}` est absent de l'arbre"]
        couples = extraire(open(p, encoding="utf-8").read(), nom)
        if couples is None:
            return 2, [f"`{nom}` n'est plus déclarée dans `{chemin}`"]
        courants.append(couples)
    passes = []
    for revision in revisions(racine, PUBLIES[0]):
        passes.append((revision, lire_a(racine, revision, *PUBLIES), None))
    for revision in revisions(racine, HISTORIQUES[0]):
        passes.append((revision, None, lire_a(racine, revision, *HISTORIQUES)))
    portees = sum(1 for _, p, _ in passes if p is not None)
    if portees == 0:
        return 2, [f"aucune révision de l'histoire ne publie `{PUBLIES[1]}` : il n'y a rien contre quoi juger l'arbre"]
    perdus, inventes = juger(passes, courants[0], courants[1])
    messages = []
    for (nom, texte), revision in perdus:
        messages.append(f"le texte de `{nom}` publié ou consigné par la révision {revision[:8]} n'est plus ni publié ni "
                        f"consigné : une archive écrite par cette version serait refusée. Consigner l'ancien texte, à "
                        f"l'octet, dans `{HISTORIQUES[1]}` ({HISTORIQUES[0]}). Texte : {texte[:160]!r}")
    for nom, texte in inventes:
        messages.append(f"`{HISTORIQUES[1]}` consigne pour `{nom}` un texte qu'aucune révision n'a publié : il "
                        f"élargirait ce que la restauration admet. Texte : {texte[:160]!r}")
    return (1 if messages else 0), (messages or [f"{len(courants[0])} texte(s) publié(s), {len(courants[1])} texte(s) "
                                                 f"historique(s), {portees} révision(s) qui publient relues : rien de "
                                                 f"perdu, rien d'inventé"])


def bloc(nom, couples):
    entrees = "".join(f'    ("{n}", r#"{t}"#),\n' for n, t in couples)
    return f"const {nom}: [(&str, &str); {len(couples)}] = [\n{entrees}];\n"


def epreuves():
    a, a2, b, z = ("event_ai", "T1"), ("event_ai", "T2"), ("event_ad", "U1"), ("cp_zz", "TZ")
    cas = [
        ("texte changé sans consignation", [("r1", [a], [])], [a2], [], 1),
        ("texte changé avec consignation", [("r1", [a], [])], [a2], [a], 0),
        ("entrée historique que rien n'a porté", [("r1", [a], [])], [a], [z], 1),
        ("rien de changé", [("r1", [a], [])], [a], [], 0),
        # La révision qui publiait l'ancien texte n'est pas dans l'histoire lue (fichier des textes publiés déplacé, par
        # exemple) : seule la consignation passée le porte.
        ("texte historique retiré", [("r2", [a2], [a])], [a2], [], 1),
        ("texte retiré tout entier", [("r1", [a, b], [])], [b], [], 1),
        ("même texte sous un autre nom", [("r1", [a], [])], [a2], [("event_ad", "T1")], 1),
        # Le texte publié reste publié, mais sous un autre nom, et rien n'est consigné : le jugement (2) n'a rien à
        # juger, seul le nom fait du couple passé un couple perdu.
        ("même texte publié sous un autre nom", [("r1", [a], [])], [("event_ad", "T1")], [], 1),
        # Une révision passée a consigné une entrée que rien n'a jamais publiée : l'avoir consignée ne la rend pas
        # admissible, seul un texte publié l'est.
        ("entrée consignée par le passé que rien n'a publiée", [("r1", [a], [z])], [a], [z], 1),
    ]
    for intitule, passes, publies, historiques, attendu in cas:
        perdus, inventes = juger(passes, publies, historiques)
        if (1 if perdus or inventes else 0) != attendu:
            return f"jugement, « {intitule} » : attendu {attendu}"

    multi = 'const X: [(&str, &str); 2] = [\n    // un commentaire\n    ("n1", r#"A "x" ]; // y\n  B"#),\n    ("n2", r#"C"#)\n];'
    if extraire(multi, "X") != [("n1", 'A "x" ]; // y\n  B'), ("n2", "C")]:
        return "lecture, « deux entrées, guillemets, crochet et commentaire dans le texte » : couples inexacts"
    if extraire("const X: [(&str, &str); 0] = [];", "X") != []:
        return "lecture, « constante vide » : attendu une liste vide"
    if extraire("const Y: [(&str, &str); 0] = [];", "X") is not None:
        return "lecture, « constante absente » : attendu None"
    for intitule, texte in [
        ("entrée hors forme", 'const X: [(&str, &str); 2] = [("n1", r#"A"#), ("n2", "B")];'),
        ("longueur déclarée", 'const X: [(&str, &str); 2] = [("n1", r#"A"#)];'),
        ("autre forme de déclaration", 'const X: &[(&str, &str)] = &[("n1", r#"A"#)];'),
        ("déclarée deux fois", 'const X: [(&str, &str); 0] = [];\nconst X: [(&str, &str); 0] = [];'),
    ]:
        try:
            extraire(texte, "X")
            return f"lecture, « {intitule} » : attendu illisible"
        except Illisible:
            pass

    bac = tempfile.mkdtemp(prefix="garde-textes-historiques-")
    try:
        depot = os.path.join(bac, "depot")
        os.makedirs(depot)
        ident = ["-c", "user.name=guatxlabs", "-c", "user.email=noreply@guatx.com", "-c", "commit.gpgsign=false",
                 "-c", "core.hooksPath=/dev/null"]

        def poser(publies, historiques):
            for (chemin, nom), couples in ((PUBLIES, publies), (HISTORIQUES, historiques)):
                p = os.path.join(depot, chemin)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                open(p, "w", encoding="utf-8").write(bloc(nom, couples))

        def valider(message):
            git(depot, "add", PUBLIES[0], HISTORIQUES[0])
            return git(depot, *ident, "commit", "-q", "-m", message).returncode == 0

        if git(depot, "init", "-q").returncode != 0:
            return "histoire : `git init` a échoué"
        poser([a], [])
        if analyser(depot)[0] != 2:
            return "histoire, « dépôt sans révision qui publie » : attendu un refus de conclure"
        if not valider("v1"):
            return "histoire : premier commit impossible"
        poser([a2, b], [])
        if not valider("v2") or not valider_vide(depot, ident):
            return "histoire : commits suivants impossibles"
        for intitule, publies, historiques, attendu in [
            ("publié par une révision antérieure à la tête puis perdu", [a2, b], [], 1),
            ("consigné", [a2, b], [a], 0),
            ("consigné et une entrée que rien n'a porté", [a2, b], [a, z], 1),
        ]:
            poser(publies, historiques)
            if analyser(depot)[0] != attendu:
                return f"histoire, « {intitule} » : attendu {attendu}"
        superficiel = os.path.join(bac, "superficiel")
        if subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + depot, superficiel],
                          capture_output=True).returncode != 0:
            return "histoire : clone superficiel impossible"
        if analyser(superficiel)[0] != 2:
            return "histoire, « clone superficiel » : attendu un refus de conclure"

        # Une révision passée dont la constante est illisible (elle déclare trois entrées et en porte deux, dont
        # `event_ad`) ; l'arbre ne publie plus que `event_ai`. Ignorer cette révision ferait oublier `event_ad` :
        # la garde doit refuser de conclure, pas verdir.
        illisible = os.path.join(bac, "illisible")
        os.makedirs(illisible)
        if git(illisible, "init", "-q").returncode != 0:
            return "histoire : `git init` a échoué (révision illisible)"
        for (chemin, nom), contenu in ((PUBLIES, bloc(PUBLIES[1], [a, b]).replace("; 2]", "; 3]", 1)),
                                       (HISTORIQUES, bloc(HISTORIQUES[1], []))):
            p = os.path.join(illisible, chemin)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(contenu)
        git(illisible, "add", PUBLIES[0], HISTORIQUES[0])
        if git(illisible, *ident, "commit", "-q", "-m", "v1").returncode != 0:
            return "histoire : commit impossible (révision illisible)"
        open(os.path.join(illisible, PUBLIES[0]), "w", encoding="utf-8").write(bloc(PUBLIES[1], [a]))
        git(illisible, "add", PUBLIES[0])
        if git(illisible, *ident, "commit", "-q", "-m", "v2").returncode != 0:
            return "histoire : second commit impossible (révision illisible)"
        try:
            code = analyser(illisible)[0]
            return f"histoire, « révision passée illisible » : attendu un refus de conclure, rendu {code}"
        except Illisible:
            pass
    finally:
        shutil.rmtree(bac, ignore_errors=True)
    return None


def valider_vide(depot, ident):
    """Une troisième révision qui touche le fichier des textes publiés sans changer sa constante : la tête ne porte
    plus le texte perdu, seule une révision plus ancienne le porte."""
    p = os.path.join(depot, PUBLIES[0])
    open(p, "a", encoding="utf-8").write("// révision sans changement de la constante\n")
    git(depot, "add", PUBLIES[0])
    return git(depot, *ident, "commit", "-q", "-m", "v3").returncode == 0


def main():
    try:
        faute = epreuves()
    except Illisible as e:
        faute = f"une épreuve a rencontré une constante illisible : {e}"
    if faute:
        refus(f"instrument INVALIDE — {faute}")
    try:
        code, messages = analyser(RACINE)
    except Illisible as e:
        refus(str(e))
    if code == 2:
        refus(messages[0])
    for m in messages:
        if code == 1:
            print(f"::error file={HISTORIQUES[0]}::{m}", file=sys.stderr)
        else:
            print(m)
    return code


if __name__ == "__main__":
    sys.exit(main())
