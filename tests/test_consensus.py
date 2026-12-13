"""Consensus (07/12/2026) : outil principal du combo « Comptes d'un pseudo ».

Sorties d'exemple au format réel de Consensus 0.4.15 (--jsonl), relevé le 07/12/2026.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vigie import (bilan, combos, consensus, fiches_outils, interface_combos,  # noqa: E402
                   lancer_seul, lectures, registre, verdict)

AMONT = [{"id": "sherlock", "name": "Sherlock", "url": "https://github.com/sherlock-project/"
          "sherlock", "relationship": "origin", "recorded": True},
         {"id": "maigret", "name": "Maigret", "url": "https://github.com/soxoj/maigret",
          "relationship": "origin", "recorded": True}]


def ligne(site, url, hote, statut="found", confiance=0.83, faible=False, cite=True,
          categorie="coding", listes=12):
    return json.dumps({
        "query": "anass", "query_type": "username", "site": site, "site_id": site.lower(),
        "status": statut, "url": url, "category": categorie, "tags": [],
        "source": "sites-db", "confidence": confiance,
        "extra": {"_source_count": listes, "_weak_rule": faible,
                  "_page_mentions_query": cite, "_service_host": hote,
                  "_upstream_sources": ["sherlock", "maigret"]},
        "error": None, "upstream_repositories": AMONT}, ensure_ascii=False)


SORTIE = "\n".join([
    ligne("GitHub (User)", "https://github.com/anass", "github.com"),
    # Même site vu par une 2e règle, plus faible : une seule ligne, la plus sûre.
    ligne("github.sponsors", "https://github.com/sponsors/anass", "github.com",
          confiance=0.4, faible=True, listes=1),
    ligne("Reddit", "https://www.reddit.com/user/anass/", "reddit.com", listes=11),
    ligne("Tiny forum", "https://forum.exemple.org/u/anass", "forum.exemple.org",
          confiance=0.25, faible=True, cite=False, listes=1),
    ligne("Analyse", "https://exemple.org", "exemple.org", categorie="analysis"),
])


class TestLecture(unittest.TestCase):
    def test_comptes_surs_et_a_verifier_sans_doublon(self):
        c = consensus.comptes(SORTIE)
        self.assertEqual(set(c["surs"]), {"GitHub", "Reddit"})
        self.assertEqual(set(c["a_verifier"]), {"Tiny forum"})
        self.assertEqual(c["surs"]["GitHub"], "https://github.com/anass")

    def test_lecture_en_francais(self):
        texte = lectures.resumer("Consensus", SORTIE, "anass")
        self.assertIn("visible sur 2 sites : GitHub, Reddit", texte)
        self.assertIn(consensus.SOURCE, texte)
        self.assertIn("Peut-être là, à vérifier : Tiny forum", texte)
        self.assertIn("Ce qui peut se passer", texte)
        self.assertNotIn("{", texte)                 # jamais de JSON à l'écran

    def test_rien_trouve(self):
        texte = lectures.resumer("Consensus", "", "anass")
        self.assertIn("aucun des sites vérifiés", texte)

    def test_les_adresses_des_outils_d_origine_ne_sont_pas_des_comptes(self):
        # Le JSON cite github.com/sherlock-project… : jamais un compte.
        profils = combos.profils(SORTIE)
        self.assertEqual(set(profils), {"github.com", "reddit.com"})
        self.assertEqual(set(lectures.comptes_trouves(SORTIE)), {"GitHub", "Reddit"})
        self.assertEqual({t[1] for t in bilan.trouvailles(
            {"outil": "Consensus", "sortie": SORTIE}, "anass")}, {"github.com", "reddit.com"})


class TestInstallationEtLigne(unittest.TestCase):
    def test_catalogue_et_registre(self):
        info = lancer_seul.info("Consensus")
        self.assertEqual(info["lien"],
                         "https://github.com/OSINT-Experts-Society/Consensus-OSINT")
        self.assertEqual(info["famille"], "diag")
        self.assertIn("consensus", registre.HORS_DIAG_GRATUIT)   # personne : avec accord
        from vigie import installeur
        outil = [o for o in installeur.charger() if o["nom"] == "Consensus"][0]
        self.assertEqual(installeur.methodes(outil)[0],
                         ("pipx (documenté)", ["pipx", "install", "consensus-osint[modules]"]))

    def test_ligne_sans_fuites_ni_alerte(self):
        commande, arguments, verifiee = lancer_seul.ligne_lancement("Consensus", "anass")
        self.assertEqual(commande, "consensus")
        self.assertTrue(verifiee)
        self.assertIn("username:anass", arguments)
        self.assertIn("--no-breach", arguments)       # jamais de recherche de fuites
        self.assertIn("--jsonl", arguments)
        for interdit in ("--allow-loud", "--ai", "-r", "--recursive", "--browse"):
            self.assertNotIn(interdit, arguments)
        self.assertEqual(fiches_outils.fiche("consensus")["delai"], 15 * 60)


class TestSecours(unittest.TestCase):
    def test_consensus_absent_bascule(self):
        lancer, phrase = consensus.decision_secours("Sherlock", {"absent": True}, False)
        self.assertTrue(lancer)
        self.assertEqual(phrase, "Consensus non installé, résultats Sherlock/Maigret "
                                 "uniquement.")

    def test_consensus_a_trouve_pas_de_secours(self):
        lancer, phrase = consensus.decision_secours(
            "Maigret", {"lance": True, "code": 0, "sortie": SORTIE}, False)
        self.assertFalse(lancer)
        self.assertIn("déjà trouvé 2 comptes", phrase)
        self.assertIn("Coche", phrase)

    def test_seulement_des_indices_faibles_lance_le_secours(self):
        faible = ligne("Tiny forum", "https://forum.exemple.org/u/anass", "forum.exemple.org",
                       confiance=0.25, faible=True, cite=False, listes=1)
        self.assertTrue(consensus.decision_secours(
            "Sherlock", {"lance": True, "code": 0, "sortie": faible}, False)[0])

    def test_case_cochee_force(self):
        lancer, _ = consensus.decision_secours(
            "Maigret", {"lance": True, "code": 0, "sortie": SORTIE}, True)
        self.assertTrue(lancer)

    def test_consensus_muet_ou_en_panne(self):
        self.assertTrue(consensus.decision_secours(
            "Sherlock", {"lance": True, "code": 0, "sortie": ""}, False)[0])
        self.assertTrue(consensus.decision_secours(
            "Sherlock", {"lance": True, "code": 1, "sortie": "x"}, False)[0])
        self.assertTrue(consensus.decision_secours("Sherlock", None, False)[0])

    def test_instagram(self):
        self.assertTrue(consensus.ressemble_instagram("anass.b_84"))
        self.assertTrue(consensus.ressemble_instagram("@anass"))
        self.assertFalse(consensus.ressemble_instagram("anass..b"))
        self.assertFalse(consensus.ressemble_instagram("anass-b"))
        self.assertFalse(consensus.ressemble_instagram("a" * 31))


class TestCombo(unittest.TestCase):
    def test_ordre_et_secours(self):
        plan = combos.preparer("pseudos", "anass.b", accord=True, forcer=["Maigret"])
        noms = [e["outil"] for e in plan["etapes"]]
        self.assertEqual(noms, ["Consensus", "Osintgram", "Sherlock", "Maigret"])
        osintgram = plan["etapes"][1]
        self.assertTrue(osintgram["saute"])
        self.assertIn("Instagram", osintgram["raison"])
        sherlock, maigret = plan["etapes"][2:]
        self.assertTrue(sherlock["secours"] and maigret["secours"])
        self.assertFalse(sherlock["force"])
        self.assertTrue(maigret["force"])

    def test_pseudo_pas_instagram(self):
        plan = combos.preparer("pseudos", "anass-b", accord=True)
        self.assertEqual(plan["etapes"][1]["raison"], consensus.OSINTGRAM_PAS_INSTAGRAM)

    def test_toujours_avec_accord(self):
        with self.assertRaises(combos.Refus):
            combos.preparer("pseudos", "anass", accord=False)

    def test_page_cases_forcer(self):
        with mock.patch.object(interface_combos.presence, "etat", return_value={}):
            page = interface_combos.page()
        carte = page[page.index('id="combo-pseudos"'):]
        carte = carte[:carte.index("Lancer ce combo")]
        self.assertIn("name='forcer' value='Sherlock'", carte)
        self.assertIn("name='forcer' value='Maigret'", carte)
        self.assertNotIn("checked", carte)
        self.assertLess(carte.index("Consensus"), carte.index("Sherlock"))

    def _lancer(self, corps, sorties):
        lances = []

        def faux(nom, cible, propre_ok=False, suivi=None):
            lances.append(nom)
            if sorties.get(nom) is None:
                return {"lance": False, "absent": True, "outil": nom,
                        "explication": [f"{nom} n'est pas installé"], "commande": nom}
            return {"lance": True, "code": 0, "sortie": sorties[nom], "outil": nom,
                    "explication": ["ok"], "traduction": "résumé", "commande": nom}
        with tempfile.TemporaryDirectory() as journal, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux):
            ident = interface_combos.lancer(corps, None, journal)
            for _ in range(100):
                if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
                    break
                time.sleep(0.05)
            page = interface_combos.page_resultat(ident)
        return lances, page

    def test_consensus_trouve_sherlock_maigret_sautes(self):
        lances, page = self._lancer("combo=pseudos&cible=anass&accord=oui",
                                    {"Consensus": SORTIE})
        self.assertEqual(lances, ["Consensus"])
        self.assertIn("Consensus a déjà trouvé", page)
        self.assertIn(consensus.ETIQUETTE, page)
        self.assertIn(consensus.SOURCE, page)

    def test_case_forcer_maigret(self):
        sherlock = "[+] GitLab: https://gitlab.com/anass\n[-] Twitch: Not Found!\n"
        lances, page = self._lancer("combo=pseudos&cible=anass&accord=oui&forcer=Maigret",
                                    {"Consensus": SORTIE, "Maigret": sherlock})
        self.assertEqual(lances, ["Consensus", "Maigret"])
        # Les comptes de Consensus d'abord, puis ce que Maigret voit en plus.
        self.assertLess(page.index("github.com/anass"), page.index("gitlab.com/anass"))
        self.assertIn("Vu en plus par Maigret seulement : GitLab", page)

    def test_consensus_absent_bascule_sur_sherlock_maigret(self):
        sherlock = "[+] GitHub: https://github.com/anass\n[-] Twitch: Not Found!\n"
        lances, page = self._lancer("combo=pseudos&cible=anass&accord=oui",
                                    {"Sherlock": sherlock, "Maigret": sherlock})
        self.assertEqual(lances, ["Consensus", "Sherlock", "Maigret"])
        self.assertIn("Consensus non installé, résultats Sherlock/Maigret uniquement.", page)


class TestConclusion(unittest.TestCase):
    def test_consensus_absent_dit_pourquoi(self):
        sorties = [{"outil": "Consensus", "reussi": False, "lance_par_vigie": True,
                    "sortie": "", "absent": True},
                   {"outil": "Sherlock", "reussi": True, "lance_par_vigie": True,
                    "sortie": "[+] GitHub: https://github.com/anass\n"}]
        c = verdict.conclure(combos.PAR_ID["pseudos"], "anass", sorties)
        self.assertEqual(c["notes"], [consensus.ABSENT])
        self.assertFalse(any("Consensus" in d for d in c["desaccords"]))
        self.assertIn(consensus.ABSENT, verdict.en_html(c))

    def test_consensus_d_abord_et_a_verifier(self):
        sorties = [{"outil": "Consensus", "reussi": True, "lance_par_vigie": True,
                    "sortie": SORTIE}]
        c = verdict.conclure(combos.PAR_ID["pseudos"], "anass", sorties)
        titre = c["problemes"][0]["titre"]
        self.assertIn(consensus.SOURCE + " : GitHub, Reddit", titre)
        self.assertTrue(any("Tiny forum" in a for a in c["a_confirmer"]))


if __name__ == "__main__":
    unittest.main()
