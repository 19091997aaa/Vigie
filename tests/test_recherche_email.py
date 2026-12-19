"""Recherche d'une adresse e-mail (19/12/2026) : Consensus sur une adresse, Holehe
relancé après une pause quand des sites refusent de répondre."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vigie import combos, consensus, fiches_outils, lancer_seul, lectures  # noqa: E402
from tests.test_consensus import ligne  # noqa: E402


class RechercheEmail(unittest.TestCase):
    def test_consensus_accepte_une_adresse(self):
        fiche = fiches_outils.fiche("consensus")
        self.assertEqual(fiches_outils.adapter_cible("Consensus", "Jean@Exemple.fr", fiche)[0],
                         "jean@exemple.fr")
        self.assertEqual(fiches_outils.adapter_cible("Consensus", "@anass", fiche)[0], "anass")
        _, args, _ = lancer_seul.ligne_lancement("Consensus", "jean@exemple.fr")
        self.assertIn("email:jean@exemple.fr", args)
        self.assertNotIn("username:jean@exemple.fr", args)
        self.assertIn("--no-breach", args)
        self.assertNotIn("--allow-loud", args)
        _, args, _ = lancer_seul.ligne_lancement("Consensus", "anass")
        self.assertIn("username:anass", args)

    def test_combo_email_contient_consensus(self):
        noms = [nom for nom, _ in combos.PAR_ID["email"]["etapes"]]
        self.assertIn("Consensus", noms)
        self.assertIn("Holehe", noms)

    def test_lecture_consensus_adresse(self):
        sortie = ligne("Spotify", "https://open.spotify.com", "spotify.com")
        l1, _, puces, cles = consensus.lecture(sortie, "jean@exemple.fr")
        self.assertIn("L'adresse", l1)
        self.assertEqual(cles, ["comptes_mail"])
        self.assertIn("Spotify", lectures.comptes_adresse(sortie))

    def test_holehe_passages_reunis(self):
        premier = "[+] amazon.com\n[x] adobe.com\n[x] spotify.com\n[-] ebay.com\n" \
                  "120 websites checked in 10 seconds"
        second = "[x] amazon.com\n[+] adobe.com\n[-] spotify.com\n[-] ebay.com"
        reuni = lectures.fusionner_holehe([premier, second])
        self.assertEqual(lectures.holehe_muets(reuni), [])
        self.assertIn("[+] amazon.com", reuni)       # un « trouvé » n'est jamais perdu
        self.assertIn("[+] adobe.com", reuni)
        l1, _, _, _ = lectures.LECTURES["holehe"](reuni, "jean@exemple.fr")
        self.assertIn("2 sites", l1)

    def test_holehe_relance_apres_pause(self):
        sorties = ["[-] ebay.com\n[x] adobe.com\n[x] spotify.com",
                   "[-] ebay.com\n[+] adobe.com\n[x] spotify.com",
                   "[-] ebay.com\n[x] adobe.com\n[-] spotify.com"]
        appels, pauses = [], []

        def faux(commande, arguments, delai, **options):
            appels.append(arguments)
            return {"lance": True, "sortie": sorties[len(appels)]}

        compte = {"lance": True, "sortie": sorties[0]}
        with mock.patch.object(lancer_seul, "_lancer_commande", faux):
            lancer_seul._relancer_holehe("holehe", ["x@y.fr"], compte, 300, {},
                                         attendre=pauses.append)
        self.assertEqual(len(appels), 2)
        self.assertEqual(pauses, list(lancer_seul.PAUSES_HOLEHE))
        self.assertEqual(lectures.holehe_muets(compte["sortie"]), [])
        _, _, puces, _ = lectures.LECTURES["holehe"](compte["sortie"], "x@y.fr")
        self.assertIn("Un compte existe sur : Adobe (adobe.com)", puces)

    def test_holehe_muets_restants_expliques(self):
        reuni = lectures.fusionner_holehe(["[-] ebay.com\n[x] adobe.com",
                                           "[-] ebay.com\n[x] adobe.com"])
        l1, _, puces, _ = lectures.LECTURES["holehe"](reuni, "x@y.fr")
        self.assertIn("qui ont répondu", l1)
        self.assertTrue(any("même après 1 nouvel essai" in p for p in puces), puces)


if __name__ == "__main__":
    unittest.main()
