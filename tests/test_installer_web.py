"""Le bouton « Installer » d'un outil pas installé (retour d'Anass, 13/12/2026)."""
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from vigie import installer_web, interface, interface_combos


class Verifications(unittest.TestCase):
    def test_consensus_installable(self):
        self.assertEqual(installer_web.verifier("consensus"), "Consensus")
        self.assertTrue(installer_web.proposable("Consensus"))

    def test_refus(self):
        for nom in ("", "outil-qui-n-existe-pas", "Osintgram"):
            self.assertFalse(installer_web.proposable(nom), nom)
        with self.assertRaises(installer_web.Refus):
            installer_web.verifier("outil-qui-n-existe-pas")

    def test_commande_meme_que_l_installeur(self):
        argv = installer_web.commande("Consensus", dossier_outils="/nulle/part")
        self.assertEqual(argv[1:6], ["-m", "vigie", "installer", "--outil", "Consensus"])
        self.assertIn("--rapport", argv)
        self.assertNotIn("--dest", argv)
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "bin"))
            argv = installer_web.commande("Consensus", dossier_outils=d)
            self.assertEqual(argv[-2:], ["--dest", d])

    def test_retour_toujours_interne(self):
        self.assertEqual(installer_web.retour_sur("/combos"), "/combos")
        for mauvais in ("//autre.site", "https://autre.site", "", "/\\autre"):
            self.assertEqual(installer_web.retour_sur(mauvais), "/combos")


class Deroulement(unittest.TestCase):
    def setUp(self):
        installer_web.SUIVIS.clear()
        self.addCleanup(installer_web.SUIVIS.clear)

    def _attendre(self, ident):
        for _ in range(200):
            if installer_web.SUIVIS[ident]["etat"] == "fini":
                return
            time.sleep(0.01)
        self.fail("installation jamais finie")

    def test_reussite_lue_dans_le_compte_rendu(self):
        appels = []
        with mock.patch.object(installer_web, "resultat", return_value=(True, "")):
            ident = installer_web.demarrer(
                "Consensus", "/combos", lanceur=lambda argv: (appels.append(argv), (0, "ok"))[1])
            self._attendre(ident)
        self.assertEqual(appels[0][5], "Consensus")
        page = installer_web.page(ident)
        self.assertIn("est installé et démarre bien", page)

    def test_echec_explique(self):
        with mock.patch.object(installer_web, "resultat", return_value=(False, "")):
            ident = installer_web.demarrer(
                "Consensus", lanceur=lambda argv: (1, "Traceback\nERROR: plus de place"))
            self._attendre(ident)
        page = installer_web.page(ident)
        self.assertIn("ne s'est pas installé", page)
        self.assertIn("Détail technique", page)
        self.assertIn("installer-linux.command", page)

    def test_une_seule_a_la_fois(self):
        attendre = threading.Event()
        ident = installer_web.demarrer(
            "Consensus", lanceur=lambda argv: (attendre.wait(2), (0, ""))[1])
        self.assertEqual(installer_web.demarrer("Consensus"), ident)
        self.assertIn("en cours", installer_web.page(ident))
        attendre.set()
        self._attendre(ident)

    def test_resultat_du_compte_rendu(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"details": [{"nom": "Consensus", "installe": True, "repond": True},
                                   {"nom": "Sherlock", "installe": True, "repond": False,
                                    "raison": "ne démarre pas"}]}, f)
        self.addCleanup(os.remove, f.name)
        self.assertEqual(installer_web.resultat("consensus", f.name), (True, ""))
        self.assertEqual(installer_web.resultat("Sherlock", f.name), (False, "ne démarre pas"))
        self.assertEqual(installer_web.resultat("Absent", f.name), (False, ""))


class Interface(unittest.TestCase):
    def test_bouton_a_cote_de_pas_installe(self):
        badge = interface_combos._badge("Consensus", {})
        self.assertIn("pas installé", badge)
        self.assertIn("action='/outil/installer'", badge)
        self.assertNotIn("/outil/installer", interface_combos._badge("Consensus",
                                                                    {"Consensus": True}))

    def test_route(self):
        with tempfile.TemporaryDirectory() as d:
            serveur = ThreadingHTTPServer(("127.0.0.1", 0), interface.fabrique(d, ""))
            threading.Thread(target=serveur.serve_forever, daemon=True).start()
            self.addCleanup(serveur.shutdown)
            self.addCleanup(serveur.server_close)
            base = f"http://127.0.0.1:{serveur.server_address[1]}"
            with self.assertRaises(urllib.error.HTTPError) as refus:
                urllib.request.urlopen(base + "/outil/installer", data=b"outil=inconnu")
            self.assertEqual(refus.exception.code, 400)
            self.assertIn("Outil inconnu", refus.exception.read().decode())
            installer_web.SUIVIS.clear()
            self.addCleanup(installer_web.SUIVIS.clear)
            vrai = installer_web.demarrer
            with mock.patch.object(installer_web, "demarrer", side_effect=lambda n, r: vrai(
                    n, r, lanceur=lambda argv: (0, "ok"))), \
                    mock.patch.object(installer_web, "resultat", return_value=(True, "")):
                reponse = urllib.request.urlopen(
                    base + "/outil/installer", data=b"outil=Consensus&retour=%2Fcombos")
                self.assertRegex(reponse.geturl(), r"/installer/[A-Za-z0-9_-]{8,40}$")
                for _ in range(200):
                    texte = urllib.request.urlopen(reponse.geturl()).read().decode()
                    if "en cours" not in texte:
                        break
                    time.sleep(0.01)
            self.assertIn("Consensus est installé", texte)


if __name__ == "__main__":
    unittest.main()
