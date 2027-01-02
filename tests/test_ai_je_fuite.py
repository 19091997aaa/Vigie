"""Page « Ai-je fuité ? » : mot de passe et adresse (02/01/2027)."""
import hashlib
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from vigie import ai_je_fuite as ajf
from vigie import fuites, interface
from vigie import interface_ai_je_fuite as page

SECRET = "Un secret & très+long é%"
EMPREINTE = hashlib.sha1(SECRET.encode()).hexdigest().upper()
REPONSE = f"{'0' * 35}:3\r\n{EMPREINTE[5:]}:1234\r\n{'F' * 35}:0"
XON = {"ExposedBreaches": {"breaches_details": [
    {"breach": "Adobe", "xposed_date": "2013", "industry": "Information Technology",
     "xposed_data": "Email addresses;Passwords"},
    {"breach": "Rencontres", "xposed_date": "2016", "industry": "Adult",
     "xposed_data": "Email addresses"}]}}
RIEN = {"BreachMetrics": None, "ExposedBreaches": None, "BreachesSummary": {"site": ""}}


def repond(code, corps=""):
    return mock.patch.object(ajf, "_lire", return_value=(
        code, corps if isinstance(corps, str) else json.dumps(corps)))


class MotDePasse(unittest.TestCase):
    def test_seuls_cinq_caracteres_partent(self):
        with repond(200, REPONSE) as lire:
            self.assertEqual(ajf.mot_de_passe(SECRET), 1234)
        url, entetes = lire.call_args[0]
        self.assertEqual(url, ajf.MOTS_DE_PASSE + EMPREINTE[:5])
        self.assertEqual(entetes, {"Add-Padding": "true"})

    def test_remplissage_et_absent(self):
        with repond(200, f"{EMPREINTE[5:]}:0"):
            self.assertEqual(ajf.mot_de_passe(SECRET), 0)
        with repond(200, f"{'0' * 35}:3"):
            self.assertEqual(ajf.mot_de_passe(SECRET), 0)

    def test_panne_n_est_jamais_une_bonne_nouvelle(self):
        for code, corps in ((0, ""), (503, ""), (200, ""), (200, "<html>")):
            with repond(code, corps), self.assertRaises(ajf.PasVerifie):
                ajf.mot_de_passe(SECRET)


class Adresse(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tempfile.mkdtemp()})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("HIBP_API_KEY", None)

    def test_case_obligatoire(self):
        with repond(200, XON) as lire:
            with self.assertRaises(ajf.Refus):
                ajf.adresse("moi@exemple.fr")
            with self.assertRaises(ajf.Refus):
                ajf.adresse("pas une adresse", accord=True)
        lire.assert_not_called()

    def test_trouvee_et_site_sensible_cache(self):
        with repond(200, XON):
            r = ajf.adresse("moi@exemple.fr", accord=True)
        self.assertEqual(r["source"], "XposedOrNot")
        self.assertEqual([f["nom"] for f in r["fuites"]], ["un site sensible", "Adobe"])
        self.assertTrue(r["fuites"][1]["mots_de_passe"])

    def test_absente(self):
        for code, corps in ((404, ""), (200, RIEN), (200, {"Error": "Not found"})):
            with repond(code, corps):
                self.assertEqual(ajf.adresse("moi@exemple.fr", accord=True)["fuites"], [])

    def test_pas_clair_donc_pas_verifie(self):
        for code, corps in ((429, ""), (0, ""), (502, ""), (200, "<html>"), (200, {}),
                            (200, {"ExposedBreaches": {"autre": 1}})):
            with repond(code, corps), self.assertRaises(ajf.PasVerifie):
                ajf.adresse("moi@exemple.fr", accord=True)

    def test_cle_hibp_prioritaire(self):
        with mock.patch.object(fuites, "cle", return_value="a" * 32), \
                mock.patch.object(fuites, "_demander", return_value=(404, None)), \
                repond(200, XON) as lire:
            r = ajf.adresse("moi@exemple.fr", accord=True)
        self.assertEqual(r, {"source": "Have I Been Pwned", "fuites": []})
        lire.assert_not_called()


class LaPage(unittest.TestCase):
    def setUp(self):
        self.serveur = ThreadingHTTPServer(("127.0.0.1", 0),
                                           interface.fabrique(tempfile.mkdtemp(), ""))
        threading.Thread(target=self.serveur.serve_forever, daemon=True).start()
        self.addCleanup(self.serveur.server_close)
        self.addCleanup(self.serveur.shutdown)
        self.base = f"http://127.0.0.1:{self.serveur.server_port}"

    def _lire(self, chemin, champs=None):
        corps = urllib.parse.urlencode(champs).encode() if champs else None
        with urllib.request.urlopen(self.base + chemin, corps, timeout=10) as r:
            return r.read().decode(), r.headers

    def test_parcours(self):
        self.assertIn("/ai-je-fuite", self._lire("/")[0])
        self.assertIn("Mon mot de passe", self._lire("/ai-je-fuite")[0])
        with repond(200, REPONSE):
            texte, entetes = self._lire("/ai-je-fuite/mot-de-passe", {"secret": SECRET})
        self.assertIn("a fuité", texte)
        self.assertIn("1 234 fois", texte)
        self.assertNotIn("très+long", texte)                # jamais réaffiché
        self.assertEqual(entetes["Cache-Control"], "no-store")
        with repond(0):
            texte, _ = self._lire("/ai-je-fuite/mot-de-passe", {"secret": SECRET})
        self.assertIn("Pas pu vérifier", texte)

    def test_adresse_echappee(self):
        mechant = dict(XON["ExposedBreaches"]["breaches_details"][0], breach="<script>x")
        with mock.patch.object(fuites, "cle", return_value=""), \
                repond(200, {"ExposedBreaches": {"breaches_details": [mechant]}}):
            texte = page.verifier_adresse("adresse=moi%40exemple.fr&accord=oui")
        self.assertIn("dans 1 fuite connue.", texte)
        self.assertNotIn("<script>x", texte)

    def test_refuse_depuis_le_telephone(self):
        with mock.patch.object(ThreadingHTTPServer, "finish_request",
                               lambda s, r, a: s.RequestHandlerClass(r, ("192.168.1.9", 1), s)), \
                repond(200, REPONSE) as lire:
            with self.assertRaises(urllib.error.HTTPError) as e:
                self._lire("/ai-je-fuite/mot-de-passe", {"secret": SECRET})
            self.assertEqual(e.exception.code, 403)
            lire.assert_not_called()


if __name__ == "__main__":
    unittest.main()
