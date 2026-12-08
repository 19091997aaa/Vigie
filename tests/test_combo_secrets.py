"""Combo « Secrets exposés », modes rapide / complet de « Énumération réseau », et la
phrase « outils automatisés » des conclusions et rapports (07/12/2026)."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vigie import (combos, consequences, enchainement, interface_combos,  # noqa: E402
                   lancer_seul, lectures, rapport, secrets_site, verdict)

sys.path.insert(0, os.path.dirname(__file__))
from test_enchainement import NAABU, NMAP, SUBFINDER, a_moi_sauf_boutique  # noqa: E402

NMAP_LIGNE = ["-sT", "-Pn", "-T3", "--top-ports", "1000", "-sV", "--version-light",
              "-oX", "-", "exemple.fr"]
NUCLEI_LIGNE = ["-u", "exemple.fr", "-jsonl", "-silent", "-rate-limit", "20",
                "-severity", "medium,high,critical", "-stats", "-sj", "-si", "10"]
NAABU_LIGNE = ["-host", "exemple.fr", "-json", "-silent", "-rate", "200",
               "-top-ports", "1000"]

SECRET = "AKIAIOSFODNN7EXAMPLE"
TRUFFLEHOG = json.dumps({"DetectorName": "AWS", "Verified": False, "Raw": SECRET,
                         "Redacted": SECRET[:8],
                         "SourceMetadata": {"Data": {"Filesystem": {
                             "file": "{dossier}/001_app.js", "line": 12}}}})


def faire_attendre(ident):
    for _ in range(200):
        if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
            break
        time.sleep(0.05)


class TestModesReseau(unittest.TestCase):
    def test_naabu_complet_toutes_les_portes(self):
        args = enchainement.regler("Naabu", NAABU_LIGNE, "complet")
        self.assertIn("-p", args)
        self.assertEqual(args[args.index("-p") + 1], "-")
        self.assertNotIn("-top-ports", args)
        self.assertEqual(args[args.index("-rate") + 1], "500")
        self.assertEqual(enchainement.regler("Naabu", NAABU_LIGNE, "rapide"), NAABU_LIGNE)

    def test_nmap_services_et_versions(self):
        rapide = enchainement.regler("Nmap", NMAP_LIGNE, "rapide")
        self.assertIn("-sV", rapide)
        self.assertNotIn("--version-light", rapide)
        self.assertIn("--top-ports", rapide)
        complet = enchainement.regler("Nmap", NMAP_LIGNE, "complet")
        self.assertIn("-p-", complet)
        self.assertNotIn("--top-ports", complet)
        self.assertIn("--version-all", complet)
        self.assertEqual(complet[complet.index("--script") + 1], "default and safe")

    def test_nmap_complet_garde_les_portes_de_naabu(self):
        args = enchainement.arguments("Nmap", NMAP_LIGNE, "exemple.fr",
                                      ports=[80, 443], reglage="complet")
        self.assertEqual(args[args.index("-p") + 1], "80,443")
        self.assertNotIn("-p-", args)

    def test_nuclei(self):
        complet = enchainement.regler("Nuclei", NUCLEI_LIGNE, "complet")
        self.assertEqual(complet[complet.index("-severity") + 1], "low,medium,high,critical")
        secrets = enchainement.regler("Nuclei", NUCLEI_LIGNE, "secrets")
        self.assertEqual(secrets[secrets.index("-t") + 1], "http/exposures/")
        self.assertIn("info", secrets[secrets.index("-severity") + 1])

    def test_preparer_avec_un_mode(self):
        plan = combos.preparer("reseau", "exemple.fr", propre=a_moi_sauf_boutique,
                               mode="complet")
        self.assertEqual(plan["mode"], "complet")
        reglages = {e["outil"]: e.get("reglage") for e in plan["etapes"]}
        self.assertEqual(reglages, {"Subfinder": None, "Naabu": "complet",
                                    "Nmap": "complet", "Nuclei": "complet"})
        # Mode inconnu ou absent : rapide.
        self.assertEqual(combos.preparer("reseau", "exemple.fr", propre=a_moi_sauf_boutique,
                                         mode="n'importe")["mode"], "rapide")

    def test_carte_propose_les_deux_modes(self):
        carte = interface_combos._carte(combos.PAR_ID["reseau"], {})
        self.assertIn("name='mode' value='rapide' checked", carte)
        self.assertIn("value='complet'", carte)
        self.assertNotIn("name='mode'", interface_combos._carte(combos.PAR_ID["web"], {}))

    def test_combo_complet_transmet_le_mode(self):
        sorties = {"Subfinder": SUBFINDER, "Naabu": NAABU, "Nmap": NMAP, "Nuclei": ""}
        appels = {}

        def faux(nom, cible, propre_ok=False, suivi=None, **kw):
            appels[nom] = kw
            return {"lance": True, "code": 0, "sortie": sorties[nom], "outil": nom,
                    "explication": [], "commande": nom}
        with tempfile.TemporaryDirectory() as dossier, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(interface_combos.interface_outils, "verifier_propre_cible",
                                  side_effect=lambda n, c, d: a_moi_sauf_boutique(n, c)):
            ident = interface_combos.lancer("combo=reseau&cible=exemple.fr&mode=complet",
                                            None, os.path.join(dossier, "journal"),
                                            os.path.join(dossier, "resultats"),
                                            os.path.join(dossier, "rapports"))
            faire_attendre(ident)
            page = interface_combos.page_resultat(ident)
            with open(os.path.join(dossier, "journal", "lancements.jsonl"),
                      encoding="utf-8") as f:
                journal = f.read()
        self.assertEqual(appels["Subfinder"], {})
        self.assertEqual(appels["Naabu"]["reglage"], "complet")
        self.assertEqual(appels["Nmap"]["delai"], 90 * 60)
        self.assertEqual(appels["Nuclei"]["reglage"], "complet")
        self.assertIn("Mode : Complet", page)
        self.assertIn('"reglage": "complet"', journal)

    def test_lecture_nmap_dit_les_versions(self):
        l1, l2, puces = lectures._nmap(NMAP, "exemple.fr")
        self.assertIn("Derrière exemple.fr, porte 80 : Apache httpd 2.4.58 (web)", puces)
        self.assertIn("Derrière www.exemple.fr, porte 3306 : MySQL 8.0.36 (base de données)",
                      puces)
        self.assertTrue(any("logiciel et version non dits" in p for p in puces))


class TestTelechargement(unittest.TestCase):
    PAGES = {
        "https://exemple.fr/": b"<html><script src='/app.js'></script>"
                               b"<script src='https://cdn.autre.com/lib.js'></script>"
                               b"<a href='/contact'>c</a><a href='https://ailleurs.fr/x'>x</a>"
                               b"<a href='/photo.jpg'>p</a></html>",
        "https://exemple.fr/contact": b"<script src='https://static.exemple.fr/c.js'></script>",
        "https://exemple.fr/app.js": b"var k='x';\n//# sourceMappingURL=app.js.map",
        "https://exemple.fr/app.js.map": b"{\"sources\":[]}",
        "https://static.exemple.fr/c.js": b"var c=1;",
    }

    def lire(self, url):
        self.demandes.append(url)
        if url in self.PAGES:
            return self.PAGES[url], url
        return None, "introuvable"

    def test_seulement_le_site(self):
        self.demandes = []
        with tempfile.TemporaryDirectory() as dossier:
            res = secrets_site.telecharger("exemple.fr", dossier, lire=self.lire)
            adresses = sorted(res["fichiers"].values())
        self.assertEqual(adresses, sorted(["https://exemple.fr/", "https://exemple.fr/contact",
                                           "https://exemple.fr/app.js",
                                           "https://exemple.fr/app.js.map",
                                           "https://static.exemple.fr/c.js"]))
        self.assertEqual(res["pages"], 2)
        self.assertFalse(any("autre.com" in d or "ailleurs.fr" in d or d.endswith(".jpg")
                             for d in self.demandes))

    def test_site_muet(self):
        with tempfile.TemporaryDirectory() as dossier:
            res = secrets_site.telecharger("exemple.fr", dossier,
                                           lire=lambda u: (None, "délai dépassé"))
        self.assertEqual(res["fichiers"], {})
        self.assertIn("ne répond pas", res["erreur"])


class TestTrufflehog(unittest.TestCase):
    def test_lancement_sans_garder_le_secret(self):
        vus = {}

        def telecharger(cible, dossier, lire=None):
            chemin = os.path.join(dossier, "001_app.js")
            with open(chemin, "w") as f:
                f.write("k")
            vus["dossier"] = dossier
            return {"fichiers": {chemin: "https://exemple.fr/app.js"}, "pages": 1,
                    "erreur": ""}

        def commande(cmd, arguments, delai, suivi=None, **kw):
            vus["arguments"] = arguments
            return {"lance": True, "code": 0, "secondes": 3, "erreurs": "",
                    "sortie": TRUFFLEHOG.replace("{dossier}", vus["dossier"])}
        with tempfile.TemporaryDirectory() as maison, \
                mock.patch.object(secrets_site, "TRAVAIL", maison), \
                mock.patch.object(secrets_site, "telecharger", side_effect=telecharger), \
                mock.patch("shutil.which", return_value="/usr/bin/trufflehog"), \
                mock.patch.object(lancer_seul, "_lancer_commande", side_effect=commande):
            compte = lancer_seul.lancer("TruffleHog", "exemple.fr", propre_ok=True)
            self.assertFalse(os.path.exists(vus["dossier"]))     # dossier effacé
        self.assertIn("--no-verification", vus["arguments"])
        self.assertIn(vus["dossier"], vus["arguments"])
        self.assertNotIn(SECRET, compte["sortie"])
        self.assertNotIn(SECRET[:8], compte["sortie"])
        self.assertNotIn(vus["dossier"], compte["commande"])
        donnees = secrets_site.lire(compte["sortie"])
        self.assertEqual(donnees["secrets"], [{"genre": "AWS",
                                               "url": "https://exemple.fr/app.js",
                                               "ligne": 12}])
        self.assertIn("1 secret trouvé (AWS)", compte["traduction"])
        self.assertIn("AWS dans https://exemple.fr/app.js, ligne 12", compte["traduction"])
        self.assertFalse(compte.get("panne"))

    def test_actif_hors_de_mes_cibles(self):
        with self.assertRaises(lancer_seul.Refus):
            lancer_seul.preparer("TruffleHog", "exemple.fr")

    def test_rien_a_lire_est_une_panne(self):
        sortie = json.dumps({"vigie": "secrets du site", "site": "exemple.fr", "pages": 0,
                             "fichiers": 0, "secrets": [], "erreur": "le site ne répond pas"})
        self.assertIn("aucun fichier", secrets_site.panne(sortie, ""))


def resume_trufflehog(secrets):
    return json.dumps({"vigie": "secrets du site", "site": "exemple.fr", "pages": 3,
                       "fichiers": 9, "secrets": secrets, "erreur": ""})


HARVESTER = "[*] Emails found: 4\n----\n[*] Hosts found: 2\nwww.exemple.fr\nmail.exemple.fr\n"
NUCLEI_ENV = json.dumps({"template-id": "generic-env", "matched-at": "https://exemple.fr/.env",
                         "info": {"name": "DotEnv File Disclosure", "severity": "high"}})


class TestComboSecrets(unittest.TestCase):
    def test_definition(self):
        combo = combos.PAR_ID["secrets"]
        self.assertEqual([n for n, _ in combo["etapes"]],
                         ["TruffleHog", "theHarvester", "Nuclei"])
        self.assertEqual(combo["genre"], "actif")
        self.assertIn("secrets", verdict.QUESTIONS)
        self.assertIn("secret_expose", consequences.CONSEQUENCES)

    def test_refuse_hors_de_mes_cibles(self):
        with self.assertRaises(combos.Refus):
            combos.preparer("secrets", "exemple.fr")

    def test_nuclei_avec_les_modeles_exposures(self):
        plan = combos.preparer("secrets", "exemple.fr", propre=a_moi_sauf_boutique)
        reglages = {e["outil"]: e.get("reglage") for e in plan["etapes"]}
        self.assertEqual(reglages, {"TruffleHog": None, "theHarvester": None,
                                    "Nuclei": "secrets"})

    def lancer_combo(self, sorties):
        appels = {}

        def faux(nom, cible, propre_ok=False, suivi=None, **kw):
            appels[nom] = kw
            return {"lance": True, "code": 0, "sortie": sorties[nom], "outil": nom,
                    "explication": [], "commande": nom,
                    "traduction": lectures.resumer(nom, sorties[nom], cible)}
        with tempfile.TemporaryDirectory() as dossier, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(interface_combos.interface_outils, "verifier_propre_cible",
                                  side_effect=lambda n, c, d: a_moi_sauf_boutique(n, c)):
            ident = interface_combos.lancer("combo=secrets&cible=exemple.fr", None,
                                            os.path.join(dossier, "journal"),
                                            os.path.join(dossier, "resultats"),
                                            os.path.join(dossier, "rapports"))
            faire_attendre(ident)
            page = interface_combos.page_resultat(ident)
        return appels, interface_combos.LANCEMENTS[ident]["conclusion"], page

    def test_secret_trouve(self):
        sorties = {"TruffleHog": resume_trufflehog([{"genre": "Stripe",
                                                     "url": "https://exemple.fr/app.js",
                                                     "ligne": 4}]),
                   "theHarvester": HARVESTER, "Nuclei": NUCLEI_ENV}
        appels, conclusion, page = self.lancer_combo(sorties)
        self.assertEqual(appels["Nuclei"]["reglage"], "secrets")
        self.assertEqual(appels["Nuclei"]["delai"], 20 * 60)
        self.assertEqual(conclusion["niveau"], "urgent")
        cles = [p["cle"] for p in conclusion["problemes"]]
        self.assertEqual(cles[0], "secret_expose")
        self.assertIn("adresses_publiques", cles)
        self.assertTrue(any("Changer tout de suite" in a for a in conclusion["actions"]))
        self.assertTrue(any("Retirer du site le fichier sensible" in a
                            for a in conclusion["actions"]))
        self.assertEqual(conclusion["rapidite"], consequences.RAPIDITE)
        # La phrase : une seule fois sur la page, dans la conclusion.
        self.assertEqual(page.count("enchaînent ces mêmes vérifications"), 1)
        self.assertIn("Détail technique", page)
        self.assertNotIn(SECRET, page)

    def test_rien_trouve(self):
        sorties = {"TruffleHog": resume_trufflehog([]),
                   "theHarvester": "[*] No emails found.\n[*] No hosts found.\n",
                   "Nuclei": ""}
        _, conclusion, page = self.lancer_combo(sorties)
        self.assertEqual(conclusion["niveau"], "bon")
        self.assertEqual(conclusion["rapidite"], "")
        self.assertNotIn("enchaînent ces mêmes vérifications", page)
        self.assertTrue(any("aucune clé" in b for b in conclusion["bien"]))


class TestPhraseRapport(unittest.TestCase):
    def test_une_fois_dans_le_rapport(self):
        from vigie.modeles import CRITIQUE, IMPORTANT, Constat
        constats = [Constat("Exposition", CRITIQUE, "Une clé secrète est lisible sur le site",
                            "x", cle="secret_expose"),
                    Constat("Exposition", IMPORTANT, "DMARC absent", "y", cle="dmarc")]
        r = rapport.construire("X", "exemple.fr", "2026-12-07", constats, {}, [], None)
        self.assertTrue(r["scenarios"])
        for public in ("technique", "executif"):
            self.assertEqual(rapport.en_texte(r, public).count(
                "enchaînent ces mêmes vérifications"), 1, public)
            self.assertEqual(rapport.en_html(r, public).count(
                "enchaînent ces mêmes vérifications"), 1, public)
        self.assertEqual(rapport._menace({"scenarios": []}), "")


if __name__ == "__main__":
    unittest.main()
