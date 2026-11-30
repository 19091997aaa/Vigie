"""Collecte manuelle : coller des sorties d'outils, les lire en français, un seul rapport."""
import base64
import json
import os
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vigie import bilan, collecte, interface_collecte  # noqa: E402

from test_bilan import NMAP, ZAP_JSON  # noqa: E402

CHECKDMARC = json.dumps({"domain": "exemple.fr",
                         "spf": {"record": None, "valid": False, "error": "absent"},
                         "dmarc": {"record": None, "error": "absent"}})
SPIDERFOOT_CSV = ('"Scan Name","Updated","Type","Module","Source","F/P","Data"\n'
                  '"t","2026-11-30","IP Address","sfp_dnsresolve","exemple.fr","0","1.2.3.4"\n'
                  '"t","2026-11-30","Similar Domain","sfp_dnstwist","exemple.fr","0","exemp1e.fr"\n'
                  '"t","2026-11-30","IP Address","sfp_dnsresolve","exemple.fr","1","9.9.9.9"\n')
INCONNU = ("ARTEX run on https://www.exemple.fr/login\n"
           "[HIGH] Possible CVE-2023-12345 on admin.exemple.fr\n"
           "[info] host 1.2.3.4 responded\n")
PNG = "data:image/png;base64," + base64.b64encode(
    b"\x89PNG\r\n\x1a\n" + b"\x00" * 40).decode()


class TestBlocs(unittest.TestCase):
    def test_deviner(self):
        self.assertEqual(collecte.deviner(NMAP), "Nmap")
        self.assertEqual(collecte.deviner(ZAP_JSON), "ZAP")
        self.assertEqual(collecte.deviner(SPIDERFOOT_CSV), "SpiderFoot")
        self.assertEqual(collecte.deviner(CHECKDMARC), "checkdmarc")
        self.assertEqual(collecte.deviner("bonjour"), "")

    def test_ajouter_lister_retirer(self):
        with tempfile.TemporaryDirectory() as d:
            b = collecte.ajouter(d, "exemple.fr", "", "Mes portes", NMAP)
            self.assertEqual(b["outil"], "Nmap")
            self.assertEqual(b["garde"], collecte.GARDE_ACTIF)
            collecte.ajouter(d, "exemple.fr", "checkdmarc", "", CHECKDMARC)
            bilan.enregistrer(d, "Subfinder", "exemple.fr", "www.exemple.fr")
            liste = collecte.blocs(d, "exemple.fr")
            self.assertEqual([x["titre"] for x in liste], ["Mes portes", "Sortie de checkdmarc"])
            self.assertEqual(collecte.cibles(d), [("exemple.fr", 2)])
            # Un lancement de Vigie ne se retire jamais d'ici.
            autre = [l["id"] for l in bilan.lancements(d, "exemple.fr")
                     if l.get("depuis") != collecte.DEPUIS][0]
            with self.assertRaises(collecte.CollecteImpossible):
                collecte.retirer(d, autre)
            with self.assertRaises(collecte.CollecteImpossible):
                collecte.retirer(d, "../../etc/passwd")
            self.assertEqual(collecte.retirer(d, liste[0]["id"]), "Mes portes")
            self.assertEqual(len(collecte.blocs(d, "exemple.fr")), 1)

    def test_refus_en_francais(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(collecte.CollecteImpossible):
                collecte.ajouter(d, "", "Nmap", "", NMAP)
            with self.assertRaises(collecte.CollecteImpossible):
                collecte.ajouter(d, "exemple.fr", "Nmap", "", "   ")
            with self.assertRaises(collecte.CollecteImpossible):
                collecte.ajouter(d, "exemple.fr", "", "", "", "data:text/html;base64,AAAA")

    def test_capture(self):
        with tempfile.TemporaryDirectory() as d:
            b = collecte.ajouter(d, "exemple.fr", "Unlighthouse", "Scores", "", PNG)
            self.assertEqual(b["type_image"], "image/png")
            self.assertIn("Capture d'écran", collecte.resumer(b, "exemple.fr"))

    def test_spiderfoot_csv_lu(self):
        texte = collecte.normaliser("SpiderFoot", SPIDERFOOT_CSV)
        donnees = [e["data"] for e in bilan.spiderfoot.evenements(texte)]
        self.assertEqual(donnees, ["1.2.3.4", "exemp1e.fr"])   # faux positif écarté


class TestResumer(unittest.TestCase):
    def test_outil_connu(self):
        texte = collecte.resumer({"outil": "checkdmarc", "sortie": CHECKDMARC}, "exemple.fr")
        self.assertIn("faux e-mails", texte)
        self.assertIn("Ce qui peut se passer", texte)
        texte = collecte.resumer({"outil": "ZAP", "sortie": ZAP_JSON}, "exemple.fr")
        self.assertIn("ZAP a relevé 2 alertes", texte)
        self.assertIn("Aucune politique de contenu", texte)

    def test_outil_inconnu(self):
        texte = collecte.resumer({"outil": "ARTEX", "sortie": INCONNU}, "exemple.fr")
        self.assertIn("Vigie ne lit pas encore ARTEX", texte)
        self.assertIn("niveau élevé", texte)
        self.assertIn("CVE-2023-12345", texte)
        self.assertIn("admin.exemple.fr", texte)
        self.assertIn("1.2.3.4", texte)
        self.assertNotIn("[HIGH]", texte)          # jamais la ligne brute


class TestRapport(unittest.TestCase):
    def test_rapport_reunit_tout(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as sortie:
            collecte.ajouter(d, "exemple.fr", "", "Portes", NMAP)
            collecte.ajouter(d, "exemple.fr", "", "ZAP", ZAP_JSON)
            collecte.ajouter(d, "exemple.fr", "", "E-mails", CHECKDMARC)
            collecte.ajouter(d, "exemple.fr", "ARTEX", "Essai ARTEX", INCONNU)
            collecte.ajouter(d, "exemple.fr", "", "Capture", "", PNG)
            fait = collecte.faire_rapport(d, "exemple.fr", sortie, pdf=False)
            dossier = os.path.join(sortie, fait["nom"])
            with open(os.path.join(dossier, "rapport.json"), encoding="utf-8") as f:
                r = json.load(f)
            titres = [c["titre"] for b in r["blocs"].values() for c in b["constats"]]
            cles = {c["cle"] for b in r["blocs"].values() for c in b["constats"]}
            self.assertIn("csp", cles)                  # ZAP
            self.assertIn("dmarc", cles)                # checkdmarc, via lectures.py
            self.assertIn("cve-2023-12345", cles)       # outil inconnu
            self.assertTrue(any("3389" in t for t in titres))   # Nmap
            # Outils actifs collés : jamais une autorisation signée.
            self.assertFalse(r["autorisation"]["signee"])
            dmarc = [c for b in r["blocs"].values() for c in b["constats"]
                     if c["cle"] == "dmarc"][0]
            self.assertTrue(dmarc["consequences"])
            with open(os.path.join(dossier, "rapport.html"), encoding="utf-8") as f:
                page = f.read()
            self.assertIn("Les sorties d'outils réunies", page)
            self.assertIn("data:image/png;base64", page)
            self.assertNotIn("[HIGH]", page)
            with open(os.path.join(dossier, "rapport.txt"), encoding="utf-8") as f:
                self.assertIn("Essai ARTEX", f.read())

    def test_rapport_vide_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(collecte.CollecteImpossible):
                collecte.faire_rapport(d, "exemple.fr", d, pdf=False)


class TestInterface(unittest.TestCase):
    def test_pages(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as sortie:
            self.assertIn("Nouvelle collecte", interface_collecte.page(d))
            corps = urllib.parse.urlencode({"cible": "exemple.fr", "titre": "Portes",
                                            "outil": "", "contenu": NMAP, "image": ""})
            cible, phrase = interface_collecte.ajouter(d, corps)
            self.assertIn("outil reconnu : Nmap", phrase)
            page = interface_collecte.page_cible(d, cible)
            self.assertIn("Générer le rapport", page)
            self.assertIn("lu par Vigie", page)
            self.assertIn("reprendre", interface_collecte.page(d).lower())
            cible, fait = interface_collecte.faire_rapport(
                d, "cible=exemple.fr", sortie)
            self.assertIn("Rapport dirigeant", interface_collecte.page_rapport(cible, fait))
            lu = interface_collecte.fichier_rapport(sortie, fait["nom"], "rapport-executif.html")
            self.assertEqual(lu[1], "text/html")
            self.assertIsNone(interface_collecte.fichier_rapport(sortie, fait["nom"],
                                                                 "../../x"))


if __name__ == "__main__":
    unittest.main()
