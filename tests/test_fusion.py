"""Rapport fusionné (30/11/2026) : SpiderFoot + ZAP + Nmap sur une cible, un seul rapport
recoupé et sans doublons. ZAP lancé sans fenêtre (zap.py)."""
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vigie import bilan, combos, interface_combos, lancer_seul, zap  # noqa: E402
from vigie.modeles import CRITIQUE, OK  # noqa: E402

NMAP = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="51.15.0.10" addrtype="ipv4"/><hostnames><hostname name="exemple.fr"/></hostnames>
<ports>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="Apache httpd" version="2.4.58"/></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL"/></port>
</ports></host></nmaprun>"""

SPIDERFOOT = "[\n" + ",\n".join(json.dumps(x) for x in [
    {"type": "Web Server", "data": "Apache/2.4.58 (Ubuntu)"},
    {"type": "IP Address", "data": "51.15.0.10"},
    {"type": "Internet Name", "data": "www.exemple.fr"},
    {"type": "SSL Certificate Expiring", "data": "www.exemple.fr"},
    {"type": "SSL Certificate Expired", "data": "old.exemple.fr"}]) + "\n]"

ZAP = json.dumps({"@programName": "ZAP", "site": [{"@name": "https://exemple.fr", "alerts": [
    {"pluginid": "10036", "alert": "Server Leaks Version Information", "riskcode": "1",
     "instances": [{"uri": "https://exemple.fr/", "evidence": "Apache/2.4.58 (Ubuntu)"},
                   {"uri": "https://www.exemple.fr/contact#x", "evidence": "Apache/2.4.58"}]},
    {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set",
     "riskcode": "2", "instances": [{"uri": "https://exemple.fr/"}]},
    {"pluginid": "10017", "alert": "Cross-Domain JavaScript Source File Inclusion",
     "riskcode": "1", "instances": [{"uri": "https://ailleurs.com/x.js"}]}]}]})

LANCES = [{"outil": "SpiderFoot", "sortie": SPIDERFOOT, "garde": "propre cible"},
          {"outil": "OWASP ZAP", "sortie": ZAP, "garde": "propre cible"},
          {"outil": "Nmap", "sortie": NMAP, "garde": "propre cible"}]


class TestRecoupement(unittest.TestCase):
    def setUp(self):
        self.r = bilan.regrouper(LANCES, "exemple.fr")

    def _une(self, genre, cle):
        trouve = [t for t in self.r["genres"].get(genre, []) if t["cle"] == cle]
        self.assertEqual(len(trouve), 1, (genre, cle))
        return trouve[0]

    def test_version_visible_une_seule_ligne_vue_par_les_trois(self):
        t = self._une("faille", "versions_visibles")
        self.assertEqual(sorted(t["outils"]), ["Nmap", "OWASP ZAP", "SpiderFoot"])

    def test_meme_logiciel_meme_cle(self):
        t = self._une("techno", "apache")
        self.assertEqual(sorted(t["outils"]), ["Nmap", "OWASP ZAP", "SpiderFoot"])
        self.assertEqual(bilan.nom_logiciel("Apache httpd 2.4.58"),
                         bilan.nom_logiciel("Apache/2.4.58 (Ubuntu)"))

    def test_adresse_ip_recoupee(self):
        t = self._une("adresse", "51.15.0.10")
        self.assertEqual(sorted(t["outils"]), ["Nmap", "SpiderFoot"])

    def test_certificat_une_ligne_la_plus_grave(self):
        t = self._une("faille", "certificat")
        self.assertEqual(t["niveau"], CRITIQUE)
        self.assertIn("expiré", t["texte"])

    def test_portes_lues_comme_vues_d_internet(self):
        portes = {t["cle"]: t for t in self.r["genres"]["porte"]}
        # Une porte = une ligne, toutes machines réunies (13/12/2026).
        self.assertEqual(portes["porte:443"]["niveau"], OK)
        self.assertNotIn("administration", portes["porte:443"]["texte"])
        self.assertEqual(portes["porte:3306"]["niveau"], CRITIQUE)
        self.assertIn("exemple.fr", portes["porte:3306"]["machines"])

    def test_porte_d_une_vm_de_labo_garde_la_lecture_maison(self):
        prive = NMAP.replace("51.15.0.10", "192.168.1.20").replace(
            '<hostname name="exemple.fr"/>', "")
        t = bilan.trouvailles({"outil": "Nmap", "sortie": prive}, "192.168.1.20")
        porte = [x for x in t if x[0] == "porte" and x[1].endswith(":443")][0]
        self.assertIn("administration", porte[3])

    def test_pages_zap_de_la_cible_seulement(self):
        pages = {t["cle"] for t in self.r["genres"]["page"]}
        self.assertIn("https://www.exemple.fr/contact", pages)
        self.assertNotIn("https://ailleurs.com/x.js", pages)

    def test_rapport_relie_aux_consequences(self):
        cles = {c.cle for c in bilan.constats(self.r)}
        self.assertTrue({"csp", "versions_visibles", "certificat"} <= cles)
        grave = [c for c in bilan.constats(self.r) if c.cle == "certificat"][0]
        self.assertEqual(grave.sources, ["SpiderFoot"])
        self.assertIn("à confirmer", grave.explication)    # un seul outil l'a vu

    def test_import_zap_a_la_main_toujours_lu(self):
        t = bilan.trouvailles({"outil": "ZAP", "sortie": ZAP}, "exemple.fr")
        self.assertIn(("faille", "csp"), {(x[0], x[1]) for x in t})


class TestZap(unittest.TestCase):
    def test_plan_sans_attaque(self):
        p = zap.plan("https://exemple.fr", "/tmp/x")
        types = [j["type"] for j in p["jobs"]]
        self.assertEqual(types, ["passiveScan-config", "spider", "passiveScan-wait", "report"])
        self.assertNotIn("activeScan", types)
        self.assertEqual(p["jobs"][-1]["parameters"]["template"], "traditional-json")

    def test_lancable_seulement_sur_mes_cibles(self):
        self.assertTrue(lancer_seul.lancable_ici("OWASP ZAP"))
        with self.assertRaises(lancer_seul.Refus):
            lancer_seul.preparer("OWASP ZAP", "exemple.fr")
        prepa = lancer_seul.preparer("OWASP ZAP", "exemple.fr", propre_ok=True)
        self.assertEqual(prepa["cible"], "https://exemple.fr")

    def test_lancement_lit_le_rapport_ecrit_par_zap(self):
        # Un faux « zaproxy » : lit le plan, écrit le rapport, répond 2 (avertissement).
        with tempfile.TemporaryDirectory() as d:
            bin_ = os.path.join(d, "bin")
            os.makedirs(bin_)
            faux = os.path.join(bin_, "zaproxy")
            with open(faux, "w") as f:
                f.write("#!/usr/bin/env python3\nimport json, os, sys\n"
                        "plan = json.load(open(sys.argv[sys.argv.index('-autorun') + 1]))\n"
                        "rep = plan['jobs'][-1]['parameters']['reportDir']\n"
                        f"open(os.path.join(rep, 'zap-vigie.json'), 'w').write({ZAP!r})\n"
                        "print('Job spider finished')\nsys.exit(2)\n")
            os.chmod(faux, os.stat(faux).st_mode | stat.S_IEXEC)
            with mock.patch.object(zap, "TRAVAIL", os.path.join(d, "travail")), \
                    mock.patch.object(lancer_seul, "DOSSIER_TRAVAIL", os.path.join(d, "t")), \
                    mock.patch.object(lancer_seul.outils, "chemin_recherche",
                                      return_value=bin_ + os.pathsep + os.environ["PATH"]):
                compte = lancer_seul.lancer("OWASP ZAP", "exemple.fr", propre_ok=True)
            self.assertTrue(compte["sortie"].startswith("{"))
            self.assertEqual(compte["code"], 0)
            self.assertEqual(compte["code_zap"], 2)
            self.assertFalse(compte["panne"])
            self.assertTrue(combos.reussi(compte))
            self.assertIn("politique de contenu", compte["traduction"])
            # Le dossier de travail du lancement est rangé ; la « maison » de ZAP reste.
            self.assertEqual(os.listdir(os.path.join(d, "travail")), [zap.MAISON])

    def test_panne_en_francais(self):
        self.assertIn("Java", zap.panne("", "Unable to locate a Java Runtime"))
        self.assertEqual(zap.panne(ZAP, ""), "")


class TestCombo(unittest.TestCase):
    def test_refuse_hors_de_mes_cibles(self):
        with self.assertRaises(combos.Refus):
            combos.preparer("rapport", "exemple.fr")

    def test_enchaine_puis_fusionne_et_ecrit_le_rapport(self):
        sorties = {"SpiderFoot": SPIDERFOOT, "OWASP ZAP": ZAP, "Nmap": NMAP}
        lances = []

        def faux(nom, cible, propre_ok=False, suivi=None, variante=None):
            lances.append((nom, cible, propre_ok, variante))
            return {"lance": True, "code": 0, "sortie": sorties[nom], "outil": nom,
                    "explication": ["ok"], "traduction": "résumé", "commande": nom}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(interface_combos.interface_outils, "verifier_propre_cible",
                                  return_value=True):
            resultats, rapports = os.path.join(d, "res"), os.path.join(d, "rap")
            ident = interface_combos.lancer("combo=rapport&cible=exemple.fr", None,
                                            os.path.join(d, "journal"), resultats, rapports)
            for _ in range(200):
                if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
                    break
                time.sleep(0.05)
            page = interface_combos.page_resultat(ident)
            nom = interface_combos.LANCEMENTS[ident]["rapport"]
            self.assertTrue(os.path.exists(os.path.join(rapports, nom, "rapport.html")))
            # Chaque lancement est aussi gardé pour « Bilan d'une cible ».
            self.assertEqual(len(bilan.lancements(resultats, "exemple.fr")), 3)
        # ZAP puis Nmap l'un après l'autre ; SpiderFoot à part, en version rapide (10 min).
        self.assertEqual([x[0] for x in lances if x[0] != "SpiderFoot"], ["OWASP ZAP", "Nmap"])
        self.assertIn(("SpiderFoot", "exemple.fr", True, "rapide"), lances)
        self.assertTrue(all(x[2] for x in lances))
        self.assertIn("Rapport fusionné", page)
        self.assertIn(f"/rapport/{nom}", page)
        self.assertIn("vu par OWASP ZAP, Nmap, SpiderFoot", page)
        self.assertIn("recoupé", page)
        self.assertIn("voir sa page à part", page)
        self.assertIn("SpiderFoot rapide", page)

    def test_deux_niveaux(self):
        standard, approfondi = combos.PAR_ID["rapport"], combos.PAR_ID["approfondi"]
        for combo in (standard, approfondi):
            # SpiderFoot n'est plus dans la file : il tourne à part, borné dans le temps.
            self.assertNotIn("SpiderFoot", [n for n, _ in combo["etapes"]])
        self.assertEqual(standard["a_part"], [("SpiderFoot", "cible", "rapide")])
        self.assertEqual(approfondi["a_part"], [("SpiderFoot", "cible", "approfondi")])
        self.assertIn("plus long", approfondi["titre"])
        from vigie import spiderfoot
        self.assertEqual(spiderfoot.VARIANTES["rapide"]["delai"], 10 * 60)
        self.assertEqual(spiderfoot.VARIANTES["approfondi"]["delai"], 20 * 60)
        self.assertLess(set(spiderfoot.MODULES_RAPIDES), set(spiderfoot.MODULES))
        ligne, delai = spiderfoot.variante("approfondi")
        self.assertEqual(ligne[ligne.index("-m") + 1], ",".join(spiderfoot.MODULES))
        self.assertEqual(delai, 20 * 60)

    def test_spiderfoot_trop_long_laisse_de_cote(self):
        """SpiderFoot planté ou pas fini : le rapport se fait quand même avec ZAP + Nmap."""
        sorties = {"OWASP ZAP": ZAP, "Nmap": NMAP}

        def faux(nom, cible, propre_ok=False, suivi=None, variante=None):
            if nom == "SpiderFoot":
                raise RuntimeError("planté")
            return {"lance": True, "code": 0, "sortie": sorties[nom], "outil": nom,
                    "explication": ["ok"], "traduction": "résumé", "commande": nom}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(interface_combos.interface_outils, "verifier_propre_cible",
                                  return_value=True):
            ident = interface_combos.lancer("combo=rapport&cible=exemple.fr", None,
                                            os.path.join(d, "journal"), os.path.join(d, "r"),
                                            os.path.join(d, "rap"))
            for _ in range(200):
                if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
                    break
                time.sleep(0.05)
            self.assertTrue(interface_combos.LANCEMENTS[ident]["rapport"])
            page = interface_combos.page_resultat(ident)
        self.assertIn("Rapport fusionné", page)

    def test_rien_a_fusionner(self):
        combo = combos.PAR_ID["rapport"]
        self.assertEqual(interface_combos.fusionner(combo, "exemple.fr", []), (None, ""))
        self.assertEqual(interface_combos.fusionner(combos.PAR_ID["domaine"], "exemple.fr",
                                                    LANCES), (None, ""))


if __name__ == "__main__":
    unittest.main()
