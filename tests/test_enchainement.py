"""Combo « Énumération réseau » : Subfinder -> Naabu -> Nmap -> Nuclei, enchaînés."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vigie import combos, enchainement, interface_combos, lancer_seul, verdict  # noqa: E402

SUBFINDER = "www.exemple.fr\nmail.exemple.fr\nboutique.exemple.fr\nwww.exemple.fr\n"
NAABU = "\n".join(json.dumps(x) for x in [
    {"host": "exemple.fr", "ip": "203.0.113.5", "port": 443},
    {"host": "exemple.fr", "ip": "203.0.113.5", "port": 80},
    {"host": "www.exemple.fr", "ip": "203.0.113.5", "port": 443},
    {"host": "www.exemple.fr", "ip": "203.0.113.5", "port": 3306},
])
NMAP = """<?xml version="1.0"?><nmaprun>
<host><status state="up"/><address addr="203.0.113.5" addrtype="ipv4"/>
<hostnames><hostname name="exemple.fr"/></hostnames><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.58"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
</ports></host>
<host><status state="up"/><address addr="203.0.113.5" addrtype="ipv4"/>
<hostnames><hostname name="www.exemple.fr"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="8.0.36"/></port>
</ports></host></nmaprun>"""
NUCLEI = json.dumps({"template-id": "mysql-native-password", "matched-at": "www.exemple.fr:3306",
                     "info": {"name": "MySQL ouvert avec mot de passe natif",
                              "severity": "high"}})


def a_moi_sauf_boutique(nom, cible):
    """Propre cible : tout exemple.fr sauf boutique (hébergée chez un tiers)."""
    if cible.startswith("boutique."):
        raise lancer_seul.Refus("boutique.exemple.fr pointe vers un autre service.")
    return bool(lancer_seul.info(nom)["autorisation_requise"])


class TestDefinition(unittest.TestCase):
    def test_combo_dans_l_ordre(self):
        combo = combos.PAR_ID["reseau"]
        self.assertEqual(combo["titre"], "Énumération réseau")
        self.assertEqual([n for n, _ in combo["etapes"]],
                         ["Subfinder", "Naabu", "Nmap", "Nuclei"])
        self.assertEqual(combo["genre"], "actif")
        self.assertIn("reseau", verdict.QUESTIONS)

    def test_refuse_hors_de_mes_cibles(self):
        def pas_a_moi(nom, cible):
            if lancer_seul.info(nom)["autorisation_requise"]:
                raise lancer_seul.Refus("pas une de tes cibles")
            return False
        with self.assertRaises(combos.Refus):
            combos.preparer("reseau", "exemple.fr", propre=pas_a_moi)
        with self.assertRaises(combos.Refus):         # sans propre() : refusé aussi
            combos.preparer("reseau", "exemple.fr")

    def test_prepare_sur_mes_cibles(self):
        plan = combos.preparer("reseau", "https://exemple.fr/",
                               propre=a_moi_sauf_boutique)
        chaines = {e["outil"]: e.get("chaine") for e in plan["etapes"]}
        self.assertEqual(chaines, {"Subfinder": None, "Naabu": "sous_domaines",
                                   "Nmap": "portes_ouvertes", "Nuclei": "services"})


class TestLectures(unittest.TestCase):
    def test_hotes_domaine_d_abord_sans_doublon(self):
        self.assertEqual(enchainement.hotes("exemple.fr", SUBFINDER),
                         ["exemple.fr", "boutique.exemple.fr", "mail.exemple.fr",
                          "www.exemple.fr"])

    def test_portes_naabu(self):
        self.assertEqual(enchainement.portes_naabu(NAABU),
                         {"exemple.fr": {80, 443}, "www.exemple.fr": {443, 3306}})

    def test_services_nmap_et_adresses_nuclei(self):
        services = enchainement.services_nmap(NMAP)
        self.assertIn(("www.exemple.fr", 3306, "mysql"), services)
        self.assertEqual(enchainement.cibles_nuclei(services),
                         ["http://exemple.fr", "https://exemple.fr", "https://www.exemple.fr",
                          "www.exemple.fr:3306"])

    def test_adresse_service_porte_non_standard(self):
        self.assertEqual(enchainement.adresse_service("a.fr", 8443), "https://a.fr:8443")
        self.assertEqual(enchainement.adresse_service("a.fr", 8080), "http://a.fr:8080")
        self.assertEqual(enchainement.adresse_service("a.fr", 22, "ssh"), "a.fr:22")


class TestArguments(unittest.TestCase):
    def test_naabu_plusieurs_machines(self):
        _, args, _ = lancer_seul.ligne_lancement("Naabu", "exemple.fr")
        sortie = enchainement.arguments("Naabu", args, "exemple.fr",
                                        cibles=["exemple.fr", "www.exemple.fr"])
        self.assertEqual(sortie[:4], ["-host", "exemple.fr", "-host", "www.exemple.fr"])
        self.assertIn("-top-ports", sortie)

    def test_nmap_portes_precises(self):
        _, args, _ = lancer_seul.ligne_lancement("Nmap", "exemple.fr")
        sortie = enchainement.arguments("Nmap", args, "exemple.fr",
                                        cibles=["exemple.fr", "www.exemple.fr"],
                                        ports=[80, 443, 3306])
        self.assertNotIn("--top-ports", sortie)
        self.assertIn("80,443,3306", sortie)
        self.assertEqual(sortie[-2:], ["exemple.fr", "www.exemple.fr"])
        self.assertIn("-sV", sortie)

    def test_nuclei_une_option_par_adresse(self):
        _, args, _ = lancer_seul.ligne_lancement("Nuclei", "exemple.fr")
        sortie = enchainement.arguments("Nuclei", args, "exemple.fr",
                                        cibles=["https://exemple.fr", "a.exemple.fr:22"])
        self.assertEqual(sortie[:4], ["-u", "https://exemple.fr", "-u", "a.exemple.fr:22"])
        self.assertIn("medium,high,critical", sortie)

    def test_lancer_seul_passe_les_cibles(self):
        vu = {}

        def faux(commande, arguments, delai, **kw):
            vu["args"] = arguments
            return {"lance": True, "code": 0, "sortie": "", "erreurs": ""}
        with mock.patch.object(lancer_seul, "_lancer_commande", side_effect=faux), \
                mock.patch("shutil.which", return_value=None):
            lancer_seul.lancer("Naabu", "exemple.fr", propre_ok=True,
                               cibles=["exemple.fr", "www.exemple.fr"])
        self.assertEqual(vu["args"][:4], ["-host", "exemple.fr", "-host", "www.exemple.fr"])


class TestEntree(unittest.TestCase):
    def test_sous_domaine_qui_pointe_ailleurs_est_ecarte(self):
        res = enchainement.entree("sous_domaines", "Naabu", "exemple.fr",
                                  {"subfinder": SUBFINDER}, a_moi_sauf_boutique)
        self.assertEqual(res["cibles"], ["exemple.fr", "mail.exemple.fr", "www.exemple.fr"])
        self.assertEqual([m for m, _ in res["ecartes"]], ["boutique.exemple.fr"])
        self.assertIn("écarté", res["phrase"])

    def test_sans_subfinder_le_domaine_seul(self):
        res = enchainement.entree("sous_domaines", "Naabu", "exemple.fr", {},
                                  a_moi_sauf_boutique)
        self.assertEqual(res["cibles"], ["exemple.fr"])
        self.assertIn("n'a rien donné", res["phrase"])

    def test_nmap_recoit_les_portes_de_naabu(self):
        res = enchainement.entree("portes_ouvertes", "Nmap", "exemple.fr",
                                  {"naabu": NAABU, "_hotes": ["exemple.fr",
                                                              "www.exemple.fr"]}, None)
        self.assertEqual(res["cibles"], ["exemple.fr", "www.exemple.fr"])
        self.assertEqual(res["ports"], [80, 443, 3306])

    def test_naabu_ne_voit_rien_nmap_verifie(self):
        # Jamais « rien d'ouvert » sur l'avis d'un seul outil.
        res = enchainement.entree("portes_ouvertes", "Nmap", "exemple.fr",
                                  {"naabu": "", "_hotes": ["exemple.fr"]}, None)
        self.assertFalse(res["saute"])
        self.assertEqual((res["cibles"], res["ports"]), (["exemple.fr"], []))
        self.assertIn("vérifie", res["phrase"])

    def test_nuclei_saute_si_nmap_ne_voit_rien(self):
        vide = '<?xml version="1.0"?><nmaprun><host><status state="up"/></host></nmaprun>'
        res = enchainement.entree("services", "Nuclei", "exemple.fr", {"nmap": vide}, None)
        self.assertTrue(res["saute"])

    def test_nmap_sans_naabu_teste_ses_portes_habituelles(self):
        res = enchainement.entree("portes_ouvertes", "Nmap", "exemple.fr",
                                  {"_hotes": ["exemple.fr", "www.exemple.fr"]}, None)
        self.assertEqual(res["ports"], [])
        self.assertEqual(res["cibles"], ["exemple.fr", "www.exemple.fr"])

    def test_nuclei_recoit_les_services_de_nmap(self):
        res = enchainement.entree("services", "Nuclei", "exemple.fr", {"nmap": NMAP}, None)
        self.assertIn("www.exemple.fr:3306", res["cibles"])
        self.assertIn("https://exemple.fr", res["cibles"])

    def test_nuclei_sur_les_portes_de_naabu_si_nmap_absent(self):
        res = enchainement.entree("services", "Nuclei", "exemple.fr", {"naabu": NAABU}, None)
        self.assertIn("www.exemple.fr:3306", res["cibles"])


class TestCombo(unittest.TestCase):
    def test_lancement_enchaine(self):
        sorties = {"Subfinder": SUBFINDER, "Naabu": NAABU, "Nmap": NMAP, "Nuclei": NUCLEI}
        appels = []

        def faux(nom, cible, propre_ok=False, suivi=None, **kw):
            appels.append((nom, cible, kw))
            return {"lance": True, "code": 0, "sortie": sorties[nom], "outil": nom,
                    "explication": ["ok"], "traduction": "", "commande": nom}
        with tempfile.TemporaryDirectory() as dossier, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(interface_combos.interface_outils, "verifier_propre_cible",
                                  side_effect=lambda n, c, d: a_moi_sauf_boutique(n, c)):
            ident = interface_combos.lancer("combo=reseau&cible=exemple.fr", None,
                                            os.path.join(dossier, "journal"),
                                            os.path.join(dossier, "resultats"),
                                            os.path.join(dossier, "rapports"))
            for _ in range(200):
                if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
                    break
                time.sleep(0.05)
            page = interface_combos.page_resultat(ident)
        par_outil = {nom: kw for nom, _, kw in appels}
        self.assertEqual([n for n, _, _ in appels], ["Subfinder", "Naabu", "Nmap", "Nuclei"])
        self.assertEqual(par_outil["Subfinder"], {})
        self.assertNotIn("boutique.exemple.fr", par_outil["Naabu"]["cibles"])
        self.assertEqual(par_outil["Nmap"]["ports"], [80, 443, 3306])
        self.assertIn("www.exemple.fr:3306", par_outil["Nuclei"]["cibles"])
        self.assertIn("La conclusion", page)
        self.assertIn("Reçoit de Naabu", page)
        self.assertIn("écarté", page)
        # Une base de données ouverte à Internet + une faille grave : verdict « urgent ».
        conclusion = interface_combos.LANCEMENTS[ident]["conclusion"]
        self.assertEqual(conclusion["niveau"], "urgent")

    def test_rien_d_ouvert(self):
        appels = []

        def faux(nom, cible, propre_ok=False, suivi=None, **kw):
            appels.append(nom)
            return {"lance": True, "code": 0, "outil": nom, "explication": [],
                    "sortie": SUBFINDER if nom == "Subfinder" else "", "commande": nom}
        with tempfile.TemporaryDirectory() as dossier, \
                mock.patch.object(lancer_seul, "lancer", side_effect=faux), \
                mock.patch.object(interface_combos.interface_outils, "verifier_propre_cible",
                                  side_effect=lambda n, c, d: a_moi_sauf_boutique(n, c)):
            ident = interface_combos.lancer("combo=reseau&cible=exemple.fr", None,
                                            os.path.join(dossier, "journal"),
                                            os.path.join(dossier, "resultats"),
                                            os.path.join(dossier, "rapports"))
            for _ in range(200):
                if interface_combos.LANCEMENTS[ident]["etat"] == "fini":
                    break
                time.sleep(0.05)
            page = interface_combos.page_resultat(ident)
        # Naabu n'a rien vu : Nmap vérifie avec ses portes habituelles. Nmap (ici sans
        # sortie : pas de résultat) -> Nuclei repart des machines vérifiées.
        self.assertEqual(appels, ["Subfinder", "Naabu", "Nmap", "Nuclei"])
        self.assertIn("Naabu n&#x27;a vu aucune porte ouverte", page)
        self.assertIn("Nuclei teste directement", page)


if __name__ == "__main__":
    unittest.main()


# --- Conclusion du combo réseau, retours d'Anass du 13/12/2026 ----------------------
_HOTES = ["pavillon-noir.tech", "www.pavillon-noir.tech"]
_PORTES = (21, 23, 80, 110, 143)


def _sorties_reseau(nmap_confirme):
    naabu = "\n".join(json.dumps({"host": h, "ip": "1.2.3.4", "port": p})
                      for h in _HOTES for p in _PORTES)
    def etat(p):
        return "open" if p == 80 or nmap_confirme else "filtered"
    nmap = '<?xml version="1.0"?><nmaprun>' + "".join(
        f'<host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/>'
        f'<hostnames><hostname name="{h}"/></hostnames><ports>'
        + "".join(f'<port protocol="tcp" portid="{p}"><state state="{etat(p)}"/>'
                  f'<service name="x"/></port>' for p in _PORTES)
        + "</ports></host>" for h in _HOTES) + "</nmaprun>"
    return [{"outil": "Subfinder", "reussi": True, "lance_par_vigie": True,
             "sortie": "\n".join(_HOTES)},
            {"outil": "Naabu", "reussi": True, "lance_par_vigie": True, "sortie": naabu},
            {"outil": "Nmap", "reussi": True, "lance_par_vigie": True, "sortie": nmap},
            {"outil": "Nuclei", "reussi": True, "lance_par_vigie": True, "sortie": ""}]


class TestConclusionReseau(unittest.TestCase):
    def _conclure(self, nmap_confirme):
        combo = next(c for c in combos.COMBOS if c["id"] == "reseau")
        return verdict.conclure(combo, "pavillon-noir.tech", _sorties_reseau(nmap_confirme))

    def test_une_ligne_par_porte_et_le_compte_colle(self):
        c = self._conclure(True)
        portes = [p for p in c["problemes"] if p["cle"].startswith("porte:")]
        self.assertEqual(len(portes), 4)        # 21, 23, 110, 143 (80 = le site, normal)
        for p in portes:
            self.assertIn("pavillon-noir.tech et www.pavillon-noir.tech", p["titre"])
        self.assertIn("5 portes ouvertes (21, 23, 80, 110, 143)", c["en_bref"])

    def test_actions_par_gravite_telnet_d_abord_avec_www(self):
        c = self._conclure(True)
        self.assertIn("porte 23 (Telnet)", c["actions"][0])
        self.assertIn("www.pavillon-noir.tech", c["actions"][0])
        self.assertIn("110 et 143", c["actions"][1])     # une seule action pour les deux
        self.assertIn("SFTP", c["actions"][2])
        self.assertEqual(c["niveau"], "urgent")

    def test_risque_colle_aux_trouvailles(self):
        c = self._conclure(True)
        texte = " ".join(c["risques"])
        self.assertIn("en clair", texte)
        self.assertIn("Telnet", texte)
        self.assertNotIn("administration", texte)

    def test_porte_que_nmap_ne_confirme_pas_reste_a_verifier(self):
        c = self._conclure(False)
        self.assertIn("1 porte ouverte (80)", c["en_bref"])
        self.assertIn("ne confirme pas", c["en_bref"])
        telnet = next(p for p in c["problemes"] if p["cle"] == "porte:23")
        self.assertTrue(telnet["a_verifier"])
        self.assertEqual(c["problemes"][0]["cle"], "porte:23")   # toujours en tête
        self.assertTrue(c["actions"][0].startswith("Vérifier si la porte 23"))
        self.assertEqual(c["niveau"], "attention")
        self.assertIn("la porte 23 (Telnet)", c["verdict"])
        self.assertIn("(à vérifier)", verdict.en_html(c))
