"""La base de connaissances : scénarios métier + techniques MITRE ATT&CK (connaissances.py)."""
import importlib.util
import json
import os
import re
import unittest

from vigie import connaissances, consequences, failles, lectures, rapport, scenarios
from vigie.modeles import CRITIQUE, IMPORTANT, INFO, OK, Constat

ICI = os.path.dirname(os.path.abspath(__file__))

# Constats qui ne disent rien d'une attaque : pas de scénario, exprès.
SANS_SCENARIO = {"lenteur", "toutes_pages", "vitesse_sitespeed", "accessibilite", "liens_casses",
                 "tls13"}


class Donnees(unittest.TestCase):
    def test_petite_base(self):
        taille = sum(os.path.getsize(os.path.join(connaissances.DOSSIER, f))
                     for f in os.listdir(connaissances.DOSSIER))
        self.assertLess(taille, 200_000)   # quelques dizaines de Ko, jamais des Go

    def test_attribution_mitre(self):
        mention = connaissances.attribution()
        self.assertIn("The MITRE Corporation", mention["copyright"])
        self.assertIn("attack.mitre.org", mention["texte"])
        self.assertTrue(mention["version"])

    def test_techniques_completes(self):
        for tid, fiche in connaissances.base_attack()["techniques"].items():
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")
            for champ in ("nom_fr", "resume_fr", "nom_officiel", "url", "tactiques"):
                self.assertTrue(fiche.get(champ), f"{tid} : {champ}")
            self.assertTrue(fiche["url"].startswith("https://attack.mitre.org/techniques/"), tid)
            for exemple in fiche["exemples"]:
                self.assertTrue(exemple.get("qui") and exemple.get("source")
                                and exemple.get("texte_fr"), tid)

    def test_chaque_technique_sert(self):
        utilisees = {t for s in connaissances.scenarios() for t in s["techniques"]}
        self.assertEqual(set(connaissances.base_attack()["techniques"]) - utilisees, set())

    def test_scenarios_coherents(self):
        techniques = connaissances.base_attack()["techniques"]
        toutes_failles = failles.failles()
        tous_cas = failles.cas_reels()
        connues = (set(consequences.CONSEQUENCES)
                   | {"assureur_" + q for q in consequences.CONSEQUENCES_ASSUREUR}
                   | {"metadonnees", "archives"})
        ids = [s["id"] for s in connaissances.scenarios()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 25)
        for s in connaissances.scenarios():
            self.assertIn(s["gravite"], connaissances.GRAVITES, s["id"])
            for champ in ("titre", "resume", "recit", "comment_ca_commence"):
                self.assertTrue(s[champ], f"{s['id']} : {champ}")
            for champ in ("ce_que_ca_coute", "premiers_reflexes", "prevention"):
                self.assertTrue(s[champ], f"{s['id']} : {champ}")
            for tid in s["techniques"]:
                self.assertIn(tid, techniques, s["id"])
            for fid in s["failles"]:
                self.assertIn(fid, toutes_failles, s["id"])
            for cid in s["cas"]:
                self.assertIn(cid, tous_cas, s["id"])
            for cle in s["constats"]:
                self.assertIn(cle, connues, f"{s['id']} : clé inconnue {cle}")
            for motif in s["motifs"]:
                re.compile(motif)

    def test_toujours_peut(self):
        # Règle de consequences.py : un scénario dit ce qui PEUT arriver, jamais « va ».
        for s in connaissances.scenarios():
            for champ in ("resume", "recit"):
                self.assertRegex(s[champ], r"\bpeu(t|vent)\b", f"{s['id']} : {champ}")
                self.assertNotRegex(s[champ].lower(), r"\bvous allez\b", s["id"])

    def test_chaque_constat_de_securite_a_un_scenario(self):
        sans = [cle for cle in consequences.CONSEQUENCES
                if cle not in SANS_SCENARIO
                and not connaissances.scenarios_du_constat({"cle": cle, "niveau": IMPORTANT})]
        self.assertEqual(sans, [])


class Interrogation(unittest.TestCase):
    def test_pour_un_constat(self):
        info = connaissances.pour({"cle": "dmarc", "titre": "DMARC absent", "niveau": CRITIQUE})
        self.assertEqual(info["scenarios"][0]["id"], "faux_rib")
        self.assertIn("T1684.001", [t["id"] for t in info["techniques"]])
        self.assertTrue(info["scenarios"][0]["premiers_reflexes"])

    def test_constat_correct_rien(self):
        self.assertEqual(connaissances.pour({"cle": "dmarc", "niveau": OK}), {})

    def test_motif_pour_les_ports_du_bilan(self):
        constat = {"cle": "bilan_0123456789", "niveau": CRITIQUE,
                   "titre": "nmap : porte 3389 ouverte, bureau à distance"}
        ids = [s["id"] for s in connaissances.pour(constat)["scenarios"]]
        self.assertEqual(ids[0], "bureau_distance_expose")
        self.assertEqual(connaissances.scenarios_du_constat(
            {"titre": "Facture de 5000 euros", "niveau": CRITIQUE}), [])

    def test_cas_reels_forts_seulement(self):
        for s in connaissances.scenarios():
            for cas in connaissances.scenario(s["id"])["cas"]:
                self.assertEqual(failles.cas_reels()[cas["id"]]["fiabilite"], "forte")

    def test_pour_constats_sans_doublon_ni_info(self):
        constats = [{"cle": "spf", "titre": "SPF absent", "niveau": IMPORTANT},
                    {"cle": "dmarc", "titre": "DMARC absent", "niveau": CRITIQUE},
                    {"cle": "cms", "titre": "WordPress", "niveau": INFO}]
        liste = connaissances.pour_constats(constats)
        ids = [s["id"] for s in liste]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertNotIn("site_pirate", ids)            # « à savoir » ne déclenche rien
        self.assertEqual(liste[0]["declenche_par"], ["SPF absent", "DMARC absent"])

    def test_recherche_et_failles(self):
        self.assertIn("faux_patron", [s["id"] for s in connaissances.chercher("Virement")])
        self.assertEqual([s["id"] for s in connaissances.par_faille("F19")],
                         ["bureau_distance_expose"])
        self.assertEqual(connaissances.chercher(""), [])

    def test_technique_complete(self):
        t = connaissances.technique("T1486", complet=True)
        self.assertEqual(t["etapes"], ["Dégâts"])
        self.assertTrue(t["exemples"][0]["qui"])
        self.assertIn("splunk/attack_data", t["traces"]["url"])
        self.assertEqual(connaissances.technique("T9999"), {})


class Branchements(unittest.TestCase):
    def test_consequences_garde_ses_rubriques_et_ajoute_la_base(self):
        fiche = consequences.pour({"cle": "dmarc", "titre": "DMARC absent", "niveau": CRITIQUE})
        self.assertIn("attaquant", fiche)
        self.assertIn("scenarios", fiche)
        self.assertIn("techniques", fiche)

    def test_lectures_ajoutent_le_scenario(self):
        phrases = lectures.ce_qui_peut_se_passer(["dmarc"])
        self.assertTrue(any(p.startswith("Scénario possible : ") for p in phrases))

    def test_rapport_niveau_scenarios(self):
        dicts = [Constat("Conformité", CRITIQUE, "Pas de sauvegarde testée", "e",
                         cle="assureur_sauvegarde_testee").en_dict()]
        liste = scenarios.scenarios_pour(dicts)
        self.assertEqual(liste[0]["id"], "rancongiciel")
        self.assertTrue(liste[0]["reflexes"])
        # Les trois règles historiques gardent leur texte et gagnent les réflexes.
        dicts = [Constat("Mail", CRITIQUE, "t", "e", cle="dmarc").en_dict()]
        premier = scenarios.scenarios_pour(dicts)[0]
        self.assertIn("fausse facture", premier["titre"].lower())
        self.assertTrue(premier["reflexes"])
        # Jamais de scénario « basse » (mails en indésirables) parmi ce qu'un escroc peut faire.
        dicts = [Constat("Mail", IMPORTANT, "t", "e", cle="dkim").en_dict()]
        self.assertNotIn("mails_non_livres", [s["id"] for s in scenarios.scenarios_pour(dicts)])

    def test_rapport_affiche_scenario_et_mention_mitre(self):
        constats = [Constat("Réseau et postes", CRITIQUE,
                            "nmap : porte 3389 ouverte, accès à distance", "Vu par : Nmap.",
                            cle="bilan_abcdef0123")]
        r = rapport.construire("Essai", "ex.fr", "2026-11-30", constats, {}, [], None)
        page = rapport.en_html(r)
        self.assertIn("Scénario possible", page)
        self.assertIn("Si ça arrive", page)
        self.assertIn("The MITRE Corporation", page)
        self.assertIn("https://attack.mitre.org/techniques/T1133", page)
        texte = rapport.en_texte(r)
        self.assertIn("Techniques d'attaque (MITRE ATT&CK)", texte)
        self.assertIn("The MITRE Corporation", texte)


class Chantier(unittest.TestCase):
    def test_mise_a_jour_depuis_stix(self):
        spec = importlib.util.spec_from_file_location(
            "chantier_attack", os.path.join(ICI, "..", "chantier", "attack.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        objets = [
            {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "99.0",
             "modified": "2026-11-01T00:00:00Z"},
            {"type": "attack-pattern", "id": "ap1", "name": "Phishing",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1566",
                                      "url": "https://attack.mitre.org/techniques/T1566"}]},
            {"type": "attack-pattern", "id": "ap2", "name": "Spearphishing Link",
             "kill_chain_phases": [{"phase_name": "initial-access"}],
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1566.002",
                                      "url": "https://attack.mitre.org/techniques/T1566/002"}]},
            {"type": "intrusion-set", "id": "g1", "name": "FIN7",
             "external_references": [{"source_name": "mitre-attack",
                                      "url": "https://attack.mitre.org/groups/G0046"}]},
            {"type": "relationship", "id": "r1", "relationship_type": "uses",
             "source_ref": "g1", "target_ref": "ap2",
             "description": "[FIN7](https://attack.mitre.org/groups/G0046) sent links.(Citation: X)",
             "external_references": [{"source_name": "X", "url": "https://exemple.org/x"}]},
        ]
        par_id = {o["id"]: o for o in objets}
        techniques = {"T1566": objets[1], "T1566.002": objets[2]}
        base = {"techniques": {
            "T1566.002": {"nom_fr": "Mail piégé avec lien", "resume_fr": "…",
                          "exemples": [{"ref": "r1", "texte_fr": "FIN7 a envoyé des liens."}]},
            "T1234": {"nom_fr": "Disparue", "resume_fr": "…", "exemples": []}}}
        erreurs = module.mettre_a_jour(base, objets, par_id, techniques, objets[0])
        fiche = base["techniques"]["T1566.002"]
        self.assertEqual(fiche["nom_officiel"], "Phishing: Spearphishing Link")
        self.assertEqual(fiche["tactiques"], ["initial-access"])
        self.assertEqual(fiche["exemples"][0]["qui"], "FIN7")
        self.assertEqual(fiche["exemples"][0]["texte_officiel"], "FIN7 sent links.")
        self.assertEqual(fiche["exemples"][0]["texte_fr"], "FIN7 a envoyé des liens.")
        self.assertEqual(fiche["exemples"][0]["source"], "https://exemple.org/x")
        self.assertEqual(base["meta"]["version"], "99.0")
        self.assertIn("The MITRE Corporation", base["meta"]["attribution"])
        self.assertEqual(len(erreurs), 1)   # T1234 signalée, jamais effacée en silence


if __name__ == "__main__":
    unittest.main()
