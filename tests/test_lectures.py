"""Lecture simple en français des résultats d'outils (lectures.py, 30/11/2026)
et « à quoi ça sert » pour tous les outils."""
import json
import unittest

from vigie import fiches_outils, graphiques, lancer_seul, lectures, registre


class TestLectures(unittest.TestCase):
    def test_checkdmarc_dit_si_on_peut_usurper(self):
        donnees = {"domain": "pavillon-noir.tech", "dnssec": False,
                   "spf": {"record": "v=spf1 ~all", "valid": True,
                           "parsed": {"all": "softfail"}},
                   "dmarc": {"record": "v=DMARC1; p=none", "valid": True,
                             "tags": {"p": {"value": "none"}}}}
        texte = lectures.resumer("checkdmarc", json.dumps(donnees, indent=2),
                                 "pavillon-noir.tech")
        premiere = texte.splitlines()[0]
        self.assertIn("faux e-mails", premiere)
        self.assertNotIn("{", texte)                      # jamais de code à l'écran
        donnees["dmarc"]["tags"]["p"]["value"] = "reject"
        texte = lectures.resumer("checkdmarc", json.dumps(donnees), "pavillon-noir.tech")
        self.assertIn("bien protégés", texte)

    def test_dnstwist_explique_site_et_mail(self):
        sortie = json.dumps([
            {"fuzzer": "*original", "domain": "pavillon-noir.tech", "dns_a": ["1.2.3.4"]},
            {"fuzzer": "omission", "domain": "pavillo-noir.tech", "dns_a": ["5.6.7.8"],
             "dns_mx": ["mx.exemple"]},
            {"fuzzer": "hyphenation", "domain": "pavillon--noir.tech",
             "dns_mx": ["!ServFail"]},
        ])
        texte = lectures.resumer("dnstwist", sortie, "pavillon-noir.tech")
        self.assertIn("2 domaines", texte)
        self.assertIn("1 avec un site actif", texte)
        self.assertIn("1 qui peut envoyer ou recevoir des e-mails", texte)
        self.assertIn("hameçonnage", texte)
        self.assertIn("pavillo-noir.tech : site actif, e-mails possibles", texte)
        self.assertNotIn("dns_", texte.lower())
        self.assertNotIn("DNS-A", texte)

    def test_metadonnees_comptent_sans_recopier_les_noms(self):
        sortie = "File Name : a.jpg\nAuthor : Jean Dupont\nGPS Position : 48 deg N\n"
        texte = lectures.resumer("ExifTool", sortie, "/tmp/a.jpg")
        self.assertIn("lieu exact", texte)
        self.assertNotIn("Jean Dupont", texte)
        vide = lectures.resumer("Exiv2", "File name : a.jpg\nFile size : 12 Bytes\n", "a")
        self.assertIn("aucune information cachée", vide)

    def test_rien_trouve_explique_par_outil(self):
        self.assertIn("archives d'Internet", lectures.resumer("gau", "", "exemple.fr"))
        self.assertIn("normal", lectures.rien("gau"))

    def test_outil_sans_lecture_ne_recopie_pas_la_sortie(self):
        texte = lectures.resumer("Outil inconnu", "{\"a\": 1}\nligne brute", "x")
        self.assertIn("Détail technique", texte)
        self.assertNotIn("ligne brute", texte)

    def test_au_plus_deux_lignes_avant_les_puces(self):
        sortie = "\n".join(f"s{i}.exemple.fr" for i in range(20))
        texte = lectures.resumer("Subfinder", sortie, "exemple.fr")
        phrases = [l for l in texte.splitlines() if not l.startswith(("•", "…"))]
        self.assertEqual(len(phrases), 2)
        self.assertEqual(sum(1 for l in texte.splitlines() if l.startswith("•")),
                         lectures.MAX_PUCES)

    def test_chaque_outil_lancable_a_une_lecture(self):
        sans = [o["nom"] for o in registre.charger()
                if lancer_seul.lancable_ici(o["nom"])
                and o["nom"].lower() not in lectures.LECTURES
                and o["nom"].lower() not in ("spiderfoot", "owasp zap",   # lecteurs à eux
                                             "unlighthouse", "volatility 3",
                                             "skillspector")]
        self.assertEqual(sans, [])

    def test_en_html_sans_bloc_de_code(self):
        html = lectures.en_html("Ligne 1\nLigne 2\n• a\n• b")
        self.assertNotIn("<pre", html)
        self.assertIn("<li>a</li>", html)


class TestAQuoiCaSert(unittest.TestCase):
    def test_tous_les_outils_ont_une_phrase(self):
        for o in registre.charger():
            role = fiches_outils.fiche(o["nom"], o)["role"]
            self.assertNotEqual(role, o["categorie"].lower(), o["nom"])
            self.assertNotEqual(role, "outil du catalogue", o["nom"])

    def test_roles_ne_changent_pas_le_lancement(self):
        # Un rôle ajouté dans ROLES ne rend pas un outil lançable.
        self.assertFalse(lancer_seul.lancable_ici("Gobuster"))
        self.assertEqual(fiches_outils.fiche("Gobuster")["cible"], "inconnue")


class TestAdGuardRetire(unittest.TestCase):
    def test_adguard_home_n_est_plus_dans_vigie(self):
        noms = {o["nom"] for o in registre.charger()}
        self.assertNotIn("AdGuard Home", noms)
        self.assertNotIn("AdGuard Home", graphiques.INTERFACES)
        self.assertIsNone(lancer_seul.info("AdGuard Home"))


class TestPasDeDoubleHttps(unittest.TestCase):
    def test_nikto_et_katana_avec_une_adresse_complete(self):
        for nom in ("Nikto", "Katana"):
            _, args, _ = lancer_seul.ligne_lancement(nom, "https://pavillon-noir.tech")
            self.assertIn("https://pavillon-noir.tech", args)
            self.assertFalse(any("https://https://" in a for a in args), nom)


if __name__ == "__main__":
    unittest.main()
