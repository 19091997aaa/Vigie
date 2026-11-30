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
        texte = texte.split("\n" + lectures.TITRE_RISQUES)[0]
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


class TestRetoursDu30(unittest.TestCase):
    """Retours d'Anass du 30/11/2026 sur la VM : Lighthouse, Sherlock, SSLyze,
    Instaloader, Metagoofil, PhoneInfoga."""

    def test_lighthouse_dit_ce_qui_protege_ou_pas(self):
        donnees = {"categories": {"performance": {"score": 0.6}},
                   "audits": {"has-hsts": {"details": {"items": [{"severity": "High"}]}},
                              "clickjacking-mitigation": {"details": {"items": []}},
                              "is-on-https": {"score": 1}}}
        texte = lectures.resumer("Lighthouse", json.dumps(donnees), "exemple.fr")
        self.assertIn("pas complètement protégé", texte)
        self.assertIn("Manque : connexion chiffrée imposée (HSTS)", texte)
        self.assertIn("En place : protection contre l'affichage", texte)

    def test_sherlock_ou_on_le_trouve(self):
        sortie = ("[*] Checking username anass on:\n[+] GitHub: https://github.com/anass\n"
                  "[+] 7Cups: https://www.7cups.com/@anass\n[*] Search completed with 2 results")
        texte = lectures.resumer("Sherlock", sortie, "anass")
        self.assertTrue(texte.startswith("Ton pseudo « anass » est visible sur 2 sites"))
        self.assertIn("Ton pseudo est là : GitHub", texte)
        self.assertNotIn("Checking", texte)

    def test_sslyze_non_conforme_mozilla_n_est_pas_une_panne(self):
        sortie = (" * TLS 1.3 Cipher Suites:\n     The server accepted the following 3 cipher"
                  " suites:\n SCAN COMPLETED IN 2 S\n COMPLIANCE AGAINST MOZILLA TLS "
                  "CONFIGURATION\n x:443: FAILED - Not compliant.\n    * ciphers: bla\n")
        self.assertTrue(lectures.comprend("SSLyze", sortie, "x"))
        self.assertIn("chiffrements trop faibles", lectures.resumer("SSLyze", sortie, "x"))

    def test_instaloader_compte_inexistant(self):
        texte = lectures.resumer("Instaloader", "Profile anass does not exist.", "anass")
        self.assertIn("Aucun compte Instagram", texte)

    def test_lignes_verifiees_et_numero_international(self):
        _, args, verifiee = lancer_seul.ligne_lancement("Metagoofil", "exemple.fr")
        self.assertIn("-u", args)                     # sinon il cherche user_agents.txt
        self.assertTrue(lancer_seul.ligne_lancement("Instaloader", "x")[2])
        fiche = fiches_outils.fiche("phoneinfoga")
        for tape in ("07 12 34 56 78", "0033712345678", "712345678"):
            self.assertEqual(fiches_outils.adapter_cible("P", tape, fiche)[0], "+33712345678")


class TestRetoursDu30Soir(unittest.TestCase):
    """dnsx, Holehe, user-scanner, LinkChecker, « ce qui peut se passer »."""

    def test_dnsx_recoit_une_liste_de_noms(self):
        commande, args, _ = lancer_seul.ligne_lancement("dnsx", "pavillon-noir.tech")
        self.assertNotIn("-d", args)                  # -d exige une liste de mots
        fichier = args[args.index("-l") + 1]
        with open(fichier, encoding="utf-8") as f:
            noms = f.read().split()
        self.assertIn("pavillon-noir.tech", noms)
        self.assertIn("www.pavillon-noir.tech", noms)

    def test_holehe_ou_l_adresse_a_un_compte(self):
        sortie = ("*****\n   a@b.fr\n*****\n[+] spotify.com a****@gmail.com\n"
                  "[-] twitter.com\n[x] instagram.com\n\n[+] Email used, [-] Email not used,"
                  " [x] Rate limit\n120 websites checked in 10 seconds")
        texte = lectures.resumer("Holehe", sortie, "a@b.fr")
        self.assertIn("a un compte sur 1 site : Spotify", texte)
        self.assertNotIn("a****", texte)            # jamais l'adresse de secours
        self.assertIn(lectures.TITRE_RISQUES, texte)
        self.assertIn("-NP", lancer_seul.ligne_lancement("Holehe", "a@b.fr")[1])

    def test_user_scanner_la_et_pas_la(self):
        sortie = ("  [✔] GitHub [https://github.com/anass] (anass): Found\n"
                  "  [✘] Facebook (anass): Not Found\n  [!] Reddit (anass): Error (x)")
        texte = lectures.resumer("user-scanner", sortie, "anass")
        self.assertIn("Ton pseudo est là : GitHub", texte)
        self.assertIn("dont Facebook", texte)
        self.assertNotIn("Not Found", texte)

    def test_linkchecker_lien_casse_est_un_resultat(self):
        sortie = "That's it. 52 links in 52 URLs checked. 0 warnings found. 1 error found."
        self.assertTrue(lectures.comprend("LinkChecker", sortie, "x"))

    def test_ce_qui_peut_se_passer_vient_des_consequences(self):
        from vigie import consequences
        donnees = {"domain": "x.fr", "spf": {"record": "v=spf1 ~all", "valid": True},
                   "dmarc": {}}
        texte = lectures.resumer("checkdmarc", json.dumps(donnees), "x.fr")
        self.assertIn(consequences.CONSEQUENCES["dmarc"]["attaquant"], texte)
        html = lectures.en_html(texte)
        self.assertIn("class='risques'", html)
