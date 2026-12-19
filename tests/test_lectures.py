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

    # Sorties réelles de LinkChecker 10.6 en français (VM d'Anass, lamigo.fr, 15/12/2026).
    LC_503_FR = ("URL                   `https://lamigo.fr/'\n"
                 "URL Réelle            https://lamigo.fr/\n"
                 "Temps de vérification 0.005 secondes\n"
                 "Résultat              Erreur: 503 Service Temporarily Unavailable\n\n"
                 "Statistiques :\n"
                 "Fin. 1 link in 1 URL checked. 0 avertissements trouvées.. 1 erreur trouvée..\n")
    LC_SOUS_PAGES_FR = (
        "URL                   `/a'\nURL parente           https://x.fr/, ligne 1, col. 13\n"
        "Résultat              Erreur: 404 Not Found\n\n"
        "URL                   `/b'\nURL parente           https://x.fr/, ligne 1, col. 31\n"
        "Résultat              Erreur: 503 Service Temporarily Unavailable\n\n"
        "Fin. 4 links in 4 URLs checked. 0 avertissements trouvées.. 2 erreurs trouvées..\n")

    def test_linkchecker_503_des_le_depart_pas_verifie(self):
        sortie = self.LC_503_FR
        self.assertTrue(lectures.comprend("LinkChecker", sortie, "lamigo.fr"))
        self.assertIn("503", lectures.pas_verifie("LinkChecker", sortie))
        texte = lectures.resumer("LinkChecker", sortie, "lamigo.fr")
        self.assertIn("indisponible pour le moment", texte)
        self.assertIn("anti-robots", texte)
        self.assertNotIn("liens vérifiés", texte)
        self.assertNotIn("Service Temporarily", texte)
        # Version anglaise (machine en anglais) : même lecture.
        anglais = sortie.replace("Résultat  ", "Result    ").replace("Erreur", "Error") \
            .replace("0 avertissements trouvées.. 1 erreur trouvée..",
                     "0 warnings found. 1 error found.")
        self.assertIn("503", lectures.pas_verifie("LinkChecker", anglais))

    def test_linkchecker_503_sur_une_sous_page_pas_un_lien_casse(self):
        texte = lectures.resumer("LinkChecker", self.LC_SOUS_PAGES_FR, "x.fr")
        self.assertIn("4 liens vérifiés : 1 lien cassé", texte)
        self.assertIn("1 page n'a pas répondu sur le moment", texte)
        self.assertEqual(lectures.pas_verifie("LinkChecker", self.LC_SOUS_PAGES_FR), "")

    def test_erreur_503_traduite(self):
        from vigie import erreurs
        texte = erreurs.expliquer("Résultat Erreur: 503 Service Temporarily Unavailable")
        self.assertEqual(len(texte), 1)
        self.assertIn("indisponible pour le moment", texte[0])
        self.assertIn("réessaie plus tard", texte[0])

    def test_ce_qui_peut_se_passer_vient_des_consequences(self):
        from vigie import consequences
        donnees = {"domain": "x.fr", "spf": {"record": "v=spf1 ~all", "valid": True},
                   "dmarc": {}}
        texte = lectures.resumer("checkdmarc", json.dumps(donnees), "x.fr")
        self.assertIn(consequences.CONSEQUENCES["dmarc"]["attaquant"], texte)
        html = lectures.en_html(texte)
        self.assertIn("class='risques'", html)


class MessagesAnglaisReconnus(unittest.TestCase):
    """Sorties réelles relevées le 30/11/2026 (SSLyze 7, Instaloader 4.16, PhoneInfoga
    2.11, Metagoofil opsdisk) : chaque message doit être expliqué en français, et le
    BON message (pas un faux « fichier introuvable » ou « certificat »)."""

    def test_avertissement_sslyze_pas_un_probleme_de_certificat(self):
        from vigie import erreurs
        texte = ("trust_store.py:60: CryptographyDeprecationWarning: Parsed a serial "
                 "number which wasn't positive\n"
                 "  self._x509_store = Store(load_pem_x509_certificates(x))\n")
        self.assertEqual(erreurs.expliquer(texte), [])

    def test_instagram_introuvable_pas_un_fichier(self):
        from vigie import erreurs
        trouve = erreurs.expliquer("Profile pavillonnoir does not exist.")
        self.assertEqual(len(trouve), 1)
        self.assertIn("Instagram", trouve[0])

    def test_metagoofil_sans_google(self):
        from vigie import erreurs
        texte = ("[-] EXCEPTION: <urlopen error Tunnel connection failed>\nTraceback "
                 "(most recent call last):\nAttributeError: 'URLError' object has no "
                 "attribute 'code'")
        self.assertIn("Google", erreurs.expliquer(texte)[0])

    def test_phoneinfoga_indicatif(self):
        from vigie import erreurs
        self.assertIn("+33", erreurs.expliquer("invalid country code")[0])

    def test_numero_francais_incomplet_refuse_en_francais(self):
        from vigie import fiches_outils
        with self.assertRaises(fiches_outils.CibleInadaptee) as refus:
            fiches_outils.adapter_cible("PhoneInfoga", "07 12 34 56 7",
                                        {"cible": "telephone"})
        self.assertIn("10 chiffres", str(refus.exception))

    def test_message_inconnu_cite_la_ligne_cle(self):
        from vigie import lancer_seul
        phrases = lancer_seul.expliquer("Outil", {
            "lance": True, "code": 3, "verifiee": True,
            "sortie": "début\nError: quelque chose de bizarre\nfin"})
        self.assertTrue(any("« Error: quelque chose de bizarre »" in p for p in phrases))

    def test_motifs_generaux(self):
        from vigie import erreurs
        for texte in ("ssl.SSLError: [SSL: WRONG_VERSION_NUMBER] wrong version number",
                      "ConnectionResetError: Connection reset by peer",
                      "urllib.error.HTTPError: HTTP Error 503: Service Unavailable",
                      "json.decoder.JSONDecodeError: Expecting value: line 1 column 1",
                      "panic: runtime error: index out of range\ngoroutine 1 [running]:"):
            self.assertTrue(erreurs.expliquer(texte), texte)
        self.assertEqual(erreurs.expliquer("File \"x.py\", line 403, in f"), [])

    def test_metagoofil_zero_document_honnete(self):
        from vigie import lectures
        texte = lectures.resumer("Metagoofil", "[*] Results: 0 .pdf files found\n[+] Done!",
                                 "exemple.fr")
        self.assertIn("pas une preuve", texte)


class PlantagesVM(unittest.TestCase):
    """VM du 30/11/2026 : DNSRecon, Pa11y, Social Analyzer, WhatWeb, theHarvester, httpx."""

    def test_social_analyzer_ligne_valide(self):
        commande, arguments, verifiee = lancer_seul.ligne_lancement("Social Analyzer", "x")
        self.assertEqual(commande, "social-analyzer")
        self.assertTrue(verifiee)

    def test_whatweb_correctif_ruby(self):
        import os
        env = lancer_seul.environnement_outil("WhatWeb")
        self.assertIn("correctif_vigie.rb", env["RUBYOPT"])
        _, arguments, _ = lancer_seul.ligne_lancement("WhatWeb", "https://a.fr")
        self.assertNotIn("--no-errors", arguments)

    def test_pa11y_recoit_chrome_ou_refus_clair(self):
        from unittest import mock
        from vigie import pdf
        with mock.patch.object(pdf, "trouver_navigateur", return_value="/usr/bin/chromium"):
            env = lancer_seul.environnement_outil("Pa11y")
        self.assertEqual(env["PUPPETEER_EXECUTABLE_PATH"], "/usr/bin/chromium")
        with mock.patch.object(pdf, "trouver_navigateur", return_value=None):
            with self.assertRaises(lancer_seul.Refus) as refus:
                lancer_seul.preparer("Pa11y", "https://a.fr")
        self.assertIn("Firefox ne convient pas", str(refus.exception))

    def test_messages_reconnus(self):
        from vigie import erreurs
        self.assertIn("Python 3.14", erreurs.expliquer(
            "AttributeError: module 'urllib.request' has no attribute 'FancyURLopener'")[0])
        self.assertIn("Chrome", erreurs.expliquer("Error: Could not find Chrome (ver. 1)")[0])
        self.assertEqual(len(erreurs.expliquer("No module named social-analyzer")), 1)

    def test_dnsrecon_recette_depot_officiel(self):
        from vigie import recettes
        self.assertIn("officiel", recettes.pour("dnsrecon", "linux")[0])
class TestSubfinderHttpxHarvester(unittest.TestCase):
    """Retours d'Anass (30/11/2026) : « le résumé, c'est juste mon adresse »."""

    def test_subfinder_seulement_www_est_bon_signe(self):
        texte = lectures.resumer("Subfinder", "www.pavillon-noir.tech\n", "pavillon-noir.tech")
        self.assertIn("sous-domaines", texte.splitlines()[0])
        self.assertIn("bon signe", texte)
        self.assertNotIn(lectures.TITRE_RISQUES, texte)

    def test_subfinder_site_de_test_a_verifier(self):
        texte = lectures.resumer("Subfinder", "www.x.fr\ndev.x.fr\nboutique.x.fr", "x.fr")
        self.assertIn("À vérifier en priorité : dev.x.fr", texte)
        self.assertIn(lectures.TITRE_RISQUES, texte)

    def test_httpx_dit_a_quoi_il_sert(self):
        sortie = json.dumps({"input": "pavillon-noir.tech", "url": "https://pavillon-noir.tech",
                             "scheme": "https", "status_code": 200, "title": "Pavillon Noir",
                             "webserver": "Apache/2.4.58", "tech": ["WordPress:6.5", "PHP"]})
        texte = lectures.resumer("httpx", sortie, "pavillon-noir.tech")
        self.assertIn("est en ligne et protégé", texte)
        self.assertIn("httpx ouvre le site comme un visiteur", texte)
        self.assertIn("WordPress 6.5", texte)
        self.assertNotIn("{", texte)
        self.assertIn("-json", lancer_seul.ligne_lancement("httpx", "x.fr")[1])
        # ancienne sortie (adresse seule) : on explique quand même
        self.assertIn("répond", lectures.resumer("httpx", "https://x.fr", "x.fr"))

    def test_theharvester_dit_ce_qu_il_a_cherche(self):
        sortie = ("[*] Target: x.fr\n[*] No IPs found.\n[*] Emails found: 2\n"
                  "----\na@x.fr\nb@x.fr\n[*] Hosts found: 1\n---\nwww.x.fr:1.2.3.4\n")
        texte = lectures.resumer("theHarvester", sortie, "x.fr")
        self.assertIn("2 adresses e-mail, 1 sous-domaine", texte)
        self.assertNotIn("a@x.fr", texte)
        args = lancer_seul.ligne_lancement("theHarvester", "x.fr")[1]
        sources = args[args.index("-b") + 1].split(",")
        self.assertGreater(len(sources), 1)
        self.assertNotIn("haveibeenpwned", sources)


class KatanaNiktoNuclei(unittest.TestCase):
    """Retours VM du 30/11/2026 : Katana (JSON brut), Nikto (« a bien tourné » en 0 s),
    Nuclei (5 min sans rien écrire puis coupé). Sorties réelles relevées hors VM."""

    NIKTO_DNS = ("- Nikto v2.6.1\n" + "-" * 75 + "\n"
                 "+ [FAIL] ERROR: Cannot resolve hostname 'x.fr' because 'Name or service "
                 "not known'.\n")
    NIKTO_VIEUX = "- Nikto v2.1.5\n+ ERROR: Cannot resolve hostname 'x.fr'\n+ 0 host(s) tested\n"
    NIKTO_OK = ("- Nikto v2.6.1\n+ Target IP:          1.2.3.4\n"
                "+ Start Time:         2026-11-30 10:11:13 (GMT0)\n"
                "+ Server: Apache/2.4.58\n"
                "+ ERROR: Failed to check for updates: \n"
                "+ [013587] /: Suggested security header missing: strict-transport-security. "
                "See: https://developer.mozilla.org/x\n"
                "+ [013587] /: Suggested security header missing: content-security-policy.\n"
                "+ [007352] /: The X-Content-Type-Options header is not set. This could allow "
                "the user agent to render the content. See: https://www.netsparker.com/web-"
                "vulnerability-scanner/vulnerabilities/missing-content-type-header/\n"
                "+ [001407] /?PageServices: The remote server may allow directory listings "
                "through Web Publisher. See: https://nvd.nist.gov/vuln/detail/CVE-1999-0269\n"
                "+ 8141 requests: 4 errors and 3 items reported on the remote host\n"
                "+ 1 host(s) tested\n")

    def test_nikto_qui_ne_joint_pas_le_site_est_une_panne(self):
        for sortie in (self.NIKTO_DNS, self.NIKTO_VIEUX):
            self.assertIn("ne trouve pas l'adresse", lectures.panne_silencieuse("Nikto", sortie))
        self.assertIn("module Perl", lectures.panne_silencieuse(
            "Nikto", "ERROR: Required module not found: XML::Writer"))
        self.assertEqual(lectures.panne_silencieuse("Nikto", self.NIKTO_OK), "")

    def test_lancer_ne_dit_plus_a_bien_tourne(self):
        from unittest import mock
        compte = {"lance": True, "code": 0, "sortie": self.NIKTO_DNS, "erreurs": "",
                  "secondes": 0}
        with mock.patch.object(lancer_seul, "_lancer_commande", return_value=compte), \
                mock.patch.object(lancer_seul, "verifier_lancable"):
            fini = lancer_seul.lancer("Nikto", "x.fr", propre_ok=True)
        texte = " ".join(fini["explication"])
        self.assertNotIn("a bien tourné", texte)
        self.assertIn("s'est arrêté en erreur", texte)

    def test_nikto_en_francais_sans_bruit(self):
        l1, l2, puces, cles = lectures.LECTURES["nikto"](self.NIKTO_OK, "x.fr")
        self.assertIn("protections absentes", l1)
        texte = " ".join(puces)
        self.assertNotIn("Failed to check", texte)       # message de Nikto, pas un constat
        self.assertNotIn("requests", texte)
        self.assertEqual(texte.count("X-Content-Type-Options"), 1)
        self.assertIn("fausse alerte", texte)              # vieux test « may allow »
        self.assertNotIn("Grave : Peut-être", texte)
        self.assertIn("hsts", cles)
        self.assertIn("csp", cles)

    def test_katana_jsonl_lisible(self):
        lignes = [
            {"request": {"method": "GET", "endpoint": "https://x.fr"},
             "response": {"status_code": 200}},
            {"request": {"method": "GET", "endpoint": "https://x.fr/contact/"},
             "response": {"status_code": 200, "forms": [
                 {"method": "POST", "action": "https://x.fr/envoyer",
                  "parameters": ["nom", "email"]}]}},
            {"request": {"method": "GET", "endpoint": "https://x.fr/wp-login.php"},
             "response": {"status_code": 200}},
            {"request": {"method": "GET", "endpoint": "https://x.fr/app.js"},
             "response": {"status_code": 200}},
            {"request": {"method": "GET", "endpoint": "https://x.fr/vieux"},
             "response": {"status_code": 404}},
        ]
        sortie = "\n".join(json.dumps(l) for l in lignes)
        l1, l2, puces = lectures.LECTURES["katana"](sortie, "x.fr")
        self.assertIn("3 pages trouvées", l1)
        self.assertIn("1 fichier technique", l1)
        self.assertIn("1 formulaire", l2)
        self.assertIn("1 page de connexion", l2)
        texte = " ".join(puces)
        self.assertIn("Formulaire : /envoyer (champs : nom, email)", texte)
        self.assertIn("Page de connexion : /wp-login.php", texte)
        self.assertNotIn("timestamp", texte)

    def test_katana_page_d_accueil_seule(self):
        sortie = json.dumps({"timestamp": "2026-11-30T10:00:00Z",
                             "request": {"method": "GET", "endpoint": "https://x.fr"}})
        l1, l2, _ = lectures.LECTURES["katana"](sortie, "x.fr")
        self.assertIn("que la page d'accueil", l1)
        self.assertIn("pas une faille", l2)

    def test_katana_ligne_sans_code_des_pages(self):
        args = lancer_seul.ligne_lancement("Katana", "x.fr")[1]
        for option in ("-or", "-ob", "-fx", "-jc"):
            self.assertIn(option, args)
        self.assertEqual(args[args.index("-kf") + 1], "all")   # une seule valeur acceptée
        self.assertIn("ligne de lancement", lectures.panne_silencieuse(
            "Katana", 'invalid value "robotstxt,sitemapxml" for flag -kf'))

    def test_nuclei_dit_ou_il_en_est_et_a_le_temps(self):
        from vigie import avancement
        args = lancer_seul.ligne_lancement("Nuclei", "x.fr")[1]
        self.assertIn("-stats", args)
        self.assertIn("-sj", args)
        self.assertGreaterEqual(lancer_seul.fiche_claire("Nuclei")["delai"], 30 * 60)
        suivi = avancement.Suivi()
        suivi.ajouter("erreurs", b'{"duration":"0:02:10","errors":"0","percent":"45",'
                                 b'"requests":"900","total":"2000"}\n')
        self.assertEqual(suivi.vrai_pourcent(), 45.0)

    def test_nuclei_coupe_sans_rien_ecrire_explique(self):
        phrases = lancer_seul.expliquer("Nuclei", {"depasse": True, "delai": 2400,
                                                   "sortie": "",
                                                   "erreurs": '{"percent":"62"}'})
        texte = " ".join(phrases)
        self.assertIn("62 %", texte)
        self.assertIn("AUCUNE", texte)
        self.assertIn("incomplet", texte)

    def test_nikto_recette_depot_officiel(self):
        import os, tempfile
        from unittest import mock
        from vigie import recettes
        appels = []

        def faux_lancer(commande, **_):
            appels.append(commande)
            if commande[:2] == ["git", "clone"]:
                os.makedirs(os.path.join(commande[-1], "program"))
                open(os.path.join(commande[-1], "program", "nikto.pl"), "w").close()
            return True, "", ""
        with tempfile.TemporaryDirectory() as dossier, \
                mock.patch.object(recettes, "_lancer", side_effect=faux_lancer), \
                mock.patch.object(recettes, "dossiers",
                                  return_value=(dossier + "/o", dossier + "/bin")):
            reussi, _, commandes = recettes.RECETTES["nikto"][1]()
            lanceur = open(dossier + "/bin/nikto").read()
        self.assertTrue(reussi)
        self.assertEqual(commandes, ["nikto"])
        self.assertIn("https://github.com/sullo/nikto", appels[0])
        self.assertIn('exec perl "', lanceur)


class UserScannerRelance(unittest.TestCase):
    """Anass, 30/11/2026 : « 170 sites n'ont pas répondu » avec user-scanner."""
    SORTIE = ("  [✔] Github [https://github.com/anass] (anass): Found\n"
              "  [!] Etsy [https://www.etsy.com/people/anass] (anass): Error (timed out)\n"
              "  [~] Hackerone (anass): Skipped (Connection timed out)\n"
              "  [!] X (Twitter) (anass): Error (403)\n"
              "  [✘] Gitlab [https://gitlab.com/anass] (anass): Not Found\n")

    def test_seuls_les_muets_sont_relances(self):
        self.assertEqual(lectures.user_scanner_muets(self.SORTIE), ["etsy", "hackerone", "x"])

    def test_erreur_n_est_jamais_un_compte(self):
        # Relu sur une vraie sortie de user-scanner 1.5.2 : aucun « Found », une erreur
        # avec une adresse. Avant : « visible sur forum.flylitchi.com ».
        sortie = ("  [!] Flylitchi [https://forum.flylitchi.com/u/x] (x): Error (timed out)\n"
                  "  [✘] Gitlab [https://gitlab.com/x] (x): Not Found\n")
        texte = lectures.resumer("user-scanner", sortie, "x")
        self.assertNotIn("flylitchi.com", texte.lower().split("\n")[0])
        self.assertIn("On ne voit le pseudo", texte)
        self.assertEqual(lectures.comptes_trouves(sortie), {})

    def test_saute_expres_pas_relance_et_compte_a_part(self):
        sortie = ("  [✔] Github [https://github.com/x] (x): Found\n"
                  "  [~] Ravelry (x): Skipped (Notifies the target by forgot password "
                  "email or similar)\n"
                  "  [!] Etsy (x): Error (403 Forbidden)\n"
                  "  [!] Lent (x): Error (Module execution timed out after 25s)\n")
        self.assertEqual(lectures.user_scanner_muets(sortie), ["etsy", "lent"])
        texte = lectures.resumer("user-scanner", sortie, "x")
        self.assertIn("1 site non testé exprès", texte)
        self.assertIn("1 bloque les robots", texte)
        self.assertIn("1 trop lent", texte)

    def test_sherlock_bloque_n_est_pas_absent(self):
        sortie = ("[+] GitHub: https://github.com/x\n[-] Reddit: Not Found!\n"
                  "[-] Instagram: Blocked by bot detection\n[-] Foo: Error Connecting\n"
                  "[-] Bar: Timeout Error\n")
        d = lectures.presence_detail(sortie)
        self.assertEqual(d["absents"], ["Reddit"])
        self.assertEqual(d["muets"], {"Instagram": "bloque les robots",
                                      "Foo": lectures.EN_PANNE, "Bar": "trop lent"})

    def test_le_second_passage_l_emporte(self):
        sortie = self.SORTIE + ("# 2e essai\n  [✘] Etsy [https://www.etsy.com/people/anass]"
                                " (anass): Not Found\n  [✔] Hackerone [https://hackerone.com/"
                                "anass] (anass): Found\n")
        trouves, absents, muets = lectures.presence(sortie)
        self.assertIn("Hackerone", trouves)
        self.assertIn("Etsy", absents)
        self.assertEqual(muets, 1)                          # seul X reste sans réponse

    def test_lancer_relance_une_fois_plus_doucement(self):
        from unittest import mock
        appels = []

        def faux(commande, arguments, delai, **options):
            appels.append(arguments)
            return {"lance": True, "code": 0, "sortie": self.SORTIE if len(appels) == 1
                    else "  [✘] Etsy (anass): Not Found\n", "erreurs": ""}
        with mock.patch.object(lancer_seul, "_lancer_commande", side_effect=faux), \
                mock.patch.object(lancer_seul.shutil if hasattr(lancer_seul, "shutil")
                                  else __import__("shutil"), "which", return_value="/x"):
            compte = lancer_seul.lancer("user-scanner", "anass")
        self.assertEqual(len(appels), 2)
        self.assertIn("-t", appels[0])
        self.assertEqual(appels[1][appels[1].index("-m") + 1], "etsy,hackerone,x")
        self.assertIn("2e essai", compte["sortie"])



class WhatWebUbuntuCasse(unittest.TestCase):
    """VM, 30/11/2026 : « /usr/bin/whatweb:257:in 'require_relative': cannot load such
    file -- /usr/bin/lib/messages (LoadError) » (paquet Ubuntu sans son dossier lib/)."""

    SORTIE = ("/usr/bin/whatweb:257:in 'require_relative': cannot load such file -- "
              "/usr/bin/lib/messages (LoadError)\n\tfrom /usr/bin/whatweb:257:in '<main>'\n")

    def test_message_en_francais(self):
        from vigie import erreurs
        phrases = erreurs.expliquer(self.SORTIE)
        self.assertIn("mal installé", phrases[0])
        self.assertFalse(any("planté pendant" in p for p in phrases))

    def test_recette_depot_officiel_lance_par_ruby(self):
        import os, tempfile
        from unittest import mock
        from vigie import recettes
        appels = []

        def faux_lancer(commande, **_):
            appels.append(commande)
            if commande[:2] == ["git", "clone"]:
                os.makedirs(commande[-1])
                open(os.path.join(commande[-1], "whatweb"), "w").close()
            return True, "", ""
        with tempfile.TemporaryDirectory() as dossier, \
                mock.patch.object(recettes, "_lancer", side_effect=faux_lancer), \
                mock.patch.object(recettes, "dossiers",
                                  return_value=(dossier + "/o", dossier + "/bin")):
            reussi, _, commandes = recettes.RECETTES["whatweb"][1]()
            lanceur = open(dossier + "/bin/whatweb").read()
        self.assertTrue(reussi)
        self.assertEqual(commandes, ["whatweb"])
        self.assertIn("https://github.com/urbanadventurer/WhatWeb", appels[0])
        self.assertIn('exec ruby "', lanceur)
        self.assertIn("/WhatWeb/whatweb", lanceur)


class MessageriesGrandPublic(unittest.TestCase):
    """07/12/2026 : adresse Gmail -> theHarvester sur tout gmail.com = bruit."""

    def test_fournisseurs(self):
        from vigie import fournisseurs
        self.assertEqual(fournisseurs.fournisseur("Moi@GMAIL.com"), "Google")
        self.assertEqual(fournisseurs.fournisseur("orange.fr"), "Orange")
        self.assertEqual(fournisseurs.fournisseur("contact@pavillon-noir.tech"), "")
        self.assertEqual(fournisseurs.raison_sautee("Holehe", "a@gmail.com"), "")

    def test_lancer_un_outil_refuse_theharvester_sur_gmail(self):
        with self.assertRaises(lancer_seul.Refus) as refus:
            lancer_seul.preparer("theHarvester", "gmail.com")
        self.assertIn("messagerie grand public", str(refus.exception))

    def test_vieux_resultat_theharvester_gmail_est_du_bruit(self):
        sortie = "[*] Hosts found: 570\nmail.gmail.com\n[*] IPs found: 244\n"
        texte = lectures.resumer("theHarvester", sortie, "gmail.com")
        self.assertIn("Bruit technique", texte)
        self.assertNotIn("570", texte)

    def test_outil_absent_dit_comment_l_installer(self):
        phrases = lancer_seul.expliquer("Blackbird", {"absent": True,
                                                      "commande_absente": "blackbird"})
        texte = " ".join(phrases)
        self.assertIn('python3 -m vigie installer --outil "Blackbird"', texte)
        self.assertIn("https://github.com/p1ngul1n0/blackbird", texte)

    def test_installer_un_seul_outil_garde_le_compte_rendu(self):
        import os
        import subprocess
        import sys
        import tempfile
        chemin = os.path.join(tempfile.mkdtemp(), "installation.json")
        with open(chemin, "w", encoding="utf-8") as f:
            json.dump({"details": [{"nom": "Holehe", "installe": True, "repond": True},
                                   {"nom": "Blackbird", "installe": False}]}, f)
        racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sortie = subprocess.run([sys.executable, "-m", "vigie", "installer", "--outil",
                                 "blackbird", "--a-blanc", "--rapport", chemin],
                                cwd=racine, capture_output=True, text=True, timeout=120)
        self.assertIn("1 outils à traiter", sortie.stdout)
        with open(chemin, encoding="utf-8") as f:
            noms = [d["nom"] for d in json.load(f)["details"]]
        self.assertEqual(sorted(noms), ["Blackbird", "Holehe"])
