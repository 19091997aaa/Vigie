"""GHunt lancé depuis Vigie : connexion guidée, refus en français, lecture des résultats.

Un faux « ghunt » (script Python) joue le rôle du vrai : aucun accès à Google.
"""
import base64
import json
import os
import stat
import sys
import tempfile
import textwrap
import time
import unittest

FAUX_GHUNT = textwrap.dedent('''\
    #!{python}
    import base64, json, os, sys
    dossier = os.path.expanduser("~/.malfrats/ghunt")
    creds = os.path.join(dossier, "creds.m")
    args = sys.argv[1:]
    if args[:2] == ["login", "--clean"]:
        if os.path.exists(creds):
            os.remove(creds)
        print("[+] Credentials file deleted !")
        sys.exit(0)
    if args[:1] == ["login"]:
        print("[-] No stored session found.")
        choix = sys.stdin.readline().strip()
        if choix == "2":
            blob = sys.stdin.readline().strip()
        elif choix == "1":
            print("GHunt is listening on port 60067...")
            blob = base64.b64encode(json.dumps({{"oauth_token": "bon"}}).encode()).decode()
        else:
            sys.exit("Please choose a valid choice. Exiting...")
        jeton = json.loads(base64.b64decode(blob))["oauth_token"]
        if jeton != "bon":
            print("Error=BadAuthentication")
            sys.exit(1)
        print("[+] Got OAuth2 token => oauth2_4/SECRETSECRETSECRET")
        print("[Connected account]")
        print("Name : Compte Jetable")
        print("Email : jetable.vigie@gmail.com")
        os.makedirs(dossier, exist_ok=True)
        with open(creds, "w") as f:
            f.write(base64.b64encode(json.dumps({{"cookies": {{"a": "b"}}, "osids": {{"a": "b"}},
                "android": {{"master_token": "aas_et/SECRET", "authorization_tokens": {{}}}}}}).encode()).decode())
        print("Cookies and osids generated !")
        print("[+] Creds have been saved in " + creds + " !")
        sys.exit(0)
    if args[:1] == ["email"]:
        if args[1].startswith("inconnu"):
            sys.exit("[-] The target wasn't found.")
        print(SORTIE)
        sys.exit(0)
    ''')

SORTIE = """\
🙋 Google Account data

[+] Custom profile picture !
=> https://lh3.googleusercontent.com/a-/photo

[-] Default cover picture

Last profile edit : 2025/03/14 10:11:12 (UTC)

Email : jean.dupont@gmail.com
Gaia ID : 112233445566778899

User types :
- GOOGLE_USER (The user is a Google user.)

📞 Google Chat Extended Data

Entity Type : PERSON
Customer ID : Not found.

🌐 Google Plus Extended Data

Entreprise User : False

[+] Activated Google services :
- Youtube
- Maps

🎮 Play Games data

[-] No player profile found.

🗺️ Maps data

Profile page : https://www.google.com/maps/contrib/112233445566778899/reviews

[Statistics]
Reviews : 12
Ratings : 0
Photos : 30

🗓️ Calendar data

[+] Public Google Calendar found !

[+] 4 events dumped ! Showing the last 4 ones...
"""


class TestGHunt(unittest.TestCase):
    def setUp(self):
        self.dossier = tempfile.mkdtemp()
        self.maison = os.path.join(self.dossier, "maison")
        os.makedirs(self.maison)
        self.bin = os.path.join(self.dossier, "bin")
        os.makedirs(self.bin)
        script = os.path.join(self.bin, "ghunt")
        with open(script, "w", encoding="utf-8") as f:
            f.write(FAUX_GHUNT.format(python=sys.executable).replace(
                "import base64, json, os, sys",
                "import base64, json, os, sys\nSORTIE = " + repr(SORTIE), 1))
        os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
        self.ancien = {k: os.environ.get(k) for k in ("HOME", "PATH")}
        os.environ["HOME"] = self.maison
        os.environ["PATH"] = self.bin + os.pathsep + os.environ.get("PATH", "")
        # Le vrai GHunt de la machine (/opt/vigie-outils/bin…) ne doit jamais être lancé.
        from vigie import outils
        self.dossiers = outils.DOSSIERS_D_ABORD
        outils.DOSSIERS_D_ABORD = []

    def tearDown(self):
        from vigie import outils
        outils.DOSSIERS_D_ABORD = self.dossiers
        for k, v in self.ancien.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    @staticmethod
    def _texte(jeton="bon"):
        return base64.b64encode(json.dumps({"oauth_token": jeton}).encode()).decode()

    def test_pas_relie_refus_clair(self):
        from vigie import ghunt, lancer_seul
        self.assertFalse(ghunt.connecte())
        with self.assertRaises(lancer_seul.GHuntPasRelie) as refus:
            lancer_seul.preparer("GHunt", "jean.dupont@gmail.com")
        self.assertIn("jetable", str(refus.exception))
        self.assertNotIn("ghunt login", str(refus.exception))

    def test_lancable_avec_badge(self):
        from vigie import lancer_seul
        self.assertTrue(lancer_seul.lancable_ici("GHunt"))

    def test_relier_par_texte_sans_montrer_la_cle(self):
        from vigie import ghunt, lancer_seul
        phrase = ghunt.relier(self._texte())
        self.assertIn("Compte Jetable", phrase)
        self.assertNotIn("SECRET", phrase)
        self.assertTrue(ghunt.connecte())
        self.assertEqual(ghunt.compte_relie()["email"], "jetable.vigie@gmail.com")
        mode = stat.S_IMODE(os.stat(os.path.expanduser(ghunt.FICHIER)).st_mode)
        self.assertEqual(mode, 0o600)
        prepa = lancer_seul.preparer("GHunt", "jean.dupont@gmail.com")
        self.assertEqual(prepa["ligne"][1], ["email", "jean.dupont@gmail.com"])

    def test_relier_rate_garde_l_ancienne(self):
        from vigie import ghunt
        ghunt.relier(self._texte())
        with self.assertRaises(ghunt.Refus) as refus:
            ghunt.relier(self._texte("perime"))
        self.assertIn("quelques minutes", str(refus.exception))
        self.assertTrue(ghunt.connecte())          # l'ancienne connexion est remise

    def test_texte_invalide(self):
        from vigie import ghunt
        for mauvais in ("", "bonjour", base64.b64encode(b'{"x": 1}').decode()):
            with self.assertRaises(ghunt.Refus):
                ghunt.verifier_texte(mauvais)

    def test_mode_ecoute(self):
        from vigie import ghunt
        ghunt.ECOUTE.update(etat="", message="", processus=None)
        ghunt.ecouter()
        for _ in range(100):
            if ghunt.ECOUTE["etat"] != "attente":
                break
            time.sleep(0.05)
        self.assertEqual(ghunt.ECOUTE["etat"], "fait", ghunt.ECOUTE["message"])
        self.assertTrue(ghunt.connecte())

    def test_delier(self):
        from vigie import ghunt
        ghunt.relier(self._texte())
        ghunt.delier()
        self.assertFalse(ghunt.connecte())
        self.assertEqual(ghunt.compte_relie(), {})

    def test_lecture_en_francais(self):
        from vigie import lectures
        texte = lectures.resumer("GHunt", SORTIE, "jean.dupont@gmail.com")
        premiere = texte.splitlines()[0]
        self.assertIn("compte Google est rattaché", premiere)
        self.assertIn("photo de profil", premiere)
        self.assertIn("Google Maps (12 avis, 30 photos)", premiere)
        self.assertIn("agenda public (4 rendez-vous", premiere)
        self.assertIn("YouTube", texte)
        self.assertIn("Ce qui peut se passer", texte)
        self.assertNotIn("Gaia", texte)
        self.assertNotIn("googleusercontent", texte)

    def test_pas_de_compte(self):
        from vigie import lectures
        texte = lectures.resumer("GHunt", "[-] The target wasn't found.", "x@gmail.com")
        self.assertIn("Aucun compte Google public", texte)

    def test_lancement_complet(self):
        from vigie import ghunt, lancer_seul
        ghunt.relier(self._texte())
        compte = lancer_seul.lancer("GHunt", "jean.dupont@gmail.com")
        self.assertTrue(compte["lance"])
        self.assertIn("agenda public", compte["traduction"])
        absent = lancer_seul.lancer("GHunt", "inconnu@gmail.com")
        self.assertEqual(absent.get("code"), 0)     # « pas de compte » = un résultat
        self.assertIn("Aucun compte Google public", absent["traduction"])

    def test_session_perdue_traduite(self):
        from vigie import erreurs
        texte = ("ghunt.errors.GHuntInvalidSession: Please generate a new session by "
                 "doing => ghunt login")
        self.assertIn("Relier GHunt", " ".join(erreurs.expliquer(texte)))

    def test_accord_obligatoire(self):
        from vigie import ghunt, interface_outils, lancer_seul
        ghunt.relier(self._texte())
        journal = os.path.join(self.dossier, "journal")
        with self.assertRaises(lancer_seul.Refus) as refus:
            interface_outils.lancer("nom=GHunt&cible=jean.dupont%40gmail.com",
                                    journal=journal)
        self.assertIn("accord", str(refus.exception))
        ident = interface_outils.lancer("nom=GHunt&cible=jean.dupont%40gmail.com&accord=oui",
                                        journal=journal,
                                        resultats=os.path.join(self.dossier, "res"))
        self.assertTrue(ident)
        with open(os.path.join(journal, "lancements.jsonl"), encoding="utf-8") as f:
            self.assertIn("accord", f.read())

    def test_pages(self):
        from vigie import ghunt, interface_ghunt, interface_outils
        page = interface_ghunt.page()
        self.assertIn("compte Google jetable", page)
        self.assertIn("/ghunt/ecouter", page)
        self.assertIn(" disabled", page)                  # pas encore relié
        clic = interface_outils._nom_cliquable({"nom": "GHunt", "categorie": "osint"},
                                               "m-pret", {"GHunt": True})
        self.assertIn("href='/ghunt'", clic)
        ghunt.relier(self._texte())
        clic = interface_outils._nom_cliquable({"nom": "GHunt", "categorie": "osint"},
                                               "m-pret", {"GHunt": True})
        self.assertIn("name='accord'", clic)
        self.assertNotIn(" disabled", interface_ghunt.page())

    def test_consequences(self):
        from vigie import consequences
        from vigie.modeles import IMPORTANT
        for cle in ("google_dirigeant", "google_photo", "google_avis", "google_agenda"):
            fiche = consequences.pour({"cle": cle, "titre": "", "niveau": IMPORTANT})
            self.assertIn("attaquant", fiche, cle)


if __name__ == "__main__":
    unittest.main()
