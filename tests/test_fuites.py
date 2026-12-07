"""Blackbird et Have I Been Pwned dans le combo « Protection des e-mails » (01/12/2026)."""
import json
import os
import tempfile
import unittest
from unittest import mock

from vigie import combos, fuites, lancer_seul, lectures, verdict
from vigie.modeles import CRITIQUE

COMBO = combos.PAR_ID["messagerie"]
CIBLE = "pavillon-noir.tech"
ADRESSE = "contact@pavillon-noir.tech"

BREACH = {"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com",
          "BreachDate": "2013-10-04", "PwnCount": 152445165, "IsVerified": True,
          "IsSensitive": False, "IsSpamList": False,
          "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"]}
SENSIBLE = dict(BREACH, Name="Rencontres", Title="Rencontres", Domain="rencontres.example",
                IsSensitive=True)

BLACKBIRD = """
    ▄▄▄▄    ██▓    ▄▄▄
  ✔️  [GitHub] https://github.com/contact
  ✔️  [Gravatar] https://en.gravatar.com/contact
  ❌ Error in Async HTTP Request [GET] https://exemple-site.com/u/contact
🏁 Check completed in 12.4 seconds (152 sites)
"""


def _ok(nom, sortie, cible=CIBLE):
    return {"outil": nom, "reussi": True, "lance_par_vigie": True, "sortie": sortie,
            "cible": cible}


class Hibp(unittest.TestCase):
    def test_domaine_sans_cle_et_sans_donnee_personnelle(self):
        with mock.patch.object(fuites, "_demander", return_value=(200, [BREACH])) as d:
            r = fuites.verifier("Adobe.com")
        self.assertEqual(d.call_args[0][0], "/breaches?domain=adobe.com")
        self.assertEqual(len(d.call_args[0]), 1)                  # pas de clé envoyée
        f = r["fuites"][0]
        self.assertEqual(f["date"], "2013-10-04")
        self.assertIn("mots de passe", f["donnees"])
        self.assertTrue(f["mots_de_passe"])

    def test_fuite_sensible_jamais_nommee(self):
        with mock.patch.object(fuites, "_demander", return_value=(200, [SENSIBLE])):
            r = fuites.de_l_adresse(ADRESSE, avec_cle="a" * 32)
        self.assertEqual(r["fuites"][0]["nom"], "un site sensible")
        self.assertNotIn("Rencontres", json.dumps(r))

    def test_adresse_sans_cle_ne_demande_rien(self):
        with mock.patch.object(fuites, "_demander") as d, \
                mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tempfile.mkdtemp()}):
            os.environ.pop("HIBP_API_KEY", None)
            r = fuites.verifier(ADRESSE)
        d.assert_not_called()
        self.assertTrue(r["sans_cle"])
        texte = lectures.resumer("Have I Been Pwned (adresse)", json.dumps(r), ADRESSE)
        self.assertIn("pas vérifié", texte)
        self.assertIn("Have I Been Pwned n'a pas pu vérifier les fuites : une clé API est "
                      "nécessaire.", texte)
        self.assertIn("haveibeenpwned.com/API/Key", texte)
        self.assertIn("Sans clé, cette vérification est sautée.", texte)
        self.assertNotIn("abonnement payant", texte)

    def test_adresse_avec_cle(self):
        with mock.patch.object(fuites, "_demander", return_value=(404, None)):
            r = fuites.de_l_adresse(ADRESSE, avec_cle="a" * 32)
        self.assertEqual(r["fuites"], [])
        with mock.patch.object(fuites, "_demander", return_value=(401, None)):
            r = fuites.de_l_adresse(ADRESSE, avec_cle="a" * 32)
        self.assertTrue(r["cle_refusee"])
        self.assertIn("refuse la clé", r["erreur"])

    def test_cle_gardee_sur_la_machine(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tempfile.mkdtemp()}):
            os.environ.pop("HIBP_API_KEY", None)
            with self.assertRaises(fuites.Refus):
                fuites.enregistrer("pas une clé ; rm -rf")
            fuites.enregistrer("0123456789abcdef0123456789abcdef")
            self.assertEqual(fuites.cle(), "0123456789abcdef0123456789abcdef")
            self.assertEqual(oct(os.stat(fuites.fichier()).st_mode & 0o777), "0o600")
            self.assertEqual(fuites.resume()["fin"], "cdef")
            fuites.effacer()
            self.assertEqual(fuites.cle(), "")

    def test_lectures_domaine(self):
        sortie = json.dumps({"outil": "Have I Been Pwned", "genre": "domaine",
                             "cible": CIBLE, "fuites": []})
        self.assertIn("aucune fuite", lectures.resumer("Have I Been Pwned", sortie, CIBLE))
        with mock.patch.object(fuites, "_demander", return_value=(200, [BREACH])):
            sortie = json.dumps(fuites.du_domaine(CIBLE))
        texte = lectures.resumer("Have I Been Pwned", sortie, CIBLE)
        self.assertIn("a été piraté", texte)
        self.assertIn("octobre 2013", texte)
        self.assertIn("152 445 165 comptes", texte)
        self.assertIn("Ce qui peut se passer", texte)


class Blackbird(unittest.TestCase):
    def test_ligne_et_lecture(self):
        commande, args, verifiee = lancer_seul.ligne_lancement("Blackbird", ADRESSE)
        self.assertEqual((commande, args[:2]), ("blackbird", ["-e", ADRESSE]))
        self.assertIn("--no-nsfw", args)
        self.assertNotIn("--ai", args)
        self.assertTrue(verifiee)
        texte = lectures.resumer("Blackbird", BLACKBIRD, ADRESSE)
        self.assertIn("2 sites : GitHub, Gravatar", texte)
        self.assertNotIn("exemple-site", texte)              # une erreur n'est pas un compte
        self.assertIn("152", texte)
        self.assertEqual(set(lectures.comptes_trouves(BLACKBIRD)), {"GitHub", "Gravatar"})

    def test_rien_trouve(self):
        texte = lectures.resumer("Blackbird", "⭕ No accounts were found for the given "
                                 "email\n🏁 Check completed in 9 seconds (150 sites)", ADRESSE)
        self.assertIn("aucun des 150 sites", texte)

    def test_pas_dans_le_diagnostic_gratuit(self):
        from vigie import diag_gratuit
        self.assertNotIn("Blackbird", diag_gratuit.noms_famille())
        self.assertFalse(lancer_seul.info("Blackbird")["autorisation_requise"])

    def test_recette_depot_exact(self):
        from vigie import recettes
        self.assertIn("blackbird", recettes.RECETTES)
        self.assertIn("dépôt GitHub exact", recettes.RECETTES["blackbird"][0])


class LeCombo(unittest.TestCase):
    def test_adresse_facultative_et_accord(self):
        plan = combos.preparer("messagerie", CIBLE)
        self.assertNotIn("Blackbird", [e["outil"] for e in plan["etapes"]])
        with self.assertRaises(combos.Refus) as refus:
            combos.preparer("messagerie", CIBLE, adresse=ADRESSE)
        self.assertIn("accord écrit", str(refus.exception))
        with self.assertRaises(combos.Refus):
            combos.preparer("messagerie", CIBLE, accord=True, adresse="pas-une-adresse")
        plan = combos.preparer("messagerie", CIBLE, accord=True, adresse=ADRESSE)
        cibles = {e["outil"]: e["cible"] for e in plan["etapes"]}
        self.assertEqual(cibles["Blackbird"], ADRESSE)
        self.assertEqual(cibles["Have I Been Pwned (adresse)"], ADRESSE)
        self.assertEqual(cibles["Have I Been Pwned"], CIBLE)
        self.assertIn("fuites de données", combos.accord_de(COMBO))

    def test_combo_email(self):
        with self.assertRaises(combos.Refus):
            combos.preparer("email", ADRESSE)
        plan = combos.preparer("email", ADRESSE, accord=True)
        self.assertIn("Blackbird", [e["outil"] for e in plan["etapes"]])
        self.assertIn("Have I Been Pwned (adresse)", [e["outil"] for e in plan["etapes"]])

    def test_conclusion_avec_fuite_et_sans_cle(self):
        fuite = json.dumps({"outil": "Have I Been Pwned (adresse)", "genre": "adresse",
                            "cible": ADRESSE, "fuites": [fuites._fuite(BREACH)]})
        c = verdict.conclure(COMBO, CIBLE, [
            _ok("Have I Been Pwned", json.dumps({"genre": "domaine", "cible": CIBLE,
                                                 "fuites": []})),
            _ok("Blackbird", BLACKBIRD, ADRESSE),
            _ok("Have I Been Pwned (adresse)", fuite, ADRESSE)])
        titres = [p["titre"] for p in c["problemes"]]
        self.assertTrue(any("mots de passe" in t for t in titres), titres)
        self.assertEqual(c["problemes"][0]["niveau"], CRITIQUE)
        self.assertIn("Changer tout de suite le mot de passe", c["actions"][0])
        # Une fuite ne répond pas à « vos e-mails sont-ils usurpables ? » : dite à côté.
        self.assertIn("Mais attention : l'adresse est dans 1 fuite", c["verdict"])
        self.assertEqual(c["niveau"], "urgent")
        self.assertTrue(any("Have I Been Pwned" in b for b in c["bien"]))
        sans = json.dumps({"genre": "adresse", "cible": ADRESSE, "sans_cle": True,
                           "comment": fuites.COMMENT_AJOUTER})
        c = verdict.conclure(COMBO, CIBLE, [_ok("Have I Been Pwned (adresse)", sans,
                                                ADRESSE)])
        self.assertTrue(any("une clé API est nécessaire" in a for a in c["a_confirmer"]))

    def test_page_combos(self):
        from vigie import interface_combos
        page = interface_combos.page()
        self.assertIn("name='adresse'", page)
        self.assertIn("/combos/cle-hibp", page)


if __name__ == "__main__":
    unittest.main()
