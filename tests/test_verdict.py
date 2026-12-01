"""La conclusion unique d'un combo (verdict.py, demande d'Anass du 30/11/2026)."""
import json
import unittest

from vigie import combos, verdict


def _dmarc(p="reject", spf="v=spf1 include:_spf.ovh -all"):
    donnees = {"domain": "pavillon-noir.tech", "spf": {"record": spf, "valid": True,
                                                         "parsed": {"all": "fail"}},
               "dmarc": {}}
    if p:
        donnees["dmarc"] = {"record": f"v=DMARC1; p={p}", "valid": True,
                            "tags": {"p": {"value": p},
                                     "rua": {"value": ["mailto:dmarc@pavillon-noir.tech"]}}}
    return json.dumps(donnees)


def _twist(mail=False):
    lignes = [{"fuzzer": "*original", "domain": "pavillon-noir.tech", "dns_a": ["1.2.3.4"]}]
    if mail:
        lignes.append({"fuzzer": "omission", "domain": "pavillo-noir.tech",
                       "dns_a": ["5.6.7.8"], "dns_mx": ["mx.exemple"]})
    return json.dumps(lignes)


def _ok(outil, sortie):
    return {"outil": outil, "reussi": True, "lance_par_vigie": True, "sortie": sortie}


MESSAGERIE = combos.PAR_ID["messagerie"]


class Messagerie(unittest.TestCase):
    def test_bien_protege_parce_que(self):
        c = verdict.conclure(MESSAGERIE, "pavillon-noir.tech",
                             [_ok("checkdmarc", _dmarc()), _ok("dnstwist", _twist())])
        self.assertEqual(c["niveau"], "bon")
        self.assertTrue(c["verdict"].startswith("Oui"))
        texte = " ".join(c["bien"])
        self.assertIn("bien protégés", texte)                 # checkdmarc
        self.assertIn("Aucun domaine ressemblant", texte)     # dnstwist
        self.assertEqual(c["actions"], [verdict.RIEN_A_FAIRE])
        self.assertIn("2 outils", c["fiabilite"])

    def test_pas_protege_parce_qu_il_manque_et_quoi_faire(self):
        c = verdict.conclure(MESSAGERIE, "pavillon-noir.tech",
                             [_ok("checkdmarc", _dmarc(p="")), _ok("dnstwist", _twist(True))])
        self.assertEqual(c["niveau"], "urgent")
        self.assertTrue(c["verdict"].startswith("Non"))
        cles = [p["cle"] for p in c["problemes"]]
        self.assertEqual(cles[0], "dmarc")                    # le plus grave d'abord
        self.assertIn("domaines_imitateurs", cles)
        # SPF est en place : dit dans « ce qui va bien », même si DMARC manque.
        self.assertTrue(any("SPF" in b and "présent" in b for b in c["bien"]))
        self.assertTrue(c["risques"])                         # ce qui peut se passer
        self.assertTrue(1 <= len(c["actions"]) <= 3)
        self.assertIn("DMARC", c["actions"][0])

    def test_dmarc_en_surveillance_est_important_pas_grave(self):
        c = verdict.conclure(MESSAGERIE, "pavillon-noir.tech",
                             [_ok("checkdmarc", _dmarc(p="none")), _ok("dnstwist", _twist())])
        self.assertEqual(c["niveau"], "mauvais")
        self.assertTrue(c["verdict"].startswith("En partie"))
        # « DMARC présent, none » n'est PAS une bonne nouvelle : jamais dans « ce qui va bien ».
        self.assertFalse(any("DMARC" in b for b in c["bien"]))
        self.assertIn("reject", c["actions"][0])

    def test_outil_en_panne_dit_simplement(self):
        c = verdict.conclure(MESSAGERIE, "pavillon-noir.tech", [
            _ok("checkdmarc", _dmarc()),
            {"outil": "dnstwist", "reussi": False, "lance_par_vigie": True, "sortie": ""}])
        self.assertEqual(c["niveau"], "bon")
        self.assertTrue(any("dnstwist" in d and "rien donné" in d for d in c["desaccords"]))
        self.assertIn("un seul outil", c["fiabilite"])

    def test_aucun_resultat_pas_de_conclusion_inventee(self):
        c = verdict.conclure(MESSAGERIE, "pavillon-noir.tech", [
            {"outil": "checkdmarc", "reussi": False, "lance_par_vigie": True, "sortie": ""}])
        self.assertEqual(c["niveau"], "inconnu")
        self.assertEqual(c["actions"], [])

    def test_html_sans_code(self):
        c = verdict.conclure(MESSAGERIE, "pavillon-noir.tech",
                             [_ok("checkdmarc", _dmarc(p="")), _ok("dnstwist", _twist(True))])
        page = verdict.en_html(c)
        self.assertIn("conclusion urgent", page)
        self.assertIn("Quoi faire", page)
        self.assertNotIn("{", page)


class AutresCombos(unittest.TestCase):
    def test_chaque_combo_a_sa_question(self):
        for combo in combos.COMBOS:
            self.assertIn(combo["id"], verdict.QUESTIONS, combo["id"])
            for niveau in ("bon", "attention", "mauvais", "urgent"):
                self.assertIn(niveau, verdict.QUESTIONS[combo["id"]][1])

    def test_adresse_email_holehe_et_theharvester_convergent(self):
        holehe = ("[+] spotify.com a****@gmail.com\n[-] twitter.com\n"
                  "120 websites checked in 10 seconds")
        harvester = "[*] Emails found: 2\n----\na@x.fr\nb@x.fr\n[*] No hosts found.\n"
        c = verdict.conclure(combos.PAR_ID["email"], "a@x.fr",
                             [_ok("theHarvester", harvester), _ok("Holehe", holehe)])
        self.assertEqual(c["niveau"], "attention")
        self.assertTrue(c["verdict"].startswith("Oui"))
        self.assertEqual({p["cle"] for p in c["problemes"]},
                         {"comptes_mail", "adresses_publiques"})
        self.assertNotIn("a****", json.dumps(c, ensure_ascii=False))

    def test_pseudos_nombres_differents_explique(self):
        s1 = "[+] GitHub: https://github.com/anass\n"
        s2 = "[+] GitHub: https://github.com/anass\n[+] Reddit: https://www.reddit.com/user/anass\n"
        c = verdict.conclure(combos.PAR_ID["pseudos"], "anass",
                             [_ok("Sherlock", s1), _ok("Maigret", s2)])
        self.assertTrue(any("chacun vérifie sa propre liste" in d for d in c["desaccords"]))

    def test_pseudo_trois_outils_un_seul_bilan(self):
        sherlock = ("[+] GitHub: https://github.com/anass\n"
                    "[+] Reddit: https://www.reddit.com/user/anass\n")
        maigret = "[+] GitHub: https://github.com/anass\n"
        scanner = ("  [✔] Github [https://github.com/anass] (anass): Found\n"
                   "  [✔] Twitch [https://www.twitch.tv/anass] (anass): Found\n"
                   "  [!] Etsy [https://www.etsy.com/people/anass] (anass): Error (403)\n"
                   "  [✘] Gitlab [https://gitlab.com/anass] (anass): Not Found\n")
        c = verdict.conclure(combos.PAR_ID["pseudos"], "anass", [
            _ok("Sherlock", sherlock), _ok("Maigret", maigret), _ok("user-scanner", scanner)])
        titre = c["problemes"][0]["titre"]
        self.assertIn("visible sur 3 sites", titre)          # GitHub une seule fois
        self.assertNotIn("Etsy", titre)                       # erreur = pas un compte
        self.assertNotIn("Gitlab", titre)
        self.assertIn("1 vu par plusieurs outils", titre)

    def test_contradiction_entre_outils(self):
        from tests.test_lectures import KatanaNiktoNuclei
        zap_vide = json.dumps({"site": [{"alerts": []}]})
        c = verdict.conclure(combos.PAR_ID["failles"], "x.fr", [
            _ok("Nikto", KatanaNiktoNuclei.NIKTO_OK), _ok("OWASP ZAP", zap_vide)])
        cles = [p["cle"] for p in c["problemes"]]
        self.assertEqual(cles.count("hsts"), 1)       # Nikto le dit 2 fois : une ligne
        self.assertTrue(any("OWASP ZAP ne le voit pas" in d for d in c["desaccords"]))
        self.assertIn("hsts", cles)                   # gardé par prudence
        self.assertIn("OWASP ZAP n'a relevé aucun problème.", c["bien"])

    def test_failles_nuclei_grave(self):
        sortie = json.dumps({"template-id": "cve-2024-1", "matched-at": "https://x.fr",
                             "info": {"name": "Faille test", "severity": "critical"}})
        c = verdict.conclure(combos.PAR_ID["failles"], "x.fr", [_ok("Nuclei", sortie)])
        self.assertEqual(c["niveau"], "urgent")
        self.assertTrue(c["actions"])

    def test_rien_trouve_est_une_bonne_nouvelle(self):
        c = verdict.conclure(combos.PAR_ID["web"], "x.fr", [_ok("gau", "")])
        self.assertEqual(c["niveau"], "bon")
        self.assertTrue(any("archives" in b for b in c["bien"]))


if __name__ == "__main__":
    unittest.main()
