"""Combo « Protection des e-mails » renforcé (01/12/2026) : checkdmarc lu en entier, DKIM
et listes noires par Vigie (messagerie.py), une seule conclusion."""
import json
import unittest
from unittest import mock

from vigie import combos, consequences, lancer_seul, lectures, messagerie, verdict
from vigie.modeles import CRITIQUE, IMPORTANT

COMBO = combos.PAR_ID["messagerie"]
CIBLE = "pavillon-noir.tech"


def _checkdmarc(spf_fin="fail", spf_erreur="", lookups=3, p="reject", rua=True,
                hotes=None, alertes=None, mta="enforce", tls_rpt=True, dnssec=True):
    spf = {"record": "v=spf1 include:mx.ovh.com -all", "valid": not spf_erreur,
           "dns_lookups": lookups, "parsed": {"all": spf_fin}, "warnings": []}
    if spf_erreur:
        spf["error"] = spf_erreur
    tags = {"p": {"value": p}}
    if rua:
        tags["rua"] = {"value": ["mailto:dmarc@" + CIBLE]}
    return json.dumps({
        "domain": CIBLE, "dnssec": dnssec, "spf": spf,
        "dmarc": {"record": f"v=DMARC1; p={p}", "valid": True, "tags": tags, "warnings": []},
        "mx": {"hosts": hotes if hotes is not None else [
            {"hostname": "mx1.mail.ovh.net", "starttls": True, "tls": True}],
               "warnings": alertes or []},
        "mta_sts": ({"valid": True, "policy": {"mode": mta}} if mta else
                    {"valid": False, "error": "An MTA-STS DNS record does not exist."}),
        "smtp_tls_reporting": {"valid": tls_rpt},
        "bimi": {"record": None, "valid": False}})


def _vigie(dkim_bits=2048, dkim=True, listee=False):
    trouves = [{"selecteur": "ovhmo", "algorithme": "rsa", "bits": dkim_bits,
                "revoquee": False}] if dkim else []
    return json.dumps({
        "outil": messagerie.NOM_OUTIL, "domaine": CIBLE,
        "dkim": {"trouves": trouves, "essayes": len(messagerie.SELECTEURS_DKIM)},
        "listes_noires": {"serveurs": {"mx1.mail.ovh.net": ["1.2.3.4"]}, "listes": [
            {"nom": "Spamhaus", "zone": "zen.spamhaus.org", "etat": "inconnu", "listees": []},
            {"nom": "SpamCop", "zone": "bl.spamcop.net",
             "etat": "listee" if listee else "ok", "listees": ["1.2.3.4"] if listee else []},
        ]}})


def _ok(outil, sortie):
    return {"outil": outil, "reussi": True, "lance_par_vigie": True, "sortie": sortie}


def _conclure(cd, vm, twist="[]"):
    return verdict.conclure(COMBO, CIBLE, [_ok("checkdmarc", cd), _ok("Vigie e-mails", vm),
                                           _ok("dnstwist", twist)])


class LeCombo(unittest.TestCase):
    def test_outils_passifs_sans_adresse(self):
        self.assertEqual([n for n, _ in COMBO["etapes"]],
                         ["checkdmarc", "Vigie e-mails", "dnstwist", "Have I Been Pwned",
                          "Blackbird", "Have I Been Pwned (adresse)"])
        self.assertEqual(COMBO["genre"], "passif")
        plan = combos.preparer("messagerie", CIBLE)
        self.assertFalse(any(e["saute"] for e in plan["etapes"]))
        # Sans adresse : ni Blackbird ni la recherche de fuites d'une adresse.
        self.assertEqual([e["outil"] for e in plan["etapes"]],
                         ["checkdmarc", "Vigie e-mails", "dnstwist", "Have I Been Pwned"])
        self.assertEqual(combos.resume_combos()[[c["id"] for c in combos.COMBOS]
                                                 .index("messagerie")]["manquants"], [])

    def test_lignes_de_lancement(self):
        commande, args, verifiee = lancer_seul.ligne_lancement("checkdmarc", CIBLE)
        self.assertEqual(args[0], CIBLE)                 # -n avale ce qui suit
        self.assertIn("--check-mx-tls", args)
        self.assertTrue(verifiee)
        commande, args, verifiee = lancer_seul.ligne_lancement("Vigie e-mails", CIBLE)
        self.assertEqual(args[-2:], ["messagerie", CIBLE])
        self.assertFalse(lancer_seul.info("Vigie e-mails")["autorisation_requise"])
        self.assertIn("PYTHONPATH", lancer_seul.environnement_outil("Vigie e-mails"))

    def test_vieux_checkdmarc_relance_sans_l_option(self):
        appels = []

        def faux(commande, arguments, delai, **_):
            appels.append(list(arguments))
            if "--check-mx-tls" in arguments:
                return {"lance": True, "code": 2, "sortie": "", "secondes": 0,
                        "erreurs": "checkdmarc: error: unrecognized arguments: --check-mx-tls"}
            return {"lance": True, "code": 0, "sortie": _checkdmarc(), "erreurs": "",
                    "secondes": 1}
        with mock.patch.object(lancer_seul, "_lancer_commande", side_effect=faux):
            compte = lancer_seul.lancer("checkdmarc", CIBLE)
        self.assertEqual(len(appels), 2)
        self.assertNotIn("--check-mx-tls", appels[1])
        self.assertIn("bien protégés", compte["traduction"])

    def test_nouvelles_cles_ont_conséquences_titre_action(self):
        for cle in ("spf_permissif", "spf_trop_long", "dkim_faible", "starttls_mx",
                    "certificat_mail", "liste_noire", "mta_sts", "tls_rpt", "dnssec",
                    "dmarc_rapports", "dkim"):
            self.assertIn(cle, consequences.CONSEQUENCES, cle)
            self.assertIn(cle, verdict.TITRES, cle)
            self.assertIn(cle, verdict.ACTIONS, cle)
            self.assertIn(cle, verdict.GRAVITE, cle)


class Conclusion(unittest.TestCase):
    def test_tout_en_place(self):
        c = _conclure(_checkdmarc(), _vigie())
        self.assertEqual(c["niveau"], "bon", c["problemes"])
        bien = " ".join(c["bien"])
        for mot in ("SPF", "DMARC", "STARTTLS", "MTA-STS", "TLS-RPT", "DNSSEC", "DKIM",
                    "Listes noires"):
            self.assertIn(mot, bien)
        self.assertEqual(c["actions"], [verdict.RIEN_A_FAIRE])
        # Spamhaus n'a pas répondu : dit à part, jamais « propre ».
        self.assertTrue(any("Spamhaus" in a for a in c["a_confirmer"]))
        self.assertIn("n'a pas pu vérifier", verdict.en_html(c))

    def test_spf_plus_all_est_grave(self):
        c = _conclure(_checkdmarc(spf_fin="pass"), _vigie())
        self.assertEqual(c["niveau"], "urgent")
        self.assertEqual(c["problemes"][0]["cle"], "spf_permissif")
        self.assertIn("-all", c["actions"][0])
        self.assertFalse(any("SPF" in b for b in c["bien"]))

    def test_spf_trop_long_n_est_pas_absent(self):
        c = _conclure(_checkdmarc(spf_erreur="Too many DNS lookups (12/10)", lookups=12),
                      _vigie())
        cles = [p["cle"] for p in c["problemes"]]
        self.assertIn("spf_trop_long", cles)
        self.assertNotIn("spf", cles)
        self.assertEqual(c["niveau"], "mauvais")

    def test_serveur_sans_chiffrement_et_certificat(self):
        hotes = [{"hostname": "mx1.exemple.fr", "starttls": False, "tls": False},
                 {"hostname": "mx2.exemple.fr", "starttls": False, "tls": False}]
        alertes = ["STARTTLS is not supported on mx1.exemple.fr.",
                   "mx2.exemple.fr: SSL error: [SSL: CERTIFICATE_VERIFY_FAILED] "
                   "certificate verify failed"]
        c = _conclure(_checkdmarc(hotes=hotes, alertes=alertes), _vigie())
        cles = [p["cle"] for p in c["problemes"]]
        self.assertIn("starttls_mx", cles)
        self.assertIn("certificat_mail", cles)
        self.assertEqual(c["niveau"], "mauvais")

    def test_porte_25_bloquee_n_est_pas_un_defaut(self):
        hotes = [{"hostname": "mx1.mail.ovh.net", "starttls": False, "tls": False}]
        alertes = ["mx1.mail.ovh.net: Connection timed out"]
        c = _conclure(_checkdmarc(hotes=hotes, alertes=alertes), _vigie())
        self.assertEqual(c["niveau"], "bon", c["problemes"])
        self.assertTrue(any("porte 25" in a for a in c["a_confirmer"]))

    def test_liste_noire(self):
        c = _conclure(_checkdmarc(), _vigie(listee=True))
        self.assertEqual(c["niveau"], "mauvais")
        self.assertEqual(c["problemes"][0]["cle"], "liste_noire")
        self.assertIn("SpamCop", c["problemes"][0]["titre"])
        self.assertIn("mot de passe", c["actions"][0])

    def test_quarantaine_et_points_a_surveiller(self):
        c = _conclure(_checkdmarc(p="quarantine", mta="", tls_rpt=False, dnssec=False),
                      _vigie(dkim_bits=1024))
        self.assertEqual(c["niveau"], "attention")
        self.assertIn("points à surveiller", c["verdict"])
        self.assertIn("reject", c["actions"][0])          # le plus utile d'abord
        self.assertFalse(any("quarantine" in b for b in c["bien"]))
        self.assertEqual(len(c["actions"]), 3)

    def test_dkim_pas_trouve_reste_a_confirmer(self):
        c = _conclure(_checkdmarc(), _vigie(dkim=False))
        p = next(p for p in c["problemes"] if p["cle"] == "dkim")
        self.assertNotIn(p["niveau"], (CRITIQUE, IMPORTANT))
        self.assertIn("à confirmer", p["titre"])


class Lectures(unittest.TestCase):
    def test_deux_lignes_en_francais(self):
        texte = lectures.resumer("Vigie e-mails", _vigie(), CIBLE)
        self.assertIn("signés (DKIM)", texte.splitlines()[0])
        self.assertNotIn("{", texte)
        texte = lectures.resumer("checkdmarc", _checkdmarc(), CIBLE)
        self.assertIn("bien protégés", texte.splitlines()[0])


class Controles(unittest.TestCase):
    """messagerie.py, sans réseau : le DNS est simulé."""

    def test_dkim_trouve_et_taille_de_cle(self):
        cle_1024 = "A" * 216                    # ~162 octets une fois décodée
        reponses = {f"selector1._domainkey.{CIBLE}": [f"v=DKIM1; k=rsa; p={cle_1024}"],
                    f"google._domainkey.{CIBLE}": ["v=DKIM1; p="]}       # révoquée
        with mock.patch.object(messagerie.reseau, "dns",
                               side_effect=lambda nom, typ: reponses.get(nom, [])):
            r = messagerie.dkim(CIBLE)
        par_nom = {c["selecteur"]: c for c in r["trouves"]}
        self.assertEqual(par_nom["selector1"]["bits"], 1024)
        self.assertTrue(par_nom["google"]["revoquee"])
        self.assertNotIn("erreur", r)

    def test_liste_noire_verifiee_par_son_adresse_de_test(self):
        def question(nom):
            if nom.startswith("2.0.0.127."):
                # Spamhaus refuse (résolveur public) ; les autres répondent au test.
                return ["127.255.255.254"] if "spamhaus" in nom else ["127.0.0.2"]
            if nom.startswith("4.3.2.1.bl.spamcop"):
                return ["127.0.0.2"]
            return []
        with mock.patch.object(messagerie, "_question_liste", side_effect=question):
            r = messagerie.listes_noires(CIBLE, {"mx.exemple.fr": ["1.2.3.4"]})
        etats = {l["nom"]: l["etat"] for l in r["listes"]}
        self.assertEqual(etats["Spamhaus"], "inconnu")
        self.assertEqual(etats["SpamCop"], "listee")
        self.assertEqual(etats["PSBL"], "ok")

    def test_reponse_hors_127_ignoree(self):
        with mock.patch.object(messagerie.socket, "gethostbyname_ex",
                               return_value=("x", [], ["81.200.1.1"])):
            self.assertEqual(messagerie._question_liste("4.3.2.1.zen.spamhaus.org"), [])


if __name__ == "__main__":
    unittest.main()
