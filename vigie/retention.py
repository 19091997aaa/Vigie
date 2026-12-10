"""Rétention RGPD : ne garder les preuves d'audit que le temps nécessaire, puis purger.

Demande d'Anass (10/12/2026) : un audit garde des données du client (pages, cookies,
captures HTTP, parfois des données personnelles vues dans une faille). Le RGPD dit : on ne
garde que le temps utile, et le client peut demander l'effacement. Ce module :

  - EFFACE les preuves brutes (captures HTTP, preuve, commande) passé un court délai, en
    gardant les chiffres utiles au banc d'essai (genre de faille, confirmé, tokens) : on
    perd la donnée personnelle, on garde la mesure.
  - PURGE complètement les trouvailles trop vieilles (plus rien, même les chiffres).
  - OUBLIE une cible sur demande (droit à l'effacement) : trouvailles + session.

Deux délais (en jours), réglables par variables d'environnement :
  VIGIE_RETENTION_BRUT_JOURS   (défaut 30)  : au-delà, on efface les preuves brutes.
  VIGIE_RETENTION_JOURS        (défaut 365) : au-delà, on efface la trouvaille entière.
Rien n'est envoyé nulle part : tout se passe sur la machine. À lancer de temps en temps
(`python3 -m vigie purge`) ou au début d'un run.
"""
import datetime
import os

from . import graph, session

BRUT_JOURS = int(os.environ.get("VIGIE_RETENTION_BRUT_JOURS", "") or 30)
TOTAL_JOURS = int(os.environ.get("VIGIE_RETENTION_JOURS", "") or 365)


def _limite(jours):
    """L'horodatage ISO d'il y a `jours` jours (tout ce qui est avant est trop vieux)."""
    quand = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=jours)
    return quand.isoformat(timespec="seconds")


def anonymiser_brut(connexion, jours=BRUT_JOURS):
    """Efface les preuves brutes (captures, preuve, commande) des trouvailles plus vieilles
    que `jours`, mais garde le reste (chiffres du banc). Rend le nombre de lignes nettoyées."""
    curseur = connexion.execute(
        "UPDATE findings SET requete_brute='', reponse_brute='', preuve='', commande='' "
        "WHERE horodatage < ? AND (requete_brute<>'' OR reponse_brute<>'' OR preuve<>'' "
        "OR commande<>'')", (_limite(jours),))
    connexion.commit()
    return curseur.rowcount


def purger_anciennes(connexion, jours=TOTAL_JOURS):
    """Supprime complètement les trouvailles plus vieilles que `jours`. Rend le compte."""
    curseur = connexion.execute("DELETE FROM findings WHERE horodatage < ?", (_limite(jours),))
    connexion.commit()
    return curseur.rowcount


def oublier_cible(connexion, cible):
    """Droit à l'effacement : efface TOUT d'une cible (trouvailles + session). Rend le compte."""
    nom = (cible or "").strip().lower().strip(".")
    curseur = connexion.execute("DELETE FROM findings WHERE cible=?", (nom,))
    connexion.commit()
    try:
        session.oublier(nom)
    except Exception:          # une session absente ne doit pas empêcher l'effacement
        pass
    return curseur.rowcount


def passer(connexion=None, brut_jours=BRUT_JOURS, total_jours=TOTAL_JOURS):
    """Le ménage complet, à lancer régulièrement. Rend un petit bilan en clair."""
    propre = connexion or graph.ouvrir()
    try:
        anonymises = anonymiser_brut(propre, brut_jours)
        purgees = purger_anciennes(propre, total_jours)
    finally:
        if connexion is None:
            propre.close()
    return {"preuves_effacees": anonymises, "trouvailles_purgees": purgees,
            "brut_jours": brut_jours, "total_jours": total_jours}


def resume(bilan):
    return (f"Ménage RGPD fait : preuves brutes effacées sur {bilan['preuves_effacees']} "
            f"trouvaille(s) de plus de {bilan['brut_jours']} jours ; "
            f"{bilan['trouvailles_purgees']} trouvaille(s) de plus de {bilan['total_jours']} "
            "jours supprimée(s).")
