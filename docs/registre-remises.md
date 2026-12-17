# Registre des remises de preuves

Une ligne à chaque fois qu'une preuve passe d'une personne à une autre ou sort du partage SMB.
Les dépôts automatiques sont déjà tracés dans les fichiers `custody`.

| N° | Date et heure (UTC) | Incident | Fichier | SHA-256 recalculé à la remise | Remis par | Reçu par | Motif | Support | Signatures |
|---|---|---|---|---|---|---|---|---|---|
| 1 | | | | | | | | | |
| 2 | | | | | | | | | |
| 3 | | | | | | | | | |

Avant chaque remise, recalculer l'empreinte et la comparer au fichier `.sha256` :

    sha256sum -c <fichier>.sha256
