
# SecureShare — Version finale sécurisée

## 1. Présentation du projet

SecureShare est une application Web développée avec Python
et Flask, destinée à la gestion sécurisée de fichiers dans
un environnement multi-utilisateur.

Ce projet pédagogique permet de mettre en pratique les
mécanismes de sécurité informatique et de cryptographie.

Après une première version volontairement vulnérable,
cette version intègre des corrections et des protections
contre les principales vulnérabilités identifiées.

## 2. Fonctionnalités implémentées

### Authentification

- Inscription et connexion des utilisateurs.
- Hachage sécurisé des mots de passe avec Werkzeug.
- Gestion des sessions Flask.
- Mot de passe de 8 caractères minimum.
- Limitation des tentatives de connexion.
- Déconnexion sécurisée.

### Gestion des fichiers

- Téléversement de fichiers.
- Consultation des fichiers personnels.
- Téléchargement sécurisé.
- Stockage des métadonnées dans SQLite.
- Limitation de la taille des requêtes à 10 Mo.
- Contrôle de propriété des fichiers.
- Génération de noms de stockage uniques.

### Chiffrement AES-GCM

- Chiffrement AES-256-GCM.
- Génération automatique d'une clé de 256 bits.
- Utilisation de nonces aléatoires de 96 bits.
- Déchiffrement lors du téléchargement.
- Détection des modifications du contenu chiffré.

### Hachage SHA-256

- Calcul de l'empreinte SHA-256 des fichiers.
- Enregistrement des empreintes dans SQLite.
- Vérification de l'intégrité avant téléchargement.
- Comparaison des empreintes avec hmac.compare_digest.

### Signature numérique

- Génération d'une paire de clés RSA de 3072 bits.
- Signature RSA-PSS avec SHA-256.
- Utilisation de MGF1 avec SHA-256.
- Vérification obligatoire de la signature numérique.
- Rejet des signatures absentes ou invalides.

### Gestion des certificats X.509

- Création d'une autorité de certification locale (CA).
- Génération d'un certificat autosigné pour la CA.
- Création d'un certificat SecureShare signé par la CA.
- Vérification des dates de validité.
- Vérification de l'émetteur et des signatures.
- Contrôle des extensions BasicConstraints et KeyUsage.
- Rejet des certificats invalides.

## 3. Technologies utilisées

- Python 3
- Flask
- Flask-WTF
- SQLite
- Cryptography
- Werkzeug
- HTML et Jinja2

## 4. Architecture du projet

    SecureShare/
    |
    |-- app.py
    |-- database.py
    |-- requirements.txt
    |-- README.md
    |-- .gitignore
    |
    |-- security/
    |   |-- crypto.py
    |   |-- signature.py
    |
    |-- pki/
    |   |-- create_certificates.py
    |   |-- certificate_validation.py
    |   |-- verify_certificates.py
    |
    |-- tests/
    |-- docs/
    |
    |-- storage/           (généré localement)
    |-- secureshare.db     (généré localement)
    |-- .flask_secret      (généré localement)

### Description des composants

- app.py : application Flask et routes principales.
- database.py : gestion de la base de données SQLite.
- crypto.py : chiffrement AES-GCM et hachage SHA-256.
- signature.py : génération des clés et signatures RSA.
- create_certificates.py : création des certificats.
- certificate_validation.py : validation X.509.
- verify_certificates.py : vérification des certificats.
- tests/ : scripts de test.
- docs/ : documentation du projet.
- storage/ : stockage local des fichiers et des clés.

## 5. Vulnérabilités corrigées

| Vulnérabilité | Correction |
|---|---|
| IDOR | Vérification du propriétaire du fichier |
| Brute Force | Blocage de 60 secondes après 5 échecs |
| CSRF | Protection des formulaires avec Flask-WTF |
| Mode Debug actif | Désactivation du mode Debug |
| Signature facultative | Vérification obligatoire |
| Gestion des connexions SQLite | Fermeture automatique des connexions utilisées avec with |

### Protections complémentaires

- Requêtes SQL paramétrées.
- Hachage des mots de passe.
- Cookies de session HttpOnly.
- Cookies SameSite=Lax.
- Durée de session configurée à 2 heures.
- Réinitialisation de la session à la connexion.
- Déconnexion par requête POST protégée par CSRF.
- Clé secrète Flask aléatoire et persistante.
- Exclusion des données sensibles du dépôt Git.
- Limitation de la taille des requêtes.
- Vérification de l'intégrité avant téléchargement.

## 6. Fonctionnement de l'application

### Dépôt d'un fichier

1. Vérification de l'authentification.
2. Validation du fichier.
3. Calcul de son empreinte SHA-256.
4. Signature numérique RSA-PSS.
5. Chiffrement AES-256-GCM.
6. Stockage du fichier chiffré.
7. Enregistrement des métadonnées dans SQLite.

### Téléchargement d'un fichier

1. Vérification de l'authentification.
2. Vérification de la propriété du fichier.
3. Lecture du fichier chiffré.
4. Déchiffrement AES-GCM.
5. Vérification de l'empreinte SHA-256.
6. Vérification de la présence de la signature.
7. Validation du certificat X.509.
8. Vérification de la signature RSA-PSS.
9. Téléchargement si tous les contrôles réussissent.

## 7. Installation sur Windows

### Prérequis

- Python 3.
- PowerShell.
- Le dossier du projet SecureShare.

### Étape 1 : créer un environnement virtuel

    python -m venv .venv

### Étape 2 : installer les dépendances

    .\.venv\Scripts\python.exe -m pip install -r requirements.txt

### Étape 3 : générer les clés RSA

    .\.venv\Scripts\python.exe -c "from security.signature import generate_keys; generate_keys()"

### Étape 4 : générer les certificats X.509

    .\.venv\Scripts\python.exe pki/create_certificates.py

Cette étape est destinée à une nouvelle installation.
Ne pas régénérer inutilement les certificats existants.

### Étape 5 : vérifier les certificats

    .\.venv\Scripts\python.exe pki/verify_certificates.py

### Étape 6 : démarrer l'application

    .\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5001

### Étape 7 : accéder à l'application

Ouvrir dans le navigateur :

http://127.0.0.1:5001

La base SQLite et la clé secrète Flask sont initialisées
automatiquement. La clé AES est générée lors du premier
chiffrement.


## 8. Résultats des tests automatisés

| Catégorie | Tests réussis |
|---|---:|
| AES-GCM et SHA-256 | 7/7 |
| Signature RSA-PSS | 7/7 |
| Certificats X.509 | 6/6 |
| CSRF, Brute Force et SQLite | 8/8 |
| Tests d'intégration | 12/12 |
| **Total** | **40/40** |

- Taux de réussite : 100 %
- Durée observée : 13,222 secondes
- Erreurs : 0
- Échecs : 0

### Exécution des tests

Après avoir installé les dépendances et généré
les clés RSA et les certificats X.509, exécuter :

    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

### Organisation des tests

- tests/test_crypto.py : 7 tests.
- tests/test_signature_certificate.py : 13 tests.
- tests/test_security.py : 8 tests.
- tests/test_integration.py : 12 tests.

Les tests utilisent des données temporaires afin
de préserver les données réelles de l'application.

Les tests d'intégration réutilisent les clés RSA
et les certificats générés lors de l'installation.

Les résultats démontrent le fonctionnement des
protections dans les scénarios testés, sans
constituer une garantie exhaustive de sécurité.


## 9. Démonstration

1. Démarrer l'application.
2. Créer un compte Alice.
3. Se connecter avec Alice.
4. Déposer un fichier de test.
5. Consulter et télécharger le fichier.
6. Se déconnecter.
7. Créer un compte Bob.
8. Vérifier que Bob ne peut pas accéder au fichier d'Alice.
9. Vérifier le blocage après cinq tentatives de connexion
   incorrectes.

Utiliser uniquement des comptes et des fichiers fictifs.

## 10. Limites et perspectives

SecureShare reste un prototype pédagogique.

Les améliorations futures comprennent :

- Déploiement HTTPS.
- Activation des cookies Secure sous HTTPS.
- Protection renforcée des clés cryptographiques locales.
- Gestion de la révocation des certificats.
- Rotation et sauvegarde sécurisée des clés.
- Limitation des tentatives par compte et adresse IP.
- Journalisation avancée des événements de sécurité.
- Automatisation complète des tests de régression.
- Partage de fichiers avec autorisations explicites entre
  utilisateurs.

La clé privée RSA est actuellement stockée sans chiffrement.
Sa protection dépend des permissions du système.

L'application utilise une CA locale et ne doit pas être
considérée comme une solution PKI de production.

## 11. Précautions de sécurité

- Ne pas exposer directement le serveur Flask sur Internet.
- Ne pas publier les clés privées ni la clé AES.
- Ne pas publier les bases de données des utilisateurs.
- Ne pas publier les fichiers déposés.
- Ne pas supprimer les clés d'une installation existante.
- Générer les secrets et certificats localement.
- Utiliser uniquement des données fictives pour les tests.

## 12. Conclusion

Cette version de SecureShare illustre le passage d'une
application volontairement vulnérable à une application
renforcée par des mécanismes de sécurité complémentaires.

Elle combine l'authentification, le contrôle d'accès,
le chiffrement AES-GCM, le hachage SHA-256, la signature
RSA-PSS et la validation des certificats X.509.

Les tests réalisés démontrent le bon fonctionnement des
protections dans les scénarios étudiés.

Projet réalisé dans un cadre universitaire.
Année universitaire 2026-2027.
