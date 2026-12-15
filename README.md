# Agent de signature électronique (clé USB)

L'agent permet de signer, depuis une application web, avec le certificat d'une clé USB
(Barid eSign ou autre clé PKCS#11). Il tourne sur le poste où la clé est branchée.

- La clé privée ne quitte jamais la clé USB.
- Le code PIN est saisi dans une fenêtre de l'agent. Il n'est jamais transmis à l'application.
- L'agent n'écoute que sur le poste (`127.0.0.1`, port 17443). Il ne répond qu'aux applications déclarées dans sa configuration.

Versions disponibles : Windows, macOS (Apple Silicon et Intel), Linux.

---

## Sommaire

1. [Fonctionnement](#1-fonctionnement)
2. [Prérequis](#2-prérequis)
3. [Téléchargement](#3-téléchargement)
4. [Installation sur macOS](#4-installation-sur-macos)
5. [Installation sur Windows](#5-installation-sur-windows)
6. [Installation sur Linux](#6-installation-sur-linux)
7. [Configuration](#7-configuration)
8. [Signer un document](#8-signer-un-document)
9. [Démarrage automatique](#9-démarrage-automatique)
10. [Installation depuis les sources (Python)](#10-installation-depuis-les-sources-python)
11. [Dépannage](#11-dépannage)
12. [Sécurité](#12-sécurité)
13. [Mise à jour et désinstallation](#13-mise-à-jour-et-désinstallation)
14. [Pour les développeurs](#14-pour-les-développeurs)

---

## 1. Fonctionnement

```
 Navigateur (application web)          Poste de l'utilisateur
 ┌──────────────────────────┐   1   ┌───────────────────────────┐
 │ « Signer par certificat »│ ────► │ Agent  http://127.0.0.1:   │
 │                          │       │        17443               │
 │                          │ ◄──── │   2. fenêtre code PIN      │
 └──────────────────────────┘   4   │   3. signature par la clé  │──► clé USB
                                    └───────────────────────────┘
```

1. L'application demande la liste des certificats de la clé, puis la signature d'une empreinte du document.
2. L'agent ouvre une fenêtre et demande le code PIN.
3. La clé signe l'empreinte. Le document lui-même ne passe pas par l'agent.
4. L'agent renvoie la signature à l'application, qui l'intègre au PDF.

## 2. Prérequis

| Élément | Détail |
| --- | --- |
| Clé USB de certificat | Avec un certificat de signature, usage « Non Repudiation » ou « Digital Signature ». |
| Pilote de la clé | Fourni par l'émetteur de la clé. Pour les clés Barid eSign de type eToken : *SafeNet Authentication Client*. Il installe la bibliothèque PKCS#11 utilisée par l'agent. |
| Code PIN de la clé | Fourni par l'émetteur. **Plusieurs codes faux de suite bloquent la clé.** |
| Navigateur | Google Chrome ou Microsoft Edge, à jour. Safari est déconseillé. |
| Adresse de l'application | L'adresse HTTPS exacte de l'application web qui demande les signatures, par exemple `https://mon-application.example`. Votre administrateur vous la donne. |
| Système | Windows 10 ou 11 (64 bits) ; macOS 13 ou plus récent ; Linux 64 bits récent (glibc 2.35 ou plus, par exemple Ubuntu 22.04). |
| Droits | Aucun droit d'administrateur pour l'agent. Le pilote de la clé, lui, en demande en général. |

Installez le pilote de la clé **avant** l'agent, puis vérifiez que l'outil du pilote
(par exemple *SafeNet Authentication Client Tools*) voit la clé et son certificat.

## 3. Téléchargement

Ouvrez la page des versions : **https://github.com/hichamoub/Esign_Agent_d6/releases/latest**

| Système | Fichier |
| --- | --- |
| Windows 64 bits | `esign-agent-vX.Y.Z-windows-x64.zip` |
| macOS, puce Apple (M1, M2, M3…) | `esign-agent-vX.Y.Z-macos-arm64.zip` |
| macOS, processeur Intel | `esign-agent-vX.Y.Z-macos-x64.zip` |
| Linux 64 bits | `esign-agent-vX.Y.Z-linux-x64.zip` |

Pour connaître la puce d'un Mac : menu Pomme → *À propos de ce Mac* (« Puce Apple » ou « Processeur Intel »).

Le fichier `SHA256SUMS.txt` donne l'empreinte de chaque archive. Pour vérifier une archive :
`shasum -a 256 fichier.zip` (macOS), `sha256sum fichier.zip` (Linux),
`Get-FileHash fichier.zip` (Windows PowerShell).

Chaque archive contient un dossier `EsignAgent` avec le programme `esign-agent`
(`esign-agent.exe` sous Windows), un exemple de configuration et ce manuel.

## 4. Installation sur macOS

1. **Pilote** : installez *SafeNet Authentication Client* pour macOS (ou le pilote de votre clé), puis branchez la clé.
2. **Agent** : décompressez l'archive. Placez le dossier `EsignAgent` dans le dossier `Applications` de votre compte, ce qui donne `~/Applications/EsignAgent`.
3. **Autoriser le programme** : il n'est pas signé par Apple, macOS le bloque au premier lancement. Dans le Terminal :
   ```bash
   xattr -dr com.apple.quarantine ~/Applications/EsignAgent
   chmod +x ~/Applications/EsignAgent/esign-agent
   ```
   Vous pouvez aussi passer par *Réglages Système → Confidentialité et sécurité → Ouvrir quand même*.
4. **Configuration** : copiez `esign_agent.example.json` en `esign_agent.json`, dans le même dossier, puis modifiez-le (voir [Configuration](#7-configuration)). Pour une clé Barid eSign (SafeNet) :
   ```json
   {
       "library": "/usr/local/lib/libeTPkcs11.dylib",
       "port": 17443,
       "origins": ["https://mon-application.example"],
       "slot_label": null
   }
   ```
5. **Lancement** :
   ```bash
   ~/Applications/EsignAgent/esign-agent
   ```
   L'agent affiche sa version, la bibliothèque utilisée et les applications autorisées. Laissez la fenêtre du Terminal ouverte pendant les signatures.
6. **Vérification** : voir [Signer un document](#8-signer-un-document), étape 1.

Sur macOS, la fenêtre du code PIN peut s'ouvrir **derrière le navigateur**. Si rien ne s'affiche, cliquez sur l'icône de l'agent dans le Dock.

## 5. Installation sur Windows

1. **Pilote** : installez *SafeNet Authentication Client* (ou le pilote de votre clé), puis branchez la clé.
2. **Agent** : décompressez l'archive. Placez le dossier `EsignAgent` par exemple dans `C:\Users\<vous>\EsignAgent`.
3. **Configuration** : copiez `esign_agent.example.json` en `esign_agent.json`, dans le même dossier. Sous Windows, chaque `\` du chemin s'écrit `\\` :
   ```json
   {
       "library": "C:\\Windows\\System32\\eTPKCS11.dll",
       "port": 17443,
       "origins": ["https://mon-application.example"],
       "slot_label": null
   }
   ```
4. **Lancement** : double-cliquez sur `esign-agent.exe`. Une fenêtre noire s'ouvre avec la version et les applications autorisées. Laissez-la ouverte pendant les signatures.
   - Si Windows affiche « Windows a protégé votre ordinateur » : *Informations complémentaires → Exécuter quand même*. Le programme n'est pas signé par un éditeur reconnu.
   - Si le pare-feu demande une autorisation : elle n'est pas nécessaire, l'agent n'écoute que sur le poste. Vous pouvez refuser.
5. **Vérification** : voir [Signer un document](#8-signer-un-document), étape 1.

## 6. Installation sur Linux

1. **Lecteur de carte** : installez le service PC/SC, puis le pilote de la clé (*SafeNet Authentication Client* pour Linux, ou OpenSC selon la clé) :
   ```bash
   sudo apt install pcscd libccid      # Debian, Ubuntu
   sudo systemctl enable --now pcscd
   ```
2. **Agent** :
   ```bash
   unzip esign-agent-vX.Y.Z-linux-x64.zip
   mkdir -p ~/.local/bin ~/.config/esign-agent
   cp EsignAgent/esign-agent ~/.local/bin/ && chmod +x ~/.local/bin/esign-agent
   cp EsignAgent/esign_agent.example.json ~/.config/esign-agent/esign_agent.json
   ```
3. **Configuration** : modifiez `~/.config/esign-agent/esign_agent.json`. Pour SafeNet : `"library": "/usr/lib/libeTPkcs11.so"`.
4. **Lancement** : `esign-agent`. Il faut une session graphique pour la fenêtre du code PIN.
5. **Vérification** : voir [Signer un document](#8-signer-un-document), étape 1.

## 7. Configuration

Sans option sur la ligne de commande, l'agent lit le premier fichier `esign_agent.json` trouvé :

| Ordre | Emplacement |
| --- | --- |
| 1 | À côté du programme `esign-agent` |
| 2 | macOS : `~/Library/Application Support/EsignAgent/esign_agent.json` |
| 2 | Windows : `%APPDATA%\EsignAgent\esign_agent.json` |
| 2 | Linux : `~/.config/esign-agent/esign_agent.json` |

| Clé | Rôle |
| --- | --- |
| `library` | Chemin de la bibliothèque PKCS#11 du pilote de la clé. Si elle est absente, l'agent essaie les chemins usuels du tableau ci-dessous. |
| `port` | Port d'écoute sur le poste. Par défaut 17443. L'application doit utiliser le même. |
| `origins` | Adresses des applications autorisées, sans `/` final : `["https://mon-application.example"]`. Toute autre page est refusée. |
| `slot_label` | Nom de la clé à utiliser quand plusieurs clés sont branchées. `null` : la première clé trouvée. |

**Bibliothèques PKCS#11 usuelles**

| Clé | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Barid eSign, SafeNet eToken | `C:\Windows\System32\eTPKCS11.dll` | `/usr/local/lib/libeTPkcs11.dylib` | `/usr/lib/libeTPkcs11.so` |
| Thales IDPrime | `C:\Windows\System32\IDPrimePKCS11.dll` | `/usr/local/lib/libIDPrimePKCS11.dylib` | `/usr/lib/libIDPrimePKCS11.so` |
| ePass2003 | `C:\Windows\System32\eps2003csp11.dll` | selon le pilote | selon le pilote |
| OpenSC | `C:\Windows\System32\opensc-pkcs11.dll` | `/Library/OpenSC/lib/opensc-pkcs11.so` | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` |

**Options de la ligne de commande** (elles remplacent le fichier) :

```
esign-agent --library <bibliothèque> --origin <adresse> [--origin <adresse2>] [--port 17443] [--slot-label <nom>]
esign-agent --config <fichier.json>
esign-agent --version
```

## 8. Signer un document

1. **Vérifier que l'agent tourne** : ouvrez `http://127.0.0.1:17443/status` dans le navigateur. Le message `Appel sans origine refusé.` est normal : il prouve que l'agent répond. « Connexion impossible » veut dire que l'agent n'est pas lancé.
2. Ouvrez l'application dans **Chrome** ou **Edge**, à l'adresse déclarée dans `origins`.
3. Si le navigateur demande l'autorisation d'accéder aux appareils du réseau local, acceptez. C'est ainsi que la page joint l'agent.
4. Sur le document, choisissez **Signer par certificat → Clé USB**.
5. Choisissez le certificat de signature, celui qui porte l'usage *Non Repudiation*.
6. La fenêtre **Signature électronique** de l'agent s'ouvre. Elle rappelle l'application qui demande la signature et le certificat choisi. Vérifiez-les, saisissez le code PIN, puis **Signer** (ou Entrée). **Annuler** (ou Échap) refuse la signature.
7. L'application affiche le document signé.

Ne saisissez jamais le code PIN si la fenêtre affiche une application que vous ne connaissez pas.

## 9. Démarrage automatique

Facultatif : l'agent se lance alors à l'ouverture de session.

**macOS** : modèle `autostart/fr.doosys.esign-agent.plist` du dépôt.
```bash
sed "s/VOTRE_NOM/$(whoami)/g" fr.doosys.esign-agent.plist > ~/Library/LaunchAgents/fr.doosys.esign-agent.plist
launchctl load ~/Library/LaunchAgents/fr.doosys.esign-agent.plist
```
Journal : `~/Library/Logs/esign-agent.log`. Pour arrêter : `launchctl unload ~/Library/LaunchAgents/fr.doosys.esign-agent.plist`.

**Windows** : touche Windows + R, tapez `shell:startup`, puis placez dans ce dossier un raccourci vers `esign-agent.exe`.

**Linux** : modèle `autostart/esign-agent.service` du dépôt.
```bash
mkdir -p ~/.config/systemd/user && cp esign-agent.service ~/.config/systemd/user/
systemctl --user enable --now esign-agent
```

## 10. Installation depuis les sources (Python)

Pour un système sans exécutable prêt, ou pour lire le code avant de l'utiliser. Il faut Python 3.10 ou plus avec tkinter.

```bash
git clone https://github.com/hichamoub/Esign_Agent_d6.git
cd Esign_Agent_d6
python3 -m venv venv
source venv/bin/activate          # Windows : venv\Scripts\activate
pip install -r requirements.txt
python esign_agent.py --library /usr/local/lib/libeTPkcs11.dylib --origin https://mon-application.example
```

- **macOS** : prenez le Python de python.org ou celui de `uv`, qui embarquent leur propre Tk. Le Python de Homebrew dépend du Tk de Homebrew, dont la version 9.1 posait problème avant la version 1.0.1 de l'agent.
- **Linux** : `sudo apt install python3-venv python3-tk`.
- **Windows** : installez Python depuis python.org, en cochant *Add python.exe to PATH*.

## 11. Dépannage

| Message ou symptôme | Cause et solution |
| --- | --- |
| « L'agent de signature ne répond pas sur ce poste » | L'agent n'est pas lancé, ou s'est arrêté : relancez-le et regardez les derniers messages de sa fenêtre. Vérifiez `http://127.0.0.1:17443/status`. |
| `Application non autorisée : https://…` | L'adresse de l'application n'est pas dans `origins`. Copiez-la exactement : `https`, nom complet, sans `/` final. Relancez l'agent. |
| `Aucune clé USB détectée` | Clé non branchée, pilote absent, ou mauvaise bibliothèque dans `library`. Vérifiez avec l'outil du pilote. Sous Linux, vérifiez que `pcscd` tourne. |
| `Bibliothèque PKCS#11 introuvable` | Le chemin de `library` est faux. Cherchez le fichier installé par le pilote (tableau de la section 7). |
| `Aucun certificat` dans l'application | La clé ne contient pas de certificat de signature valide, ou il a expiré. |
| `Code PIN incorrect` | Attention : plusieurs erreurs de suite bloquent la clé. En cas de doute, arrêtez et vérifiez le code. |
| `La clé est bloquée…` | Contactez l'émetteur de la clé pour la débloquer. |
| La fenêtre du code PIN n'apparaît pas | Sur macOS, elle peut être derrière le navigateur : cliquez sur l'icône de l'agent dans le Dock. Sur Linux, l'agent doit tourner dans une session graphique. |
| `Address already in use` au lancement | Un agent tourne déjà, ou un autre programme utilise le port 17443. Fermez l'autre agent. |
| macOS : « impossible d'ouvrir… développeur non identifié » | Voir l'étape 3 de l'installation sur macOS. |
| Windows : « Windows a protégé votre ordinateur » | *Informations complémentaires → Exécuter quand même*. |
| Firefox : `NetworkError when attempting to fetch resource` | Le plus souvent, l'agent est arrêté. Sinon, refaites l'essai dans Chrome ou Edge. |
| La signature est affichée « non reconnue » par l'application | Ce n'est pas l'agent : l'administrateur doit déclarer dans l'application les certificats de l'autorité qui a émis votre certificat. |

Pour demander de l'aide, envoyez la version (`esign-agent --version`), le système, le message affiché par l'application et les dernières lignes de la fenêtre de l'agent. **N'envoyez jamais votre code PIN.**

## 12. Sécurité

- L'agent n'accepte que les connexions du poste lui-même (`127.0.0.1`), et seulement de la part des pages dont l'adresse figure dans `origins`.
- Chaque signature demande le code PIN, dans une fenêtre qui affiche l'application demandeuse.
- L'agent ne signe qu'une empreinte de petite taille (au plus 16 Ko), avec l'algorithme SHA-256 RSA. Il ne lit, n'enregistre et n'envoie aucun document.
- Le code PIN n'est ni enregistré, ni écrit dans le journal, ni transmis à l'application.
- L'option `--pin-env` lit le code PIN dans une variable d'environnement. Elle sert uniquement aux essais automatisés avec une clé de test. Ne l'utilisez jamais avec une vraie clé.
- La valeur juridique d'une signature dépend du certificat et de l'autorité qui l'a délivré, pas de l'agent.

## 13. Mise à jour et désinstallation

**Mise à jour** : arrêtez l'agent, remplacez le programme `esign-agent` par celui de la nouvelle version, gardez votre `esign_agent.json`, puis relancez. Les changements sont listés dans `CHANGELOG.md`.

**Désinstallation** : arrêtez l'agent et supprimez son dossier, son fichier de configuration et, si vous l'avez mis en place, le démarrage automatique : le fichier `.plist` sur macOS, le raccourci sur Windows, ou `systemctl --user disable --now esign-agent` sur Linux.

## 14. Pour les développeurs

**Interface de l'agent** (appels du navigateur, avec l'en-tête `Origin` de l'application) :

| Appel | Réponse |
| --- | --- |
| `GET /status` | `{"token_present": true, "token_label": "…", "name": "Agent de signature", "version": "1.1.0"}` |
| `GET /certificates` | `{"certificates": [{"id", "subject", "issuer", "not_after", "fingerprint", "certificate"}], "chain": [certificats d'autorité, base64]}` |
| `POST /sign` | Corps : `{"id": "<id du certificat>", "data": "<base64>", "mechanism": "SHA256_RSA_PKCS"}`. Réponse : `{"signature": "<base64>"}` |

En cas d'erreur : `{"error": "message"}` avec un code HTTP 4xx ou 5xx.
L'agent répond aux requêtes préliminaires CORS, y compris pour l'accès d'une page publique au réseau local (`Access-Control-Allow-Private-Network`).

**Publier une version** : mettez à jour `VERSION` dans `esign_agent.py` et `CHANGELOG.md`, puis :

```bash
git tag v1.1.0
git push origin v1.1.0
```

Le flux GitHub Actions `Exécutables` fabrique les quatre exécutables avec PyInstaller, vérifie qu'ils démarrent, puis les joint à la version avec leurs empreintes SHA-256.

## Licence

Ce logiciel est distribué sous licence MIT : voir le fichier [LICENSE](LICENSE).
Les bibliothèques utilisées (python-pkcs11, asn1crypto) gardent leur propre licence.
Le pilote PKCS#11 de la clé (SafeNet, etc.) n'est pas fourni : il s'installe à part, selon les conditions de son éditeur.
