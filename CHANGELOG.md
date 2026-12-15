# Versions

## 1.1.0 — 15/12/2026
- Lecture automatique du fichier `esign_agent.json` à côté du programme ou dans le dossier de configuration de l'utilisateur : l'agent se lance d'un double-clic.
- Option `--version`.
- Exécutables autonomes pour Windows, macOS (Apple Silicon et Intel) et Linux.

## 1.0.1 — 15/12/2026
- Fenêtre du code PIN propre à l'agent : la fenêtre standard de tkinter s'arrêtait avec Tk 9.1 (Python de Homebrew sur macOS).
- La fenêtre ne reste plus figée après la saisie du code PIN.

## 1.0.0
- Première version : état de la clé, liste des certificats, signature SHA-256 RSA, code PIN saisi sur le poste.
