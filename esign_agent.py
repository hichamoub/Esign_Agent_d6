#!/usr/bin/env python3
"""Agent de signature du poste : fait signer par la clé USB (PKCS#11) les données envoyées par l'application.

L'agent écoute uniquement sur le poste (127.0.0.1). L'application web, ouverte dans le
navigateur du même poste, lui demande :

  GET  /status         état de l'agent et de la clé ;
  GET  /certificates   certificats de signature présents sur la clé ;
  POST /sign           signature de données avec la clé privée (code PIN demandé sur le poste).

La clé privée ne quitte jamais la clé USB et le code PIN n'est jamais transmis à l'application.
Seules les adresses d'application déclarées (--origin) sont servies.

Licence MIT, Copyright (c) 2026 Doosys : voir le fichier LICENSE.

Exemples :
  python esign_agent.py --library "C:\\Windows\\System32\\eTPKCS11.dll" --origin https://mon-odoo.example
  python esign_agent.py --config esign_agent.json

Sans --config ni --origin, l'agent lit le premier fichier esign_agent.json trouvé : à côté du
programme, puis dans le dossier de configuration de l'utilisateur (voir CONFIG_PLACES).
"""
import argparse
import base64
import hashlib
import json
import os
import queue
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pkcs11
from asn1crypto import x509
from pkcs11 import Attribute, Mechanism, ObjectClass

VERSION = "1.1.0"
DEFAULT_PORT = 17443
MAX_DATA = 16 * 1024  # les attributs à signer font quelques centaines d'octets
# Bibliothèques PKCS#11 courantes des clés USB de certificat, essayées si --library n'est pas donné.
CANDIDATES = [
    r"C:\Windows\System32\eTPKCS11.dll",
    r"C:\Windows\System32\eps2003csp11.dll",
    r"C:\Windows\System32\IDPrimePKCS11.dll",
    r"C:\Windows\System32\bit4ipki.dll",
    r"C:\Windows\System32\aetpkss1.dll",
    r"C:\Windows\System32\opensc-pkcs11.dll",
    "/usr/lib/libeToken.so",
    "/usr/lib/libIDPrimePKCS11.so",
    "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    "/usr/local/lib/libeTPkcs11.dylib",
    "/usr/local/lib/opensc-pkcs11.so",
    "/usr/lib/softhsm/libsofthsm2.so",
]


def config_places():
    """Emplacements du fichier esign_agent.json lu par défaut, dans l'ordre."""
    if getattr(sys, "frozen", False):  # exécutable autonome
        here = os.path.dirname(sys.executable)
    else:
        here = os.path.dirname(os.path.abspath(__file__))
    places = [os.path.join(here, "esign_agent.json")]
    if sys.platform == "win32":
        places.append(os.path.join(os.environ.get("APPDATA", ""), "EsignAgent", "esign_agent.json"))
    elif sys.platform == "darwin":
        places.append(os.path.expanduser("~/Library/Application Support/EsignAgent/esign_agent.json"))
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
        places.append(os.path.join(base, "esign-agent", "esign_agent.json"))
    return places


class AgentError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class Token:
    """Accès à la clé par PKCS#11. Une seule opération à la fois."""

    def __init__(self, library, slot_label=None):
        self.library_path = library
        self.slot_label = slot_label
        self.lib = pkcs11.lib(library)
        self.lock = threading.Lock()

    def _token(self):
        try:
            slots = self.lib.get_slots(token_present=True)
        except pkcs11.exceptions.PKCS11Error as error:
            raise AgentError("Lecture de la clé impossible : %s" % error.__class__.__name__, 503) from error
        tokens = [slot.get_token() for slot in slots]
        if self.slot_label:
            tokens = [token for token in tokens if token.label.strip() == self.slot_label]
        if not tokens:
            raise AgentError("Aucune clé USB détectée. Branchez la clé puis réessayez.", 503)
        return tokens[0]

    def status(self):
        with self.lock:
            try:
                token = self._token()
                return {"token_present": True, "token_label": token.label.strip()}
            except AgentError:
                return {"token_present": False, "token_label": ""}

    def certificates(self):
        """Certificats de signature de la clé, et certificats d'autorité présents (chaîne)."""
        with self.lock:
            token = self._token()
            signing, chain = [], []
            with token.open() as session:
                for obj in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
                    der = obj[Attribute.VALUE]
                    try:
                        certificate = x509.Certificate.load(der)
                        key_id = bytes(obj[Attribute.ID]).hex()
                    except Exception:
                        continue
                    if certificate.ca:
                        chain.append(base64.b64encode(der).decode())
                        continue
                    usage = certificate.key_usage_value
                    if usage is not None and not ({"digital_signature", "non_repudiation"} & usage.native):
                        continue  # certificat de chiffrement ou d'authentification seule
                    signing.append(
                        {
                            "id": key_id,
                            "subject": certificate.subject.native.get("common_name") or certificate.subject.human_friendly,
                            "issuer": certificate.issuer.native.get("common_name") or certificate.issuer.human_friendly,
                            "not_after": certificate["tbs_certificate"]["validity"]["not_after"].native.strftime("%d/%m/%Y"),
                            "fingerprint": hashlib.sha256(der).hexdigest().upper(),
                            "certificate": base64.b64encode(der).decode(),
                        }
                    )
            return {"certificates": signing, "chain": chain}

    def sign(self, key_id, data, pin):
        with self.lock:
            token = self._token()
            try:
                with token.open(user_pin=pin) as session:
                    key = session.get_key(object_class=ObjectClass.PRIVATE_KEY, id=bytes.fromhex(key_id))
                    return key.sign(data, mechanism=Mechanism.SHA256_RSA_PKCS)
            except pkcs11.exceptions.PinIncorrect as error:
                raise AgentError("Code PIN incorrect. Attention : plusieurs erreurs successives bloquent la clé.", 403) from error
            except pkcs11.exceptions.PinLocked as error:
                raise AgentError("La clé est bloquée après plusieurs codes PIN erronés. Contactez son émetteur.", 403) from error
            except (pkcs11.exceptions.NoSuchKey, pkcs11.exceptions.MultipleObjectsReturned) as error:
                raise AgentError("Clé privée introuvable pour ce certificat.", 404) from error
            except pkcs11.exceptions.PKCS11Error as error:
                raise AgentError("La clé a refusé de signer : %s" % error.__class__.__name__, 500) from error


class PinPrompter:
    """Demande le code PIN sur le poste. Les fenêtres sont ouvertes par le fil principal."""

    def __init__(self, env_var=None):
        self.env_var = env_var
        self.requests = queue.Queue()

    def ask(self, origin, subject):
        if self.env_var:
            pin = os.environ.get(self.env_var)
            if not pin:
                raise AgentError("Code PIN absent de la variable %s." % self.env_var, 500)
            return pin
        answer = queue.Queue(maxsize=1)
        self.requests.put((origin, subject, answer))
        pin = answer.get()
        if not pin:
            raise AgentError("Signature annulée : code PIN non saisi.", 403)
        return pin

    def run_dialogs(self):
        """Boucle du fil principal : une fenêtre par demande de signature.

        La boucle Tk n'est jamais bloquée : les demandes sont relevées toutes les 200 ms, sans quoi
        la fenêtre fermée restait figée à l'écran sous macOS. La fenêtre est construite ici et non
        par ``tkinter.simpledialog``, qui s'arrête avec Tk 9.1 (commande macOS supprimée).
        """
        import tkinter

        root = tkinter.Tk()
        root.withdraw()

        def show(origin, subject, answer):
            window = tkinter.Toplevel(root)
            window.title("Signature électronique")
            window.resizable(False, False)
            window.attributes("-topmost", True)
            frame = tkinter.Frame(window, padx=16, pady=12)
            frame.pack(fill="both", expand=True)
            tkinter.Label(
                frame,
                text="Demande de signature provenant de :\n%s\n\nCertificat : %s\n\nCode PIN de la clé :" % (origin, subject),
                justify="left",
            ).pack(anchor="w")
            entry = tkinter.Entry(frame, show="*", width=30)
            entry.pack(fill="x", pady=(6, 10))
            buttons = tkinter.Frame(frame)
            buttons.pack(anchor="e")
            done = []

            def close(pin):
                if done:
                    return
                done.append(True)
                answer.put(pin)
                window.destroy()
                root.update_idletasks()

            tkinter.Button(buttons, text="Annuler", command=lambda: close(None)).pack(side="right", padx=(6, 0))
            tkinter.Button(buttons, text="Signer", default="active", command=lambda: close(entry.get())).pack(side="right")
            window.bind("<Return>", lambda _event: close(entry.get()))
            window.bind("<Escape>", lambda _event: close(None))
            window.protocol("WM_DELETE_WINDOW", lambda: close(None))
            window.update_idletasks()
            x = (window.winfo_screenwidth() - window.winfo_reqwidth()) // 2
            y = (window.winfo_screenheight() - window.winfo_reqheight()) // 3
            window.geometry("+%d+%d" % (x, y))
            window.lift()
            window.focus_force()
            entry.focus_set()

        def poll():
            try:
                while True:
                    show(*self.requests.get_nowait())
            except queue.Empty:
                pass
            root.after(200, poll)

        root.after(200, poll)
        root.mainloop()


def make_handler(token, prompter, origins, allow_no_origin):
    class Handler(BaseHTTPRequestHandler):
        server_version = "EsignAgent/" + VERSION

        def log_message(self, fmt, *args):
            sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

        def _origin(self):
            """Adresse de l'application appelante, si elle est autorisée."""
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):
                raise AgentError("Adresse d'appel refusée.", 403)
            origin = self.headers.get("Origin")
            if origin is None:
                if allow_no_origin:
                    return None
                raise AgentError("Appel sans origine refusé.", 403)
            if origin.rstrip("/") not in origins:
                raise AgentError("Application non autorisée : %s" % origin, 403)
            return origin

        def _send(self, status, payload, origin=None):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, action):
            origin = None
            try:
                origin = self._origin()
                self._send(200, action(origin), origin)
            except AgentError as error:
                self._send(error.status, {"error": str(error)}, origin)
            except Exception as error:  # ne jamais laisser l'agent tomber sur une demande
                sys.stderr.write("Erreur inattendue : %r\n" % (error,))
                self._send(500, {"error": "Erreur interne de l'agent de signature."}, origin)

        def do_OPTIONS(self):
            try:
                origin = self._origin()
            except AgentError as error:
                self._send(error.status, {"error": str(error)})
                return
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", origin or "null")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            # demandé par les navigateurs pour un appel d'une page publique vers le poste
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Vary", "Origin")
            self.end_headers()

        def do_GET(self):
            if self.path == "/status":
                self._handle(lambda origin: dict(token.status(), name="Agent de signature", version=VERSION))
            elif self.path == "/certificates":
                self._handle(lambda origin: token.certificates())
            else:
                self._send(404, {"error": "Adresse inconnue."})

        def do_POST(self):
            if self.path != "/sign":
                self._send(404, {"error": "Adresse inconnue."})
                return

            def action(origin):
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 < length <= 4 * MAX_DATA:
                    raise AgentError("Demande de signature trop volumineuse.", 413)
                try:
                    payload = json.loads(self.rfile.read(length))
                    data = base64.b64decode(payload["data"], validate=True)
                    key_id = str(payload["id"])
                    bytes.fromhex(key_id)
                except (ValueError, KeyError, TypeError) as error:
                    raise AgentError("Demande de signature mal formée.") from error
                if payload.get("mechanism") != "SHA256_RSA_PKCS":
                    raise AgentError("Mécanisme de signature non pris en charge.")
                if not 0 < len(data) <= MAX_DATA:
                    raise AgentError("Données à signer trop volumineuses.", 413)
                found = [c for c in token.certificates()["certificates"] if c["id"] == key_id]
                if not found:
                    raise AgentError("Certificat introuvable sur la clé.", 404)
                pin = prompter.ask(origin or "appel local", found[0]["subject"])
                signature = token.sign(key_id, data, pin)
                return {"signature": base64.b64encode(signature).decode()}

            self._handle(action)

    return Handler


def find_library(path):
    if path:
        if not os.path.exists(path):
            sys.exit("Bibliothèque PKCS#11 introuvable : %s" % path)
        return path
    for candidate in CANDIDATES:
        if os.path.exists(candidate):
            return candidate
    sys.exit("Aucune bibliothèque PKCS#11 trouvée. Indiquez celle de la clé avec --library.")


def main():
    parser = argparse.ArgumentParser(description="Agent de signature du poste (clé USB, PKCS#11).")
    parser.add_argument("--config", help="fichier JSON de configuration (library, port, origins, slot_label)")
    parser.add_argument("--library", help="bibliothèque PKCS#11 fournie avec la clé (.dll, .so, .dylib)")
    parser.add_argument("--port", type=int, help="port d'écoute sur 127.0.0.1 (défaut %d)" % DEFAULT_PORT)
    parser.add_argument("--origin", action="append", help="adresse de l'application autorisée, ex. https://odoo.example (répétable)")
    parser.add_argument("--slot-label", help="nom de la clé à utiliser si plusieurs sont branchées")
    parser.add_argument("--pin-env", help="lire le code PIN dans cette variable d'environnement (essais automatisés seulement)")
    parser.add_argument("--allow-no-origin", action="store_true", help="accepter les appels sans origine (essais en ligne de commande)")
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    args = parser.parse_args()
    config = {}
    config_path = args.config
    if not config_path and not args.origin:
        config_path = next((place for place in config_places() if os.path.isfile(place)), None)
    if config_path:
        try:
            with open(config_path, encoding="utf-8") as handle:
                config = json.load(handle)
        except (OSError, ValueError) as error:
            sys.exit("Fichier de configuration illisible (%s) : %s" % (config_path, error))
    origins = {origin.rstrip("/") for origin in (args.origin or config.get("origins") or [])}
    if not origins and not args.allow_no_origin:
        sys.exit(
            "Indiquez au moins une adresse d'application autorisée avec --origin, ou dans un fichier "
            "esign_agent.json placé à l'un de ces endroits :\n  " + "\n  ".join(config_places())
        )
    library = find_library(args.library or config.get("library"))
    port = args.port or config.get("port") or DEFAULT_PORT
    token = Token(library, args.slot_label or config.get("slot_label"))
    prompter = PinPrompter(args.pin_env)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(token, prompter, origins, args.allow_no_origin))
    print("Agent de signature %s — http://127.0.0.1:%d" % (VERSION, port))
    print("Bibliothèque PKCS#11 : %s" % library)
    if config_path:
        print("Configuration : %s" % config_path)
    print("Applications autorisées : %s" % (", ".join(sorted(origins)) or "appels locaux seulement"))
    sys.stdout.flush()
    if args.pin_env:
        server.serve_forever()
    else:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        prompter.run_dialogs()


if __name__ == "__main__":
    main()
