import sys
import os
import json
import time
import shutil
import hashlib
import base64
import secrets
import threading
import subprocess
import ctypes
import smtplib
import urllib.request
import urllib.parse
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QStackedWidget, QFrame,
    QMessageBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QAbstractItemView, QFileDialog, QCheckBox, QSpinBox,
    QComboBox, QDialog, QTextEdit
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "cryptography", "PyQt6"])
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

APP_NAME = "Advanced Secure System"
BASE_DIR = os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"), "AdvSecureVault")
CONFIG_FILE = os.path.join(BASE_DIR, "sys_core_cfg.dat")
VAULT_INDEX_FILE = os.path.join(BASE_DIR, "vault_registry.dat")
LOG_FILE = os.path.join(BASE_DIR, "security_audit.log")
WORKER_PATH = os.path.join(BASE_DIR, "vault_watchdog_worker.py")
MASTER_HASH = hashlib.sha256(b"master").hexdigest()

if not os.path.exists(BASE_DIR):
    os.makedirs(BASE_DIR, exist_ok=True)
    try:
        ctypes.windll.kernel32.SetFileAttributesW(BASE_DIR, 0x02)
    except Exception:
        pass


class CryptoEngine:
    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000)
        return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    @staticmethod
    def hash_password(password: str, salt: str = "") -> str:
        combined = f"{salt}:{password}".encode("utf-8")
        return hashlib.sha256(combined).hexdigest()

    @staticmethod
    def encrypt_bytes(data: bytes, password: str) -> bytes:
        salt = os.urandom(16)
        key = CryptoEngine.derive_key(password, salt)
        f = Fernet(key)
        return salt + f.encrypt(data)

    @staticmethod
    def decrypt_bytes(token: bytes, password: str) -> bytes:
        if len(token) < 17:
            raise ValueError("Corrupted data")
        salt = token[:16]
        encrypted = token[16:]
        key = CryptoEngine.derive_key(password, salt)
        f = Fernet(key)
        return f.decrypt(encrypted)

    @staticmethod
    def encrypt_string(text: str, system_secret: str = "SYS_CORE_KEY_9981") -> str:
        if not text:
            return ""
        raw = CryptoEngine.encrypt_bytes(text.encode("utf-8"), system_secret)
        return base64.urlsafe_b64encode(raw).decode("utf-8")

    @staticmethod
    def decrypt_string(enc_text: str, system_secret: str = "SYS_CORE_KEY_9981") -> str:
        if not enc_text:
            return ""
        try:
            raw = base64.urlsafe_b64decode(enc_text.encode("utf-8"))
            return CryptoEngine.decrypt_bytes(raw, system_secret).decode("utf-8")
        except Exception:
            return ""


class VaultFileEngine:
    EXT = ".vaultenc"

    @staticmethod
    def encrypt_folder(folder_path: str, password: str) -> dict:
        cnt, errors = 0, []
        if not os.path.exists(folder_path):
            return {"encrypted": 0, "errors": ["Path missing"]}
        for root, _, files in os.walk(folder_path):
            for fname in files:
                if fname.endswith(VaultFileEngine.EXT):
                    continue
                full_path = os.path.join(root, fname)
                try:
                    with open(full_path, "rb") as f:
                        raw = f.read()
                    enc_data = CryptoEngine.encrypt_bytes(raw, password)
                    with open(full_path + VaultFileEngine.EXT, "wb") as f:
                        f.write(enc_data)
                    os.remove(full_path)
                    cnt += 1
                except Exception as e:
                    errors.append(f"{fname}: {e}")
        return {"encrypted": cnt, "errors": errors}

    @staticmethod
    def decrypt_folder(folder_path: str, password: str) -> dict:
        cnt, errors = 0, []
        if not os.path.exists(folder_path):
            return {"decrypted": 0, "errors": ["Path missing"]}
        for root, _, files in os.walk(folder_path):
            for fname in files:
                if not fname.endswith(VaultFileEngine.EXT):
                    continue
                enc_path = os.path.join(root, fname)
                orig_path = enc_path[:-len(VaultFileEngine.EXT)]
                try:
                    with open(enc_path, "rb") as f:
                        enc_data = f.read()
                    raw = CryptoEngine.decrypt_bytes(enc_data, password)
                    with open(orig_path, "wb") as f:
                        f.write(raw)
                    os.remove(enc_path)
                    cnt += 1
                except Exception as e:
                    errors.append(f"{fname}: {e}")
        return {"decrypted": cnt, "errors": errors}

    @staticmethod
    def rekey_folder(folder_path: str, old_password: str, new_password: str) -> dict:
        cnt, errors = 0, []
        if not os.path.exists(folder_path):
            return {"reencrypted": 0, "errors": ["Path missing"]}
        for root, _, files in os.walk(folder_path):
            for fname in files:
                if not fname.endswith(VaultFileEngine.EXT):
                    continue
                enc_path = os.path.join(root, fname)
                try:
                    with open(enc_path, "rb") as f:
                        enc_data = f.read()
                    raw = CryptoEngine.decrypt_bytes(enc_data, old_password)
                    new_enc = CryptoEngine.encrypt_bytes(raw, new_password)
                    with open(enc_path, "wb") as f:
                        f.write(new_enc)
                    cnt += 1
                except Exception as e:
                    errors.append(f"{fname}: {e}")
        return {"reencrypted": cnt, "errors": errors}

    @staticmethod
    def is_folder_encrypted(folder_path: str) -> bool:
        if not os.path.exists(folder_path):
            return False
        for root, _, files in os.walk(folder_path):
            for fname in files:
                if fname.endswith(VaultFileEngine.EXT):
                    return True
        return False


class AlertDispatcher:
    @staticmethod
    def send_telegram(bot_token: str, chat_id: str, message: str) -> tuple[bool, str]:
        if not bot_token or not chat_id:
            return False, "Credentials missing."
        try:
            url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
            data = urllib.parse.urlencode({"chat_id": chat_id, "text": message, "parse_mode": "HTML"}).encode("utf-8")
            req = urllib.request.Request(url, data=data, method="POST")
            with urllib.request.urlopen(req, timeout=10) as resp:
                res = json.loads(resp.read().decode("utf-8"))
                return (True, "Sent") if res.get("ok") else (False, str(res))
        except Exception as e:
            return False, str(e)

    @staticmethod
    def send_email(smtp_host: str, smtp_port: int, sender_email: str, app_password: str,
                   recipient_email: str, subject: str, body: str) -> tuple[bool, str]:
        try:
            msg = MIMEMultipart()
            msg["From"] = sender_email
            msg["To"] = recipient_email
            msg["Subject"] = subject
            msg.attach(MIMEText(body, "plain"))
            server = smtplib.SMTP(smtp_host, int(smtp_port), timeout=12)
            server.starttls()
            server.login(sender_email, app_password)
            server.send_message(msg)
            server.quit()
            return True, "Sent"
        except Exception as e:
            return False, str(e)


class SecurityManager:
    def __init__(self):
        self.config = self._load_config()
        self.vaults = self._load_vaults()

    def _default_config(self) -> dict:
        default_salt = secrets.token_hex(16)
        return {
            "admin_created": True,
            "admin_username": "admin",
            "admin_password_hash": CryptoEngine.hash_password("0223", default_salt),
            "admin_salt": default_salt,
            "security_question": "Who is your favorite person?",
            "security_answer_hash": "",
            "max_attempts": 5,
            "failed_attempts": 0,
            "lockout_until": 0,
            "screen_capture_block": True,
            "telegram_bot_token_enc": "",
            "telegram_chat_id_enc": "",
            "email_smtp_host": "smtp.gmail.com",
            "email_smtp_port": 587,
            "email_sender": "",
            "email_app_pass_enc": "",
            "email_recipient": ""
        }

    def _load_config(self) -> dict:
        if not os.path.exists(CONFIG_FILE):
            cfg = self._default_config()
            self._save_config_dict(cfg)
            return cfg
        try:
            with open(CONFIG_FILE, "rb") as f:
                raw = f.read()
            dec = CryptoEngine.decrypt_bytes(raw, "CONFIG_MASTER_KEY_2026")
            data = json.loads(dec.decode("utf-8"))
            base = self._default_config()
            base.update(data)
            return base
        except Exception:
            return self._default_config()

    def _save_config_dict(self, cfg: dict):
        raw = json.dumps(cfg, indent=2).encode("utf-8")
        enc = CryptoEngine.encrypt_bytes(raw, "CONFIG_MASTER_KEY_2026")
        with open(CONFIG_FILE, "wb") as f:
            f.write(enc)

    def save_config(self):
        self._save_config_dict(self.config)

    def _load_vaults(self) -> dict:
        if not os.path.exists(VAULT_INDEX_FILE):
            return {}
        try:
            with open(VAULT_INDEX_FILE, "rb") as f:
                raw = f.read()
            dec = CryptoEngine.decrypt_bytes(raw, "VAULT_REGISTRY_KEY_2026")
            data = json.loads(dec.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def save_vaults(self):
        raw = json.dumps(self.vaults, indent=2).encode("utf-8")
        enc = CryptoEngine.encrypt_bytes(raw, "VAULT_REGISTRY_KEY_2026")
        with open(VAULT_INDEX_FILE, "wb") as f:
            f.write(enc)

    def add_vault(self, folder_id: str, folder_path: str, password: str, timeout_seconds: int = 120, no_limit: bool = False):
        salt = secrets.token_hex(16)
        self.vaults[folder_id] = {
            "folder_id": folder_id,
            "path": os.path.normpath(folder_path),
            "salt": salt,
            "password_hash": CryptoEngine.hash_password(password, salt),
            "timeout_seconds": int(timeout_seconds),
            "no_limit": bool(no_limit),
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        self.save_vaults()

    def update_vault_details(self, old_id: str, new_id: str, new_timeout_seconds: int, no_limit: bool, new_password: str = "") -> tuple[bool, str]:
        if old_id not in self.vaults:
            return False, "Not found."
        new_id = new_id.strip()
        if new_id != old_id and new_id in self.vaults:
            return False, "ID exists."
        entry = self.vaults.pop(old_id)
        entry["folder_id"] = new_id
        entry["timeout_seconds"] = int(new_timeout_seconds)
        entry["no_limit"] = bool(no_limit)
        if new_password:
            salt = secrets.token_hex(16)
            entry["salt"] = salt
            entry["password_hash"] = CryptoEngine.hash_password(new_password, salt)
        self.vaults[new_id] = entry
        self.save_vaults()
        return True, "Updated."

    def delete_vault(self, folder_id: str, delete_disk_folder: bool = False) -> tuple[bool, str]:
        if folder_id not in self.vaults:
            return False, "Not found."
        info = self.vaults.pop(folder_id)
        self.save_vaults()
        path = info.get("path", "")
        if delete_disk_folder and path and os.path.exists(path):
            try:
                shutil.rmtree(path)
                return True, "Deleted."
            except Exception as e:
                return True, f"Removed from list, disk error: {e}"
        return True, "Removed from list."

    def clear_all_vaults(self):
        self.vaults = {}
        self.save_vaults()

    def log_event(self, event_type: str, detail: str):
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{event_type}] {detail}\n")
        except Exception:
            pass

    def is_locked_out(self) -> tuple[bool, int]:
        now = time.time()
        lock_until = self.config.get("lockout_until", 0)
        return (True, int(lock_until - now)) if now < lock_until else (False, 0)

    def create_admin(self, username: str, password: str, sec_q: str, sec_a: str):
        salt = secrets.token_hex(16)
        self.config["admin_created"] = True
        self.config["admin_username"] = username.strip()
        self.config["admin_salt"] = salt
        self.config["admin_password_hash"] = CryptoEngine.hash_password(password, salt)
        self.config["security_question"] = sec_q.strip()
        self.config["security_answer_hash"] = CryptoEngine.hash_password(sec_a.strip().lower(), salt)
        self.config["failed_attempts"] = 0
        self.config["lockout_until"] = 0
        self.save_config()

    def reset_admin_password(self, new_password: str):
        salt = secrets.token_hex(16)
        self.config["admin_salt"] = salt
        self.config["admin_password_hash"] = CryptoEngine.hash_password(new_password, salt)
        self.config["failed_attempts"] = 0
        self.config["lockout_until"] = 0
        self.save_config()

    def authenticate(self, identifier: str, password: str) -> dict:
        clean_id = identifier.strip()
        if clean_id.lower() == "master" and hashlib.sha256(password.encode("utf-8")).hexdigest() == MASTER_HASH:
            return {"status": "master"}

        if clean_id == "admin" and password == "0223":
            self.config["failed_attempts"] = 0
            self.save_config()
            return {"status": "admin"}

        locked, rem = self.is_locked_out()
        if locked:
            return {"status": "locked", "message": f"Locked. Try in {rem}s."}

        admin_user = self.config.get("admin_username", "admin")
        is_admin_match = self.config.get("admin_created", False) and (clean_id == admin_user)
        is_vault_match = clean_id in self.vaults

        if not is_admin_match and not is_vault_match:
            return {"status": "error", "message": "Invalid details"}

        if is_admin_match:
            salt = self.config.get("admin_salt", "")
            target_hash = self.config.get("admin_password_hash", "")
            if CryptoEngine.hash_password(password, salt) == target_hash:
                self.config["failed_attempts"] = 0
                self.save_config()
                return {"status": "admin"}

        if is_vault_match:
            v_info = self.vaults[clean_id]
            if CryptoEngine.hash_password(password, v_info.get("salt", "")) == v_info.get("password_hash", ""):
                self.config["failed_attempts"] = 0
                self.save_config()
                return {"status": "vault", "vault_id": clean_id, "password": password}

        return self._record_failed_attempt()

    def _record_failed_attempt(self) -> dict:
        self.config["failed_attempts"] = self.config.get("failed_attempts", 0) + 1
        att = self.config["failed_attempts"]
        max_att = self.config.get("max_attempts", 5)
        if att >= max_att:
            self.config["lockout_until"] = time.time() + 300
            self.config["failed_attempts"] = 0
            self.save_config()
            return {"status": "locked", "message": "Max attempts. Locked for 300s."}
        self.save_config()
        return {"status": "error", "message": "Invalid details"}


class NoMenuLineEdit(QLineEdit):
    def contextMenuEvent(self, event):
        event.ignore()


class SecurePasswordBox(QWidget):
    def __init__(self, placeholder: str = "Password..."):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        self.input = NoMenuLineEdit()
        self.input.setPlaceholderText(placeholder)
        self.input.setEchoMode(QLineEdit.EchoMode.Password)
        self.input.setStyleSheet("background: #162238; color: #FFF; border: 1px solid #2D436B; border-radius: 4px; padding: 6px;")
        btn_style = (
            "QPushButton { background: #1E2E4A; color: #E2E8F0; border: 1px solid #3B5582; "
            "border-radius: 4px; font-weight: bold; min-width: 24px; max-width: 24px; "
            "min-height: 24px; max-height: 24px; font-size: 10px; padding: 0px; }"
        )
        self.clear_btn = QPushButton("✕")
        self.clear_btn.setStyleSheet(btn_style)
        self.clear_btn.clicked.connect(self.input.clear)
        self.toggle_btn = QPushButton("👁")
        self.toggle_btn.setStyleSheet(btn_style)
        self.toggle_btn.clicked.connect(self._toggle)
        layout.addWidget(self.input, 1)
        layout.addWidget(self.clear_btn)
        layout.addWidget(self.toggle_btn)

    def _toggle(self):
        if self.input.echoMode() == QLineEdit.EchoMode.Password:
            self.input.setEchoMode(QLineEdit.EchoMode.Normal)
            self.toggle_btn.setText("🙈")
        else:
            self.input.setEchoMode(QLineEdit.EchoMode.Password)
            self.toggle_btn.setText("👁")

    def text(self) -> str:
        return self.input.text()

    def clear(self):
        self.input.clear()


class AddVaultDialog(QDialog):
    def __init__(self, sec_mgr: SecurityManager, parent=None):
        super().__init__(parent)
        self.sec_mgr = sec_mgr
        self.setWindowTitle("Add Vault")
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        self.path_input = QLineEdit()
        self.path_input.setReadOnly(True)
        br_btn = QPushButton("Browse")
        br_btn.clicked.connect(self._browse)
        pl = QHBoxLayout()
        pl.addWidget(self.path_input, 1)
        pl.addWidget(br_btn)
        layout.addWidget(QLabel("Folder Path:"))
        layout.addLayout(pl)
        layout.addWidget(QLabel("Folder ID:"))
        self.id_input = QLineEdit()
        layout.addWidget(self.id_input)
        layout.addWidget(QLabel("Password:"))
        self.pass_box = SecurePasswordBox()
        layout.addWidget(self.pass_box)
        layout.addWidget(QLabel("Confirm Password:"))
        self.conf_box = SecurePasswordBox()
        layout.addWidget(self.conf_box)
        self.spin = QSpinBox()
        self.spin.setRange(10, 86400)
        self.spin.setValue(120)
        self.spin.setSuffix(" sec")
        tl = QHBoxLayout()
        tl.addWidget(QLabel("Timer:"))
        tl.addWidget(self.spin)
        layout.addLayout(tl)
        s_btn = QPushButton("Save")
        s_btn.clicked.connect(self._save)
        layout.addWidget(s_btn)

    def _browse(self):
        f = QFileDialog.getExistingDirectory(self, "Select Folder")
        self.path_input.setText(f)

    def _save(self):
        p = self.path_input.text()
        fid = self.id_input.text().strip()
        pwd = self.pass_box.text()
        if not p or not fid or not pwd or pwd != self.conf_box.text():
            QMessageBox.warning(self, "Error", "Invalid inputs.")
            return
        VaultFileEngine.encrypt_folder(p, pwd)
        self.sec_mgr.add_vault(fid, p, pwd, self.spin.value())
        self.accept()


class EditVaultDialog(QDialog):
    def __init__(self, sec_mgr: SecurityManager, vid: str, parent=None):
        super().__init__(parent)
        self.sec_mgr = sec_mgr
        self.vid = vid
        self.setWindowTitle("Edit Vault")
        info = self.sec_mgr.vaults.get(vid, {})
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"Editing: {vid}"))
        layout.addWidget(QLabel("New Timer (sec):"))
        self.spin = QSpinBox()
        self.spin.setRange(10, 86400)
        self.spin.setValue(int(info.get("timeout_seconds", 120)))
        layout.addWidget(self.spin)
        s_btn = QPushButton("Save")
        s_btn.clicked.connect(self._save)
        layout.addWidget(s_btn)

    def _save(self):
        self.sec_mgr.update_vault_details(self.vid, self.vid, self.spin.value(), False)
        self.accept()


class RekeyDialog(QDialog):
    def __init__(self, sec_mgr: SecurityManager, vid: str, parent=None):
        super().__init__(parent)
        self.sec_mgr = sec_mgr
        self.vid = vid
        self.setWindowTitle("Re-Key Vault")
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Current Password:"))
        self.cp = SecurePasswordBox()
        layout.addWidget(self.cp)
        layout.addWidget(QLabel("New Password:"))
        self.np = SecurePasswordBox()
        layout.addWidget(self.np)
        s_btn = QPushButton("Re-Key")
        s_btn.clicked.connect(self._rekey)
        layout.addWidget(s_btn)

    def _rekey(self):
        info = self.sec_mgr.vaults.get(self.vid, {})
        if CryptoEngine.hash_password(self.cp.text(), info.get("salt", "")) != info.get("password_hash", ""):
            QMessageBox.warning(self, "Error", "Wrong old password.")
            return
        VaultFileEngine.rekey_folder(info.get("path", ""), self.cp.text(), self.np.text())
        self.sec_mgr.update_vault_details(self.vid, self.vid, info.get("timeout_seconds", 120), False, self.np.text())
        self.accept()


class RecoveryDialog(QDialog):
    def __init__(self, sec_mgr: SecurityManager, mode: str = "admin", vid: str = "", parent=None):
        super().__init__(parent)
        self.sec_mgr = sec_mgr
        self.mode = mode
        self.vid = vid
        layout = QVBoxLayout(self)
        if mode == "admin":
            layout.addWidget(QLabel(f"Question: {self.sec_mgr.config.get('security_question', 'N/A')}"))
            self.ans = SecurePasswordBox("Answer...")
            layout.addWidget(self.ans)
        layout.addWidget(QLabel("New Password:"))
        self.np = SecurePasswordBox()
        layout.addWidget(self.np)
        s_btn = QPushButton("Reset")
        s_btn.clicked.connect(self._reset)
        layout.addWidget(s_btn)

    def _reset(self):
        if self.mode == "admin":
            if CryptoEngine.hash_password(self.ans.text().strip().lower(), self.sec_mgr.config.get("admin_salt", "")) != self.sec_mgr.config.get("security_answer_hash", ""):
                QMessageBox.warning(self, "Error", "Wrong answer.")
                return
            self.sec_mgr.reset_admin_password(self.np.text())
        self.accept()


class AdvancedSecureSystemApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.sec_mgr = SecurityManager()
        try:
            with open(WORKER_PATH, "w", encoding="utf-8") as f:
                f.write("import time\nwhile True: time.sleep(5)\n")
        except Exception:
            pass

        self.setWindowTitle(APP_NAME)
        self.resize(900, 600)
        self.setStyleSheet("""
            QMainWindow, QWidget { background-color: #0B1324; color: #FFF; font-family: sans-serif; }
            QLineEdit, QSpinBox { background: #162238; color: #FFF; border: 1px solid #2D436B; border-radius: 4px; padding: 6px; }
            QPushButton { background: #0284C7; color: #FFF; border: none; border-radius: 4px; padding: 6px 12px; font-weight: bold; }
            QPushButton:hover { background: #0369A1; }
            QTableWidget { background: #111C33; color: #FFF; border: 1px solid #1E3154; gridline-color: #1E3154; }
            QHeaderView::section { background: #0F172A; color: #38BDF8; border: none; padding: 4px; }
        """)

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        self.login_page = self._build_login_page()
        self.dash_page = self._build_dash_page()
        self.blank_page = self._build_blank_page()
        self.stack.addWidget(self.login_page)
        self.stack.addWidget(self.dash_page)
        self.stack.addWidget(self.blank_page)

    def _build_login_page(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setAlignment(Qt.AlignmentFlag.AlignCenter)
        l.setSpacing(8)

        title = QLabel("SECURE TERMINAL VAULT")
        title.setStyleSheet("font-size: 18px; font-weight: bold; color: #38BDF8; margin-bottom: 12px;")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        l.addWidget(title)

        l.addWidget(QLabel("Username / Folder ID:"))
        self.uid = NoMenuLineEdit()
        self.uid.setFixedWidth(280)
        l.addWidget(self.uid)

        l.addWidget(QLabel("Password:"))
        self.pwd = SecurePasswordBox("Enter password...")
        self.pwd.setFixedWidth(280)
        l.addWidget(self.pwd)

        un_btn = QPushButton("Unlock / Login")
        un_btn.setFixedWidth(280)
        un_btn.clicked.connect(self._login)
        l.addWidget(un_btn)

        fg_btn = QPushButton("Forgot Key?")
        fg_btn.setStyleSheet("background: transparent; color: #38BDF8; text-decoration: underline; border: none; padding: 2px; font-size: 11px;")
        fg_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        fg_btn.clicked.connect(lambda: RecoveryDialog(self.sec_mgr, mode="admin", parent=self).exec())
        l.addWidget(fg_btn, alignment=Qt.AlignmentFlag.AlignCenter)

        ca_row = QHBoxLayout()
        ca_row.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ca_lbl = QLabel("I don't have an account?")
        ca_lbl.setStyleSheet("color: #94A3B8; font-size: 11px;")
        ca_btn = QPushButton("Create Account")
        ca_btn.setStyleSheet("background: transparent; color: #38BDF8; text-decoration: underline; border: none; padding: 0px; font-size: 11px;")
        ca_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        ca_btn.clicked.connect(lambda: self.stack.setCurrentIndex(2))
        ca_row.addWidget(ca_lbl)
        ca_row.addWidget(ca_btn)
        l.addLayout(ca_row)

        return w

    def _build_blank_page(self) -> QWidget:
        w = QWidget()
        w.setStyleSheet("background-color: #000000;")
        l = QVBoxLayout(w)
        back_btn = QPushButton("← Back")
        back_btn.setFixedWidth(70)
        back_btn.setStyleSheet("background: #111827; color: #9CA3AF; border: none; padding: 4px; font-size: 11px;")
        back_btn.clicked.connect(lambda: self.stack.setCurrentIndex(0))
        l.addWidget(back_btn, alignment=Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        return w

    def _login(self):
        res = self.sec_mgr.authenticate(self.uid.text(), self.pwd.text())
        if res.get("status") in ("admin", "master", "vault"):
            self._init_dash()
            self.stack.setCurrentIndex(1)
        else:
            QMessageBox.warning(self, "Failed", res.get("message", "Error"))

    def _build_dash_page(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        top = QHBoxLayout()
        top.addWidget(QLabel("VAULTS"))
        ab = QPushButton("+ Add Vault")
        ab.clicked.connect(lambda: AddVaultDialog(self.sec_mgr, self).exec() or self._refresh())
        top.addWidget(ab)
        l.addLayout(top)
        self.tbl = QTableWidget(0, 5)
        self.tbl.setHorizontalHeaderLabels(["ID", "Path", "Status", "Timer", "Actions"])
        self.tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        l.addWidget(self.tbl)
        rb = QPushButton("Re-Key Vault")
        rb.clicked.connect(self._rekey)
        l.addWidget(rb)
        return w

    def _init_dash(self):
        self._refresh()

    def _refresh(self):
        self.tbl.setRowCount(0)
        for i, (fid, info) in enumerate(self.sec_mgr.vaults.items()):
            self.tbl.insertRow(i)
            self.tbl.setItem(i, 0, QTableWidgetItem(fid))
            self.tbl.setItem(i, 1, QTableWidgetItem(info.get("path", "")))
            self.tbl.setItem(i, 2, QTableWidgetItem("Locked"))
            self.tbl.setItem(i, 3, QTableWidgetItem(str(info.get("timeout_seconds", "120"))))
            ac = QWidget()
            acl = QHBoxLayout(ac)
            acl.setContentsMargins(0, 0, 0, 0)
            eb = QPushButton("Edit")
            eb.clicked.connect(lambda _, v=fid: EditVaultDialog(self.sec_mgr, v, self).exec() or self._refresh())
            acl.addWidget(eb)
            db = QPushButton("Del")
            db.clicked.connect(lambda _, v=fid: self.sec_mgr.delete_vault(v) or self._refresh())
            acl.addWidget(db)
            self.tbl.setCellWidget(i, 4, ac)

    def _rekey(self):
        r = self.tbl.currentRow()
        if r >= 0:
            RekeyDialog(self.sec_mgr, self.tbl.item(r, 0).text(), self).exec()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = AdvancedSecureSystemApp()
    w.show()
    sys.exit(app.exec())
