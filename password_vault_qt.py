from __future__ import annotations

import base64
from email.utils import parsedate_to_datetime
import json
import os
import secrets
import shutil
import string
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError as exc:
    raise SystemExit(
        "Missing dependency: cryptography\n"
        "Install it with: pip install -r requirements.txt"
    ) from exc

try:
    from PyQt6.QtCore import QPoint, QTimer, Qt, QUrl
    from PyQt6.QtGui import QColor, QDesktopServices, QFont, QGuiApplication, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
    from PyQt6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QDialog,
        QFileDialog,
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMessageBox,
        QPushButton,
        QSlider,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )
except ImportError as exc:
    raise SystemExit(
        "Missing dependency: PyQt6\n"
        "Install it with: pip install -r requirements.txt"
    ) from exc


APP_NAME = "喵酱密码箱"
APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
DATA_DIR = APP_DIR / "password_vault_data"
VAULT_PATH = DATA_DIR / "vault.json"
SECURITY_STATE_PATH = DATA_DIR / "security_state.json"
USERS_DIR = DATA_DIR / "users"
USER_PROFILES_PATH = DATA_DIR / "user_profiles.json"
ASSET_DIR = RESOURCE_DIR / "assets"
ICON_PATH = ASSET_DIR / "miao_chan_icon.png"
ICON_ICO_PATH = ASSET_DIR / "miao_chan_icon.ico"
CHECKMARK_PATH = ASSET_DIR / "checkmark.png"
COMBO_ARROW_PATH = ASSET_DIR / "combo_arrow.png"
PBKDF2_ITERATIONS = 600_000
MAX_FAILED_ATTEMPTS = 10
LOCK_DURATION_STEPS_MINUTES = (5, 15, 30, 60)
AVATAR_OPTIONS = ("喵", "🐱", "🔐", "⭐", "🌙", "🍀", "🏠", "💼")
NETWORK_TIME_URLS = (
    "https://www.microsoft.com",
    "https://www.baidu.com",
    "https://www.cloudflare.com",
)


def now_iso() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


def utc_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_utc_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


class NetworkTimeError(RuntimeError):
    pass


def fetch_network_time(timeout: float = 3.0) -> datetime:
    last_error: Exception | None = None
    for url in NETWORK_TIME_URLS:
        try:
            request = Request(url, method="HEAD", headers={"User-Agent": "MiaoPasswordVault/1.0"})
            with urlopen(request, timeout=timeout) as response:
                date_header = response.headers.get("Date")
            if not date_header:
                continue
            return parsedate_to_datetime(date_header).astimezone(timezone.utc)
        except Exception as exc:
            last_error = exc
    raise NetworkTimeError("无法联网校验时间，程序将退出。") from last_error


def format_remaining_time(seconds: int) -> str:
    seconds = max(0, seconds)
    minutes, rest = divmod(seconds, 60)
    if minutes <= 0:
        return f"{rest} 秒"
    return f"{minutes} 分 {rest:02d} 秒"


def safe_user_slug(username: str) -> str:
    cleaned = "".join(ch for ch in username.strip().lower() if ch.isalnum() or ch in ("-", "_"))
    return cleaned or "default"


def display_username(username: str) -> str:
    return username.strip() or "default"


def default_marker(username: str) -> str:
    name = display_username(username)
    return "喵" if name == "default" else name[:1].upper()


def normalize_marker(marker: str, username: str) -> str:
    cleaned = marker.strip()
    return (cleaned[:2] if cleaned else default_marker(username))


def paths_for_user(username: str) -> tuple[Path, Path]:
    slug = safe_user_slug(username)
    if slug == "default" and (VAULT_PATH.exists() or SECURITY_STATE_PATH.exists()):
        return VAULT_PATH, SECURITY_STATE_PATH
    user_dir = USERS_DIR / slug
    return user_dir / "vault.json", user_dir / "security_state.json"


def load_user_profiles() -> list[dict[str, str]]:
    profiles: dict[str, dict[str, str]] = {
        "default": {"username": "default", "marker": "喵"}
    }
    if USER_PROFILES_PATH.exists():
        try:
            with USER_PROFILES_PATH.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            for item in data.get("users", []):
                username = display_username(str(item.get("username", "")))
                profiles[safe_user_slug(username)] = {
                    "username": username,
                    "marker": normalize_marker(str(item.get("marker", "")), username),
                }
        except Exception:
            pass
    if USERS_DIR.exists():
        for path in USERS_DIR.iterdir():
            if path.is_dir():
                username = path.name
                profiles.setdefault(
                    safe_user_slug(username),
                    {"username": username, "marker": default_marker(username)},
                )
    return sorted(profiles.values(), key=lambda item: (item["username"] != "default", item["username"].lower()))


def save_user_profiles(profiles: list[dict[str, str]]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    normalized: dict[str, dict[str, str]] = {}
    for profile in profiles:
        username = display_username(profile.get("username", ""))
        normalized[safe_user_slug(username)] = {
            "username": username,
            "marker": normalize_marker(profile.get("marker", ""), username),
        }
    with USER_PROFILES_PATH.open("w", encoding="utf-8") as handle:
        json.dump({"users": list(normalized.values())}, handle, ensure_ascii=False, indent=2)


def get_user_profile(username: str) -> dict[str, str]:
    slug = safe_user_slug(username)
    for profile in load_user_profiles():
        if safe_user_slug(profile["username"]) == slug:
            return profile
    return {"username": display_username(username), "marker": default_marker(username)}


def upsert_user_profile(username: str, marker: str | None = None) -> dict[str, str]:
    username = display_username(username)
    slug = safe_user_slug(username)
    profiles = load_user_profiles()
    found = False
    for index, profile in enumerate(profiles):
        if safe_user_slug(profile["username"]) == slug:
            current_marker = profile.get("marker", default_marker(username))
            updated = {
                "username": username,
                "marker": normalize_marker(marker if marker is not None else current_marker, username),
            }
            profiles[index] = updated
            found = True
            break
    if not found:
        updated = {"username": username, "marker": normalize_marker(marker or default_marker(username), username)}
        profiles.append(updated)
    save_user_profiles(profiles)
    return updated


def import_vault_file_for_user(selected_path: Path, password: str, username: str) -> tuple[VaultStore, SecurityGuard]:
    imported_store = VaultStore(selected_path)
    imported_store.unlock(password)
    vault_path, security_path = paths_for_user(username)
    if vault_path.exists() and selected_path.resolve() != vault_path.resolve():
        backup_path = vault_path.with_name(f"vault.backup.{datetime.now().strftime('%Y%m%d%H%M%S')}.json")
        shutil.copy2(vault_path, backup_path)
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    if selected_path.resolve() != vault_path.resolve():
        shutil.copy2(selected_path, vault_path)
    store = VaultStore(vault_path)
    store.unlock(password)
    security = SecurityGuard(security_path)
    security.clear()
    return store, security


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def password_strength(password: str) -> tuple[int, str]:
    if not password:
        return 0, "空"
    score = min(len(password) * 4, 40)
    score += 15 if any(c.islower() for c in password) else 0
    score += 15 if any(c.isupper() for c in password) else 0
    score += 15 if any(c.isdigit() for c in password) else 0
    score += 15 if any(c in string.punctuation for c in password) else 0
    score = min(score, 100)
    if score >= 80:
        return score, "强"
    if score >= 55:
        return score, "中"
    return score, "弱"


def generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in value)
            and any(c.isupper() for c in value)
            and any(c.isdigit() for c in value)
            and any(c in string.punctuation for c in value)
        ):
            return value


def named_label(text: str, object_name: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName(object_name)
    return label


def form_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("FormLabel")
    label.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight)
    return label


def icon_label(size: int) -> QLabel:
    label = QLabel()
    label.setObjectName("LogoMark")
    label.setFixedSize(size, size)
    if ICON_PATH.exists():
        label.setPixmap(QIcon(str(ICON_PATH)).pixmap(size - 8, size - 8))
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    else:
        label.setText("M")
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return label


def avatar_label(marker: str, size: int = 52) -> QLabel:
    label = QLabel(normalize_marker(marker, "default"))
    label.setObjectName("UserAvatar")
    label.setFixedSize(size, size)
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return label


def avatar_icon(marker: str, size: int = 28) -> QIcon:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#f4b7ce"))
    painter.drawEllipse(1, 1, size - 2, size - 2)
    painter.setPen(QColor("#ffffff"))
    font = QFont("Microsoft YaHei UI", max(9, size // 2))
    font.setWeight(QFont.Weight.Black)
    painter.setFont(font)
    painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, normalize_marker(marker, "default"))
    painter.end()
    return QIcon(pixmap)


def apply_windows_app_id() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Miao.PasswordVault.Local")
    except Exception:
        pass


@dataclass
class PasswordRecord:
    title: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    record_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PasswordRecord":
        return cls(
            record_id=data.get("record_id") or str(uuid.uuid4()),
            title=data.get("title", ""),
            username=data.get("username", ""),
            password=data.get("password", ""),
            url=data.get("url", ""),
            notes=data.get("notes", ""),
            created_at=data.get("created_at") or now_iso(),
            updated_at=data.get("updated_at") or now_iso(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class VaultStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.key: bytes | None = None
        self.records: list[PasswordRecord] = []
        self.meta: dict[str, Any] = {}

    @property
    def exists(self) -> bool:
        return self.path.exists()

    def create(self, password: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        salt = os.urandom(16)
        self.key = derive_key(password, salt, PBKDF2_ITERATIONS)
        self.records = []
        self.meta = {
            "version": 1,
            "kdf": "PBKDF2HMAC-SHA256",
            "iterations": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(salt).decode("ascii"),
        }
        self.save()

    def unlock(self, password: str) -> None:
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        salt = base64.b64decode(data["salt"])
        iterations = int(data.get("iterations", PBKDF2_ITERATIONS))
        key = derive_key(password, salt, iterations)
        try:
            raw = Fernet(key).decrypt(data["payload"].encode("ascii"))
        except InvalidToken as exc:
            raise ValueError("主密码不正确，或保险箱文件已损坏。") from exc
        payload = json.loads(raw.decode("utf-8"))
        self.key = key
        self.meta = {
            "version": data.get("version", 1),
            "kdf": data.get("kdf", "PBKDF2HMAC-SHA256"),
            "iterations": iterations,
            "salt": data["salt"],
        }
        self.records = [PasswordRecord.from_dict(item) for item in payload.get("records", [])]

    def change_master_password(self, old_password: str, new_password: str) -> None:
        self.unlock(old_password)
        salt = os.urandom(16)
        self.key = derive_key(new_password, salt, PBKDF2_ITERATIONS)
        self.meta = {
            "version": 1,
            "kdf": "PBKDF2HMAC-SHA256",
            "iterations": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(salt).decode("ascii"),
        }
        self.save()

    def save(self) -> None:
        if self.key is None:
            raise RuntimeError("Vault is locked.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "records": [record.to_dict() for record in self.records],
            "saved_at": now_iso(),
        }
        encrypted = Fernet(self.key).encrypt(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        data = dict(self.meta)
        data["payload"] = encrypted.decode("ascii")
        temp_path = self.path.with_suffix(".tmp")
        with temp_path.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        temp_path.replace(self.path)


class SecurityGuard:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.failed_attempts = 0
        self.lock_level = 0
        self.locked_until: datetime | None = None
        self.last_network_time: datetime | None = None
        self.last_monotonic = time.monotonic()
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            self.failed_attempts = int(data.get("failed_attempts", 0))
            self.lock_level = int(data.get("lock_level", 0))
            locked_until = data.get("locked_until")
            self.locked_until = parse_utc_iso(locked_until) if locked_until else None
        except Exception:
            self.failed_attempts = 0
            self.lock_level = 0
            self.locked_until = None

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "failed_attempts": self.failed_attempts,
            "lock_level": self.lock_level,
            "locked_until": utc_iso(self.locked_until) if self.locked_until else "",
        }
        temp_path = self.path.with_suffix(".tmp")
        with temp_path.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        temp_path.replace(self.path)

    def network_now(self) -> datetime:
        self.last_network_time = fetch_network_time()
        self.last_monotonic = time.monotonic()
        return self.last_network_time

    def estimated_now(self) -> datetime:
        if self.last_network_time is None:
            return self.network_now()
        elapsed = time.monotonic() - self.last_monotonic
        return self.last_network_time + timedelta(seconds=elapsed)

    def current_lock_duration_minutes(self) -> int:
        index = min(self.lock_level, len(LOCK_DURATION_STEPS_MINUTES) - 1)
        return LOCK_DURATION_STEPS_MINUTES[index]

    def lock_status(self) -> tuple[bool, int]:
        now = self.network_now()
        return self.lock_status_at(now)

    def lock_status_at(self, now: datetime | None = None) -> tuple[bool, int]:
        now = now or self.estimated_now()
        if self.locked_until and now < self.locked_until:
            return True, int((self.locked_until - now).total_seconds())
        if self.locked_until and now >= self.locked_until:
            self.failed_attempts = 0
            self.locked_until = None
            self.save()
        return False, 0

    def remaining_attempts(self) -> int:
        return max(0, MAX_FAILED_ATTEMPTS - self.failed_attempts)

    def record_failure(self) -> tuple[bool, int]:
        now = self.network_now()
        self.failed_attempts += 1
        if self.failed_attempts >= MAX_FAILED_ATTEMPTS:
            duration = self.current_lock_duration_minutes()
            self.locked_until = now + timedelta(minutes=duration)
            self.lock_level += 1
            self.save()
            return True, int((self.locked_until - now).total_seconds())
        self.save()
        return False, self.remaining_attempts()

    def clear(self) -> None:
        self.failed_attempts = 0
        self.lock_level = 0
        self.locked_until = None
        self.save()


class GlassFrame(QFrame):
    pass


class AnimeWindow(QWidget):
    def setup_window_chrome(self) -> None:
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._drag_pos: QPoint | None = None
        icon_file = ICON_ICO_PATH if ICON_ICO_PATH.exists() else ICON_PATH
        if icon_file.exists():
            self.setWindowIcon(QIcon(str(icon_file)))

    def make_window_controls(self, leading_widgets: list[QWidget] | None = None) -> QHBoxLayout:
        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addStretch(1)
        for widget in leading_widgets or []:
            controls.addWidget(widget)
        minimize_button = QPushButton("–")
        minimize_button.setObjectName("WindowButton")
        minimize_button.setFixedSize(34, 30)
        minimize_button.clicked.connect(self.showMinimized)
        close_button = QPushButton("×")
        close_button.setObjectName("CloseButton")
        close_button.setFixedSize(34, 30)
        close_button.clicked.connect(self.close)
        controls.addWidget(minimize_button)
        controls.addWidget(close_button)
        return controls

    def mousePressEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: Any) -> None:
        if self._drag_pos is not None and event.buttons() & Qt.MouseButton.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: Any) -> None:
        self._drag_pos = None
        super().mouseReleaseEvent(event)

    def paintEvent(self, event: Any) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect()
        sky = QLinearGradient(0, 0, rect.width(), rect.height())
        sky.setColorAt(0.0, QColor("#fff7fc"))
        sky.setColorAt(0.42, QColor("#eaf6ff"))
        sky.setColorAt(1.0, QColor("#ffe7f0"))
        painter.fillRect(rect, sky)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(255, 196, 216, 135))
        painter.drawEllipse(rect.width() - 250, 64, 130, 130)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(144, 188, 223, 60))
        for index in range(7):
            x = 70 + index * 150
            y = rect.height() - 155 - (index % 3) * 18
            painter.drawRoundedRect(x, y, 118, 58, 20, 20)

        desk = QLinearGradient(0, rect.height() - 180, 0, rect.height())
        desk.setColorAt(0.0, QColor("#ffd5e3"))
        desk.setColorAt(1.0, QColor("#ffc4d8"))
        painter.fillRect(0, rect.height() - 150, rect.width(), 150, desk)

        painter.setBrush(QColor(255, 255, 255, 112))
        painter.drawEllipse(44, rect.height() - 118, 94, 32)
        painter.drawRoundedRect(rect.width() - 220, rect.height() - 122, 130, 42, 18, 18)


class UnlockWindow(AnimeWindow):
    def __init__(self, store: VaultStore | None = None, security: SecurityGuard | None = None, username: str = "default") -> None:
        super().__init__()
        self.setup_window_chrome()
        self.username = display_username(username)
        self.profile = get_user_profile(self.username)
        if safe_user_slug(self.username) not in {safe_user_slug(profile["username"]) for profile in load_user_profiles()}:
            self.profile = upsert_user_profile(self.username, self.profile["marker"])
        self.store = store or VaultStore(paths_for_user(self.username)[0])
        self.security = security or SecurityGuard(paths_for_user(self.username)[1])
        self.locked_seconds_remaining = 0
        self.setWindowTitle(APP_NAME)
        self.setFixedSize(780, 780)
        self.setObjectName("Root")
        self._build_ui()
        self.countdown_timer = QTimer(self)
        self.countdown_timer.timeout.connect(self.update_lock_countdown)
        self.refresh_lock_state()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(58, 26, 58, 56)
        layout.setSpacing(12)
        self.match_file_button = QPushButton("匹配文件")
        self.match_file_button.setObjectName("MatchFileButton")
        self.match_file_button.setToolTip("匹配密码箱文件")
        self.match_file_button.setFixedSize(92, 32)
        self.match_file_button.clicked.connect(self.match_vault_file)
        layout.addLayout(self.make_window_controls([self.match_file_button]))

        brand = QHBoxLayout()
        brand.setSpacing(14)
        brand.addWidget(icon_label(64))
        brand_text = QVBoxLayout()
        brand_text.setSpacing(4)
        badge = QLabel("LOCAL  ENCRYPTED  VAULT")
        badge.setObjectName("Badge")
        title = QLabel(APP_NAME)
        title.setObjectName("HeroTitle")
        subtitle = QLabel("密码本地加密保存。")
        subtitle.setObjectName("HeroSubtitle")
        subtitle.setWordWrap(True)
        brand_text.addWidget(badge)
        brand_text.addWidget(title)
        brand_text.addWidget(subtitle)
        brand.addLayout(brand_text, 1)

        panel = GlassFrame()
        panel.setObjectName("LoginPanel")
        panel.setFixedWidth(648)
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(40, 36, 40, 36)
        panel_layout.setSpacing(18)

        form_grid = QGridLayout()
        form_grid.setHorizontalSpacing(16)
        form_grid.setVerticalSpacing(18)
        form_grid.setColumnMinimumWidth(0, 76)
        form_grid.setColumnStretch(1, 1)

        self.user_combo = QComboBox()
        self.user_combo.setObjectName("UserCombo")
        self.user_combo.setMinimumWidth(280)
        self.user_combo.currentIndexChanged.connect(self.on_user_selected)
        create_user_button = QPushButton("创建用户")
        create_user_button.setMinimumWidth(128)
        create_user_button.clicked.connect(self.create_user)
        user_label = form_label("用户")
        user_label.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        form_grid.addWidget(user_label, 0, 0)
        form_grid.addWidget(self.user_combo, 0, 1, 1, 2)
        self.reload_user_combo(self.username)

        self.password_edit = QLineEdit()
        self.password_edit.setPlaceholderText("主密码")
        self.password_edit.setMinimumWidth(280)
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.returnPressed.connect(self.try_unlock)
        password_label = form_label("主密码")
        password_label.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        form_grid.addWidget(password_label, 1, 0)
        form_grid.addWidget(self.password_edit, 1, 1, 1, 2)

        self.confirm_edit = QLineEdit()
        self.confirm_edit.setPlaceholderText("再次输入主密码")
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_edit.returnPressed.connect(self.try_unlock)
        self.confirm_edit.setVisible(not self.store.exists)
        self.confirm_label = form_label("确认")
        self.confirm_label.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        form_grid.addWidget(self.confirm_label, 2, 0)
        form_grid.addWidget(self.confirm_edit, 2, 1, 1, 2)
        panel_layout.addLayout(form_grid)

        self.hint = QLabel()
        self.hint.setObjectName("Hint")
        self.hint.setWordWrap(True)
        self.hint.setText(
            "第一次打开会创建保险箱。请记住主密码，忘记后无法恢复。"
            if not self.store.exists
            else "输入主密码后进入密码箱。"
        )
        panel_layout.addWidget(self.hint)

        action_row = QHBoxLayout()
        action_row.setSpacing(18)
        action_row.addWidget(create_user_button)
        self.unlock_button = QPushButton("进入保险箱")
        self.unlock_button.setObjectName("PrimaryButton")
        self.unlock_button.setMinimumWidth(276)
        self.unlock_button.clicked.connect(self.try_unlock)
        action_row.addWidget(self.unlock_button)
        panel_layout.addLayout(action_row)

        layout.addSpacing(44)
        layout.addLayout(brand)
        layout.addSpacing(26)
        layout.addWidget(panel, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(1)
        self.update_mode_text()

    def update_mode_text(self) -> None:
        self.confirm_edit.setVisible(not self.store.exists)
        self.confirm_label.setVisible(not self.store.exists)

    def reload_user_combo(self, selected_username: str) -> None:
        self.user_combo.blockSignals(True)
        self.user_combo.clear()
        selected_index = 0
        for index, profile in enumerate(load_user_profiles()):
            self.user_combo.addItem(avatar_icon(profile["marker"]), profile["username"], profile["username"])
            if safe_user_slug(profile["username"]) == safe_user_slug(selected_username):
                selected_index = index
        self.user_combo.setCurrentIndex(selected_index)
        self.user_combo.blockSignals(False)

    def on_user_selected(self, *_args: Any) -> None:
        username = display_username(str(self.user_combo.currentData() or "default"))
        if username == self.username:
            return
        self.username = username
        self.profile = get_user_profile(username)
        vault_path, security_path = paths_for_user(username)
        self.store = VaultStore(vault_path)
        self.security = SecurityGuard(security_path)
        self.password_edit.clear()
        self.confirm_edit.clear()
        self.hint.setText(
            "第一次打开会创建这个用户的密码箱。请记住主密码，忘记后无法恢复。"
            if not self.store.exists
            else "输入主密码后进入这个用户的密码箱。"
        )
        self.hint.setProperty("error", False)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)
        self.update_mode_text()
        self.refresh_lock_state()

    def create_user(self) -> None:
        dialog = CreateUserDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        username, password = dialog.values()
        self.profile = upsert_user_profile(username, default_marker(username))
        vault_path, security_path = paths_for_user(username)
        store = VaultStore(vault_path)
        store.create(password)
        SecurityGuard(security_path).clear()
        self.reload_user_combo(username)
        self.on_user_selected()
        self.hint.setText("用户已创建，请输入主密码进入密码箱。")
        self.hint.setProperty("error", False)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)

    def match_vault_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "选择密码箱文件",
            str(DATA_DIR),
            "Vault Files (vault.json *.json);;JSON Files (*.json);;All Files (*)",
        )
        if not file_path:
            return
        selected_path = Path(file_path)
        def verifier(password: str) -> tuple[VaultStore, SecurityGuard]:
            return import_vault_file_for_user(selected_path, password, self.username)

        password_dialog = PasswordPromptDialog(
            "验证密码箱文件",
            "请输入所选文件的主密码。验证通过后会匹配到当前用户。",
            verifier,
            self,
        )
        if password_dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self.store, self.security = password_dialog.result
        self.password_edit.clear()
        self.confirm_edit.clear()
        self.update_mode_text()
        self.refresh_lock_state()
        self.hint.setText("密码箱文件已匹配到当前用户，请输入主密码进入。")
        self.hint.setProperty("error", False)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)

    def refresh_lock_state(self) -> bool:
        try:
            locked, seconds = self.security.lock_status()
        except NetworkTimeError as exc:
            self.warn(str(exc))
            self.unlock_button.setEnabled(False)
            self.password_edit.setEnabled(False)
            self.confirm_edit.setEnabled(False)
            QTimer.singleShot(1200, QApplication.instance().quit)
            return True
        if locked:
            self.locked_seconds_remaining = seconds
            self.warn(f"主密码连续输错过多，已锁定，还剩 {format_remaining_time(seconds)}。")
            self.unlock_button.setEnabled(False)
            self.password_edit.setEnabled(False)
            self.confirm_edit.setEnabled(False)
            self.user_combo.setEnabled(True)
            self.countdown_timer.start(1000)
            return True
        self.countdown_timer.stop()
        self.locked_seconds_remaining = 0
        self.unlock_button.setEnabled(True)
        self.password_edit.setEnabled(True)
        self.confirm_edit.setEnabled(not self.store.exists)
        self.user_combo.setEnabled(True)
        self.update_mode_text()
        return False

    def update_lock_countdown(self) -> None:
        locked, seconds = self.security.lock_status_at()
        if not locked:
            self.countdown_timer.stop()
            self.refresh_lock_state()
            self.warn("锁定已解除，请重新输入主密码。")
            return
        self.locked_seconds_remaining = seconds
        self.warn(f"主密码连续输错过多，已锁定，还剩 {format_remaining_time(seconds)}。")

    def register_failed_attempt(self) -> None:
        try:
            locked, value = self.security.record_failure()
        except NetworkTimeError as exc:
            self.warn(str(exc))
            QTimer.singleShot(1200, QApplication.instance().quit)
            return
        if locked:
            duration = min((value + 59) // 60, LOCK_DURATION_STEPS_MINUTES[-1])
            self.locked_seconds_remaining = value
            self.warn(f"主密码连续输错 {MAX_FAILED_ATTEMPTS} 次，已锁定 {duration} 分钟。")
            self.unlock_button.setEnabled(False)
            self.password_edit.setEnabled(False)
            self.confirm_edit.setEnabled(False)
            self.countdown_timer.start(1000)
        elif value <= 5:
            self.warn(f"主密码不正确，还剩 {value} 次尝试。")

    def try_unlock(self) -> None:
        if self.refresh_lock_state():
            return
        password = self.password_edit.text()
        if len(password) < 8:
            self.warn("主密码至少 8 位。")
            return

        try:
            if self.store.exists:
                self.store.unlock(password)
            else:
                if password != self.confirm_edit.text():
                    self.warn("两次输入的主密码不一致。")
                    return
                self.store.create(password)
        except Exception as exc:
            if self.store.exists:
                self.register_failed_attempt()
                if self.security.remaining_attempts() <= 5:
                    return
            self.warn(str(exc))
            return

        self.security.clear()
        self.main_window = VaultWindow(self.store, self.security, self.username)
        self.main_window.show()
        self.close()

    def warn(self, message: str) -> None:
        self.hint.setText(message)
        self.hint.setProperty("error", True)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)


class RecordDialog(QDialog):
    def __init__(self, record: PasswordRecord | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setWindowTitle("编辑记录" if record else "新建记录")
        icon_file = ICON_ICO_PATH if ICON_ICO_PATH.exists() else ICON_PATH
        if icon_file.exists():
            self.setWindowIcon(QIcon(str(icon_file)))
        self.setMinimumSize(540, 620)
        self.record = record
        self._build_ui()
        if record:
            self.title_edit.setText(record.title)
            self.username_edit.setText(record.username)
            self.password_edit.setText(record.password)
            self.url_edit.setText(record.url)
            self.notes_edit.setPlainText(record.notes)
        self.refresh_strength()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        layout.addWidget(named_label("记录信息", "SectionTitle"))

        self.title_edit = QLineEdit()
        self.title_edit.setPlaceholderText("标题，例如 GitHub / 银行 / 路由器")
        self.username_edit = QLineEdit()
        self.username_edit.setPlaceholderText("账号 / 邮箱 / 用户名")
        self.password_edit = QLineEdit()
        self.password_edit.setPlaceholderText("密码")
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.textChanged.connect(self.refresh_strength)
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("网址或备注链接")
        self.notes_edit = QTextEdit()
        self.notes_edit.setPlaceholderText("备注，例如二次验证、恢复码存放位置等")

        show_password = QCheckBox("显示密码")
        show_password.toggled.connect(
            lambda checked: self.password_edit.setEchoMode(
                QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
            )
        )

        password_row = QHBoxLayout()
        password_row.addWidget(self.password_edit, 1)
        generate_button = QPushButton("生成")
        generate_button.clicked.connect(self.fill_generated_password)
        password_row.addWidget(generate_button)

        self.length_slider = QSlider(Qt.Orientation.Horizontal)
        self.length_slider.setRange(12, 18)
        self.length_slider.setValue(18)
        self.length_label = QLabel("18 位")
        self.length_slider.valueChanged.connect(lambda value: self.length_label.setText(f"{value} 位"))
        length_row = QHBoxLayout()
        length_row.addWidget(QLabel("生成长度"))
        length_row.addWidget(self.length_slider, 1)
        length_row.addWidget(self.length_label)

        self.strength_label = QLabel()
        self.strength_label.setObjectName("Hint")

        layout.addWidget(self.title_edit)
        layout.addWidget(self.username_edit)
        layout.addLayout(password_row)
        layout.addWidget(show_password)
        layout.addLayout(length_row)
        layout.addWidget(self.strength_label)
        layout.addWidget(self.url_edit)
        layout.addWidget(self.notes_edit, 1)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("取消")
        cancel_button.clicked.connect(self.reject)
        save_button = QPushButton("保存")
        save_button.setObjectName("PrimaryButton")
        save_button.clicked.connect(self.accept_if_valid)
        buttons.addWidget(cancel_button)
        buttons.addWidget(save_button)
        layout.addLayout(buttons)

    def refresh_strength(self) -> None:
        score, label = password_strength(self.password_edit.text())
        self.strength_label.setText(f"密码强度：{label}  {score}/100")

    def fill_generated_password(self) -> None:
        self.password_edit.setText(generate_password(self.length_slider.value()))
        self.password_edit.selectAll()

    def accept_if_valid(self) -> None:
        if not self.title_edit.text().strip():
            QMessageBox.warning(self, "需要标题", "请填写标题。")
            return
        if not self.password_edit.text():
            QMessageBox.warning(self, "需要密码", "请填写密码或点击生成。")
            return
        self.accept()

    def to_record(self) -> PasswordRecord:
        record = self.record or PasswordRecord(title="")
        record.title = self.title_edit.text().strip()
        record.username = self.username_edit.text().strip()
        record.password = self.password_edit.text()
        record.url = self.url_edit.text().strip()
        record.notes = self.notes_edit.toPlainText().strip()
        record.updated_at = now_iso()
        return record


class ConfirmDialog(QDialog):
    def __init__(self, title: str, message: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setObjectName("ConfirmDialog")
        icon_file = ICON_ICO_PATH if ICON_ICO_PATH.exists() else ICON_PATH
        if icon_file.exists():
            self.setWindowIcon(QIcon(str(icon_file)))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(14)

        title_row = QHBoxLayout()
        title_row.setSpacing(12)
        title_row.addWidget(icon_label(42))
        title_label = QLabel(title)
        title_label.setObjectName("DialogTitle")
        title_row.addWidget(title_label, 1)
        layout.addLayout(title_row)

        message_label = QLabel(message)
        message_label.setObjectName("DialogMessage")
        message_label.setWordWrap(True)
        layout.addWidget(message_label)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("取消")
        cancel_button.clicked.connect(self.reject)
        ok_button = QPushButton("删除")
        ok_button.setObjectName("DangerButton")
        ok_button.clicked.connect(self.accept)
        buttons.addWidget(cancel_button)
        buttons.addWidget(ok_button)
        layout.addLayout(buttons)


class CreateUserDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setObjectName("ConfirmDialog")
        self.setMinimumWidth(460)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(14)

        title = QLabel("创建用户")
        title.setObjectName("DialogTitle")
        layout.addWidget(title)

        message = QLabel("创建后会立即生成这个用户的独立加密密码箱。")
        message.setObjectName("DialogMessage")
        message.setWordWrap(True)
        layout.addWidget(message)

        self.username_edit = QLineEdit()
        self.username_edit.setPlaceholderText("用户名，例如 work / home")
        self.password_edit = QLineEdit()
        self.password_edit.setPlaceholderText("主密码")
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setPlaceholderText("再次输入主密码")
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.hint = QLabel("")
        self.hint.setObjectName("Hint")
        layout.addWidget(self.username_edit)
        layout.addWidget(self.password_edit)
        layout.addWidget(self.confirm_edit)
        layout.addWidget(self.hint)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("取消")
        cancel_button.clicked.connect(self.reject)
        create_button = QPushButton("创建")
        create_button.setObjectName("PrimaryButton")
        create_button.clicked.connect(self.accept_if_valid)
        buttons.addWidget(cancel_button)
        buttons.addWidget(create_button)
        layout.addLayout(buttons)

    def accept_if_valid(self) -> None:
        raw_username = self.username_edit.text().strip()
        if not raw_username:
            self.show_error("请输入用户名。")
            return
        username = display_username(raw_username)
        if username == "default":
            self.show_error("default 用户已存在。")
            return
        existing = {safe_user_slug(profile["username"]) for profile in load_user_profiles()}
        if safe_user_slug(username) in existing:
            self.show_error("这个用户已存在。")
            return
        password = self.password_edit.text()
        if len(password) < 8:
            self.show_error("主密码至少 8 位。")
            return
        if password != self.confirm_edit.text():
            self.show_error("两次输入的主密码不一致。")
            return
        self.accept()

    def show_error(self, message: str) -> None:
        self.hint.setText(message)
        self.hint.setProperty("error", True)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)

    def values(self) -> tuple[str, str]:
        username = display_username(self.username_edit.text())
        return username, self.password_edit.text()


class AvatarDialog(QDialog):
    def __init__(self, username: str, marker: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.username = username
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setObjectName("ConfirmDialog")
        self.setMinimumWidth(420)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(14)
        self.selected_marker = normalize_marker(marker, username)
        title = QLabel("更改头像")
        title.setObjectName("DialogTitle")
        layout.addWidget(title)
        message = QLabel("选择一个头像用于区分当前用户。")
        message.setObjectName("DialogMessage")
        message.setWordWrap(True)
        layout.addWidget(message)
        avatar_grid = QGridLayout()
        avatar_grid.setHorizontalSpacing(10)
        avatar_grid.setVerticalSpacing(10)
        self.avatar_buttons: list[QPushButton] = []
        for index, option in enumerate(AVATAR_OPTIONS):
            button = QPushButton(option)
            button.setCheckable(True)
            button.setObjectName("AvatarOption")
            button.setFixedSize(54, 48)
            button.clicked.connect(lambda checked, value=option: self.select_marker(value))
            self.avatar_buttons.append(button)
            avatar_grid.addWidget(button, index // 4, index % 4)
        layout.addLayout(avatar_grid)
        self.select_marker(self.selected_marker if self.selected_marker in AVATAR_OPTIONS else AVATAR_OPTIONS[0])
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("取消")
        cancel_button.clicked.connect(self.reject)
        save_button = QPushButton("保存")
        save_button.setObjectName("PrimaryButton")
        save_button.clicked.connect(self.accept)
        buttons.addWidget(cancel_button)
        buttons.addWidget(save_button)
        layout.addLayout(buttons)

    def marker(self) -> str:
        return self.selected_marker

    def select_marker(self, marker: str) -> None:
        self.selected_marker = marker
        for button in self.avatar_buttons:
            button.setChecked(button.text() == marker)


class PasswordPromptDialog(QDialog):
    def __init__(self, title: str, message: str, verifier: Any | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.verifier = verifier
        self.result: Any = None
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setObjectName("ConfirmDialog")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(14)
        title_label = QLabel(title)
        title_label.setObjectName("DialogTitle")
        layout.addWidget(title_label)
        message_label = QLabel(message)
        message_label.setObjectName("DialogMessage")
        message_label.setWordWrap(True)
        layout.addWidget(message_label)
        self.password_edit = QLineEdit()
        self.password_edit.setPlaceholderText("这个文件的主密码")
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.returnPressed.connect(self.verify_or_accept)
        layout.addWidget(self.password_edit)
        self.hint = QLabel("")
        self.hint.setObjectName("Hint")
        layout.addWidget(self.hint)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("取消")
        cancel_button.clicked.connect(self.reject)
        ok_button = QPushButton("验证")
        ok_button.setObjectName("PrimaryButton")
        ok_button.clicked.connect(self.verify_or_accept)
        buttons.addWidget(cancel_button)
        buttons.addWidget(ok_button)
        layout.addLayout(buttons)

    def password(self) -> str:
        return self.password_edit.text()

    def show_error(self, message: str) -> None:
        self.hint.setText(message)
        self.hint.setProperty("error", True)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)

    def verify_or_accept(self) -> None:
        if not self.password_edit.text():
            self.show_error("请输入主密码。")
            return
        if self.verifier is None:
            self.accept()
            return
        try:
            self.result = self.verifier(self.password_edit.text())
        except Exception:
            self.show_error("匹配失败：主密码不正确，或密码箱文件已损坏。")
            self.password_edit.selectAll()
            self.password_edit.setFocus()
            return
        self.accept()


class MasterPasswordDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setObjectName("ConfirmDialog")
        icon_file = ICON_ICO_PATH if ICON_ICO_PATH.exists() else ICON_PATH
        if icon_file.exists():
            self.setWindowIcon(QIcon(str(icon_file)))
        self.setMinimumWidth(480)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(14)

        title_row = QHBoxLayout()
        title_row.setSpacing(12)
        title_row.addWidget(icon_label(42))
        title_label = QLabel("修改主密码")
        title_label.setObjectName("DialogTitle")
        title_row.addWidget(title_label, 1)
        layout.addLayout(title_row)

        message = QLabel("修改后会用新主密码重新加密整个密码箱。")
        message.setObjectName("DialogMessage")
        message.setWordWrap(True)
        layout.addWidget(message)

        self.old_password_edit = QLineEdit()
        self.old_password_edit.setPlaceholderText("当前主密码")
        self.old_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_password_edit = QLineEdit()
        self.new_password_edit.setPlaceholderText("新主密码")
        self.new_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_password_edit = QLineEdit()
        self.confirm_password_edit.setPlaceholderText("再次输入新主密码")
        self.confirm_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_password_edit.textChanged.connect(self.refresh_strength)
        self.confirm_password_edit.returnPressed.connect(self.accept_if_valid)

        layout.addWidget(self.old_password_edit)
        layout.addWidget(self.new_password_edit)
        layout.addWidget(self.confirm_password_edit)

        show_passwords = QCheckBox("显示密码")
        show_passwords.toggled.connect(self.toggle_passwords)
        layout.addWidget(show_passwords)

        self.hint = QLabel("新主密码至少 8 位。")
        self.hint.setObjectName("Hint")
        layout.addWidget(self.hint)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("取消")
        cancel_button.clicked.connect(self.reject)
        save_button = QPushButton("保存")
        save_button.setObjectName("PrimaryButton")
        save_button.clicked.connect(self.accept_if_valid)
        buttons.addWidget(cancel_button)
        buttons.addWidget(save_button)
        layout.addLayout(buttons)

    def toggle_passwords(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.old_password_edit.setEchoMode(mode)
        self.new_password_edit.setEchoMode(mode)
        self.confirm_password_edit.setEchoMode(mode)

    def refresh_strength(self) -> None:
        score, label = password_strength(self.new_password_edit.text())
        self.hint.setText(f"新主密码强度：{label}  {score}/100")
        self.hint.setProperty("error", False)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)

    def show_error(self, message: str) -> None:
        self.hint.setText(message)
        self.hint.setProperty("error", True)
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)

    def accept_if_valid(self) -> None:
        old_password = self.old_password_edit.text()
        new_password = self.new_password_edit.text()
        if not old_password:
            self.show_error("请输入当前主密码。")
            return
        if len(new_password) < 8:
            self.show_error("新主密码至少 8 位。")
            return
        if new_password != self.confirm_password_edit.text():
            self.show_error("两次输入的新主密码不一致。")
            return
        if old_password == new_password:
            self.show_error("新主密码不能和当前主密码相同。")
            return
        self.accept()

    def passwords(self) -> tuple[str, str]:
        return self.old_password_edit.text(), self.new_password_edit.text()


class VaultWindow(AnimeWindow):
    def __init__(self, store: VaultStore, security: SecurityGuard, username: str) -> None:
        super().__init__()
        self.setup_window_chrome()
        self.store = store
        self.security = security
        self.username = username
        self.profile = get_user_profile(username)
        self.current_record: PasswordRecord | None = None
        self.setWindowTitle(APP_NAME)
        self.setFixedSize(860, 640)
        self.setObjectName("Root")
        self._build_ui()
        self.refresh_list()
        self.lock_timer = QTimer(self)
        self.lock_timer.timeout.connect(self.lock)
        self.lock_timer.start(20 * 60 * 1000)

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 22)
        outer.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.user_avatar = avatar_label(self.profile["marker"], 46)
        top.addWidget(self.user_avatar)
        title_box = QVBoxLayout()
        title_box.setSpacing(3)
        badge = QLabel("MIAO PASSWORD KEEPER")
        badge.setObjectName("Badge")
        title = QLabel(APP_NAME)
        title.setObjectName("AppTitle")
        self.subtitle_label = QLabel(f"用户：{self.username}")
        self.subtitle_label.setObjectName("HeroSubtitle")
        title_box.addWidget(badge)
        title_box.addWidget(title)
        title_box.addWidget(self.subtitle_label)
        top.addLayout(title_box, 1)

        avatar_button = QPushButton("头像")
        avatar_button.setObjectName("HeaderActionButton")
        avatar_button.setFixedSize(64, 34)
        avatar_button.clicked.connect(self.change_avatar)
        master_button = QPushButton("主密码")
        master_button.setObjectName("HeaderActionButton")
        master_button.setFixedSize(76, 34)
        master_button.clicked.connect(self.change_master_password)
        lock_button = QPushButton("锁定")
        lock_button.setObjectName("HeaderActionButton")
        lock_button.setFixedSize(64, 34)
        lock_button.clicked.connect(self.lock)
        add_button = QPushButton("新建")
        add_button.setObjectName("PrimaryButton")
        add_button.setFixedSize(68, 34)
        add_button.clicked.connect(self.add_record)
        top.addWidget(avatar_button)
        top.addWidget(master_button)
        top.addWidget(lock_button)
        top.addWidget(add_button)
        top.addLayout(self.make_window_controls())
        outer.addLayout(top)

        content = QHBoxLayout()
        content.setSpacing(16)

        sidebar = GlassFrame()
        sidebar.setObjectName("Panel")
        sidebar.setFixedWidth(260)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(14, 14, 14, 14)
        side_layout.setSpacing(10)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索标题、账号、网址")
        self.search_edit.textChanged.connect(self.refresh_list)
        self.list_widget = QListWidget()
        self.list_widget.currentItemChanged.connect(self.on_selected)
        side_layout.addWidget(self.search_edit)
        side_layout.addWidget(self.list_widget, 1)

        detail = GlassFrame()
        detail.setObjectName("Panel")
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(18, 18, 18, 18)
        detail_layout.setSpacing(12)

        self.detail_title = QLabel("选择一条记录")
        self.detail_title.setObjectName("DetailTitle")
        self.detail_meta = QLabel("左侧列表会显示已保存的密码。")
        self.detail_meta.setObjectName("HeroSubtitle")
        detail_layout.addWidget(self.detail_title)
        detail_layout.addWidget(self.detail_meta)

        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(10)
        grid.setColumnMinimumWidth(0, 46)
        grid.setColumnStretch(1, 1)
        self.username_value = QLineEdit()
        self.password_value = QLineEdit()
        self.password_value.setEchoMode(QLineEdit.EchoMode.Password)
        self.url_value = QLineEdit()
        for edit in (self.username_value, self.password_value, self.url_value):
            edit.setReadOnly(True)
        grid.addWidget(QLabel("账号"), 0, 0)
        grid.addWidget(self.username_value, 0, 1)
        self.username_copy_button = self.copy_button("复制")
        self.username_copy_button.setFixedWidth(62)
        self.username_copy_button.clicked.connect(lambda: self.copy_text(self.username_value.text(), "账号", self.username_copy_button))
        grid.addWidget(self.username_copy_button, 0, 2)
        grid.addWidget(QLabel("密码"), 1, 0)
        grid.addWidget(self.password_value, 1, 1)
        show_button = QPushButton("显示")
        show_button.setFixedWidth(62)
        show_button.setCheckable(True)
        show_button.toggled.connect(self.toggle_password)
        grid.addWidget(show_button, 1, 2)
        self.password_copy_button = self.copy_button("复制")
        self.password_copy_button.setFixedWidth(62)
        self.password_copy_button.clicked.connect(lambda: self.copy_text(self.password_value.text(), "密码", self.password_copy_button))
        grid.addWidget(self.password_copy_button, 1, 3)
        grid.addWidget(QLabel("网址"), 2, 0)
        grid.addWidget(self.url_value, 2, 1)
        self.url_copy_button = self.copy_button("复制")
        self.url_copy_button.setFixedWidth(62)
        self.url_copy_button.clicked.connect(lambda: self.copy_text(self.url_value.text(), "网址", self.url_copy_button))
        grid.addWidget(self.url_copy_button, 2, 2)
        open_url_button = QPushButton("打开")
        open_url_button.setFixedWidth(62)
        open_url_button.clicked.connect(self.open_current_url)
        grid.addWidget(open_url_button, 2, 3)
        detail_layout.addLayout(grid)

        detail_layout.addWidget(named_label("备注", "SectionTitle"))
        self.notes_value = QTextEdit()
        self.notes_value.setReadOnly(True)
        detail_layout.addWidget(self.notes_value, 1)

        actions = QHBoxLayout()
        actions.addStretch(1)
        edit_button = QPushButton("编辑")
        edit_button.clicked.connect(self.edit_record)
        delete_button = QPushButton("删除")
        delete_button.setObjectName("DangerButton")
        delete_button.clicked.connect(self.delete_record)
        actions.addWidget(edit_button)
        actions.addWidget(delete_button)
        detail_layout.addLayout(actions)

        content.addWidget(sidebar)
        content.addWidget(detail, 1)
        outer.addLayout(content, 1)

        self.path_label = QLabel(f"加密文件：{self.store.path}")
        self.path_label.setObjectName("FooterPath")
        self.path_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.path_label.setWordWrap(False)
        outer.addWidget(self.path_label)

    def copy_button(self, text: str) -> QPushButton:
        button = QPushButton(text)
        return button

    def refresh_list(self) -> None:
        query = self.search_edit.text().lower().strip() if hasattr(self, "search_edit") else ""
        current_id = self.current_record.record_id if self.current_record else ""
        self.list_widget.blockSignals(True)
        self.list_widget.clear()
        for record in sorted(self.store.records, key=lambda item: item.title.lower()):
            haystack = " ".join([record.title, record.username, record.url, record.notes]).lower()
            if query and query not in haystack:
                continue
            item = QListWidgetItem(record.title or "未命名")
            item.setData(Qt.ItemDataRole.UserRole, record.record_id)
            item.setToolTip(record.username)
            self.list_widget.addItem(item)
            if record.record_id == current_id:
                self.list_widget.setCurrentItem(item)
        self.list_widget.blockSignals(False)
        if self.list_widget.count() and self.list_widget.currentRow() < 0:
            self.list_widget.setCurrentRow(0)
            self.show_record(next((item for item in self.store.records if item.record_id == self.list_widget.currentItem().data(Qt.ItemDataRole.UserRole)), None))
        elif self.list_widget.currentItem():
            self.show_record(next((item for item in self.store.records if item.record_id == self.list_widget.currentItem().data(Qt.ItemDataRole.UserRole)), None))
        elif not self.list_widget.count():
            self.show_record(None)

    def on_selected(self, current: QListWidgetItem | None, previous: QListWidgetItem | None) -> None:
        del previous
        record_id = current.data(Qt.ItemDataRole.UserRole) if current else None
        self.show_record(next((item for item in self.store.records if item.record_id == record_id), None))

    def show_record(self, record: PasswordRecord | None) -> None:
        self.current_record = record
        if not record:
            self.detail_title.setText("选择一条记录")
            self.detail_meta.setText("点击新建来保存第一条密码。")
            self.username_value.clear()
            self.password_value.clear()
            self.url_value.clear()
            self.notes_value.clear()
            return
        self.detail_title.setText(record.title)
        self.detail_meta.setText(f"创建：{record.created_at}    更新：{record.updated_at}")
        self.username_value.setText(record.username)
        self.password_value.setText(record.password)
        self.url_value.setText(record.url)
        self.notes_value.setPlainText(record.notes)

    def add_record(self) -> None:
        dialog = RecordDialog(parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.store.records.append(dialog.to_record())
            self.store.save()
            self.current_record = self.store.records[-1]
            self.refresh_list()

    def edit_record(self) -> None:
        if not self.current_record:
            return
        dialog = RecordDialog(self.current_record, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            dialog.to_record()
            self.store.save()
            self.refresh_list()
            self.show_record(self.current_record)

    def delete_record(self) -> None:
        if not self.current_record:
            return
        dialog = ConfirmDialog("删除记录", f"确定删除「{self.current_record.title}」吗？", self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        doomed = self.current_record.record_id
        self.store.records = [record for record in self.store.records if record.record_id != doomed]
        self.current_record = None
        self.store.save()
        self.refresh_list()

    def change_avatar(self) -> None:
        dialog = AvatarDialog(self.username, self.profile["marker"], self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self.profile = upsert_user_profile(self.username, dialog.marker())
        self.user_avatar.setText(self.profile["marker"])

    def change_master_password(self) -> None:
        try:
            locked, seconds = self.security.lock_status()
        except NetworkTimeError as exc:
            QMessageBox.warning(self, "无法校验时间", str(exc))
            QApplication.instance().quit()
            return
        if locked:
            QMessageBox.warning(self, "已锁定", f"主密码尝试已锁定，还剩 {format_remaining_time(seconds)}。")
            self.lock()
            return
        dialog = MasterPasswordDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        old_password, new_password = dialog.passwords()
        try:
            self.store.change_master_password(old_password, new_password)
        except Exception as exc:
            try:
                locked, value = self.security.record_failure()
            except NetworkTimeError as time_exc:
                QMessageBox.warning(self, "无法校验时间", str(time_exc))
                QApplication.instance().quit()
                return
            if locked:
                duration = min((value + 59) // 60, LOCK_DURATION_STEPS_MINUTES[-1])
                QMessageBox.warning(self, "已锁定", f"当前主密码连续输错 {MAX_FAILED_ATTEMPTS} 次，已锁定 {duration} 分钟。")
                self.lock()
                return
            suffix = f"\n还剩 {value} 次尝试。" if value <= 5 else ""
            QMessageBox.warning(self, "修改失败", f"{exc}{suffix}")
            return
        self.security.clear()
        QMessageBox.information(self, "已修改", "主密码已修改，密码箱已重新加密保存。")

    def copy_text(self, text: str, label: str, button: QPushButton) -> None:
        if not text:
            return
        QGuiApplication.clipboard().setText(text)
        original_text = button.text()
        button.setText("✓")
        button.setProperty("copied", True)
        button.style().unpolish(button)
        button.style().polish(button)

        def restore_button() -> None:
            button.setText(original_text)
            button.setProperty("copied", False)
            button.style().unpolish(button)
            button.style().polish(button)

        QTimer.singleShot(1200, restore_button)

    def open_current_url(self) -> None:
        raw_url = self.url_value.text().strip()
        if not raw_url:
            self.url_value.setPlaceholderText("当前记录没有网址")
            self.url_value.setFocus()
            return
        url_text = raw_url if "://" in raw_url else f"https://{raw_url}"
        if not QDesktopServices.openUrl(QUrl(url_text)):
            self.url_value.setFocus()

    def toggle_password(self, checked: bool) -> None:
        self.password_value.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)

    def lock(self) -> None:
        self.store.key = None
        self.store.records = []
        vault_path, security_path = paths_for_user(self.username)
        self.unlock_window = UnlockWindow(VaultStore(vault_path), SecurityGuard(security_path), self.username)
        self.unlock_window.show()
        self.close()


def apply_style(app: QApplication) -> None:
    style = """
        QWidget#Root, QDialog {
            background: transparent;
            color: #293247;
            font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
            font-size: 14px;
        }
        QDialog {
            background: #fff7fb;
            border: 1px solid rgba(215, 154, 185, 0.55);
            border-radius: 18px;
        }
        QLabel#Badge {
            color: #497ca8;
            font-size: 12px;
            font-weight: 700;
            letter-spacing: 0px;
        }
        QLabel#HeroTitle {
            font-size: 40px;
            font-weight: 900;
            color: #2c3650;
        }
        QLabel#AppTitle {
            font-size: 26px;
            font-weight: 900;
            color: #2c3650;
        }
        QLabel#DetailTitle {
            font-size: 22px;
            font-weight: 800;
            color: #293247;
        }
        QLabel#LogoMark {
            background: rgba(255, 255, 255, 0.72);
            border: 1px solid rgba(255, 255, 255, 0.9);
            border-radius: 18px;
            color: #4c7ca2;
            font-size: 22px;
            font-weight: 900;
        }
        QLabel#UserAvatar {
            background: #f4b7ce;
            border: 2px solid rgba(255, 255, 255, 0.9);
            border-radius: 18px;
            color: #ffffff;
            font-size: 20px;
            font-weight: 900;
        }
        QLabel#DialogTitle {
            color: #2c3650;
            font-size: 20px;
            font-weight: 900;
        }
        QLabel#DialogMessage {
            color: #4a5568;
            font-size: 14px;
        }
        QLabel#HeroSubtitle, QLabel#Hint {
            color: #566277;
            line-height: 1.4;
        }
        QLabel#FooterPath {
            color: rgba(86, 98, 119, 0.82);
            font-size: 12px;
            padding: 0 4px;
        }
        QLabel#Hint[error="true"] {
            color: #d4365d;
        }
        QLabel#SectionTitle {
            color: #395a82;
            font-size: 16px;
            font-weight: 700;
        }
        QLabel#FormLabel {
            color: #2c3650;
            font-size: 19px;
            font-weight: 900;
            padding-right: 4px;
        }
        QFrame#Panel {
            background: rgba(255, 250, 253, 0.86);
            border: 1px solid rgba(255, 255, 255, 0.72);
            border-radius: 18px;
        }
        QFrame#LoginPanel {
            background: rgba(255, 250, 253, 0.96);
            border: 1px solid rgba(255, 255, 255, 0.82);
            border-radius: 12px;
        }
        QLineEdit, QTextEdit, QListWidget {
            background: rgba(255, 255, 255, 0.82);
            border: 1px solid rgba(201, 148, 178, 0.42);
            border-radius: 12px;
            color: #253044;
            padding: 11px 12px;
            selection-background-color: #8bbdf2;
            selection-color: #132033;
            outline: 0;
        }
        QLineEdit, QComboBox {
            min-height: 24px;
        }
        QComboBox {
            background: rgba(255, 255, 255, 0.82);
            border: 1px solid rgba(201, 148, 178, 0.42);
            border-radius: 12px;
            color: #253044;
            padding: 11px 12px;
            icon-size: 24px 24px;
        }
        QComboBox::drop-down {
            width: 34px;
            border-left: 1px solid rgba(201, 148, 178, 0.28);
            border-top-right-radius: 12px;
            border-bottom-right-radius: 12px;
            background: rgba(255, 245, 250, 0.78);
        }
        QComboBox::down-arrow {
            width: 18px;
            height: 18px;
            image: url(__COMBO_ARROW__);
        }
        QComboBox QAbstractItemView {
            background: #fff9fc;
            border: 1px solid #e5a7bf;
            color: #253044;
            selection-background-color: #f4b7ce;
            selection-color: #263044;
        }
        QTextEdit {
            min-height: 130px;
        }
        QLineEdit:focus, QTextEdit:focus, QListWidget:focus {
            border-color: #4f9cce;
        }
        QListWidget::item {
            border-radius: 10px;
            border: 1px solid transparent;
            padding: 12px 10px;
            margin: 3px 0;
            color: #334155;
        }
        QListWidget::item:selected {
            background: #f4b7ce;
            border: 1px solid #f4b7ce;
            color: #263044;
        }
        QListWidget::item:focus {
            outline: 0;
        }
        QPushButton {
            background: rgba(255, 255, 255, 0.74);
            border: 1px solid rgba(183, 132, 162, 0.48);
            border-radius: 12px;
            color: #2d3548;
            padding: 10px 16px;
            font-weight: 700;
        }
        QPushButton:hover {
            background: #fff5fa;
            border-color: #d57ea2;
        }
        QPushButton#PrimaryButton {
            background: #4c9ed9;
            border-color: #65b2e8;
            color: white;
        }
        QPushButton#PrimaryButton:hover {
            background: #2e86c3;
        }
        QPushButton#MatchFileButton {
            background: rgba(255, 255, 255, 0.78);
            border: 1px solid rgba(126, 171, 209, 0.52);
            border-radius: 10px;
            color: #395a82;
            font-size: 13px;
            font-weight: 800;
            padding: 0 12px;
        }
        QPushButton#MatchFileButton:hover {
            background: #edf7ff;
            border-color: #6aa9d7;
            color: #2e6f9c;
        }
        QPushButton#HeaderActionButton {
            background: rgba(255, 255, 255, 0.72);
            border: 1px solid rgba(183, 132, 162, 0.42);
            border-radius: 11px;
            color: #374151;
            font-size: 13px;
            font-weight: 800;
            padding: 0 10px;
        }
        QPushButton#HeaderActionButton:hover {
            background: #fff5fa;
            border-color: #d57ea2;
        }
        QPushButton[copied="true"] {
            background: #4c9ed9;
            border-color: #65b2e8;
            color: white;
            font-size: 16px;
            font-weight: 900;
        }
        QPushButton#DangerButton {
            background: #fff0f4;
            border-color: #dd6f8c;
            color: #b42350;
        }
        QPushButton#AvatarOption {
            background: rgba(255, 255, 255, 0.82);
            border: 1px solid rgba(201, 148, 178, 0.42);
            border-radius: 14px;
            color: #334155;
            font-size: 20px;
            padding: 0;
        }
        QPushButton#AvatarOption:checked {
            background: #f4b7ce;
            border: 2px solid #d57ea2;
            color: #ffffff;
        }
        QPushButton#WindowButton, QPushButton#CloseButton {
            background: rgba(255, 255, 255, 0.68);
            border: 1px solid rgba(255, 255, 255, 0.8);
            border-radius: 10px;
            color: #3c465a;
            padding: 0;
            font-size: 18px;
            font-weight: 800;
        }
        QPushButton#WindowButton:hover {
            background: #e8f4ff;
        }
        QPushButton#CloseButton:hover {
            background: #ff6f93;
            color: white;
        }
        QCheckBox {
            color: #475569;
            spacing: 8px;
        }
        QCheckBox::indicator {
            width: 18px;
            height: 18px;
            border-radius: 5px;
            border: 1px solid rgba(183, 132, 162, 0.72);
            background: rgba(255, 255, 255, 0.86);
        }
        QCheckBox::indicator:hover {
            border-color: #4c9ed9;
        }
        QCheckBox::indicator:checked {
            background: #4c9ed9;
            border-color: #4c9ed9;
        }
        QSlider::groove:horizontal {
            height: 6px;
            background: #f3c2d5;
            border-radius: 3px;
        }
        QSlider::handle:horizontal {
            background: #4c9ed9;
            width: 18px;
            margin: -6px 0;
            border-radius: 9px;
        }
        QMessageBox {
            background: #fff7fb;
            color: #263044;
        }
        QMessageBox QLabel {
            color: #263044;
            background: transparent;
        }
        QMessageBox QPushButton {
            min-width: 74px;
            background: #ffffff;
            color: #263044;
            border: 1px solid #e5a7bf;
        }
        QDialog#ConfirmDialog {
            background: #fff9fc;
            border: 1px solid rgba(228, 151, 184, 0.65);
            border-radius: 20px;
        }
        """
    if COMBO_ARROW_PATH.exists():
        style = style.replace("__COMBO_ARROW__", COMBO_ARROW_PATH.as_posix())
    else:
        style = style.replace("image: url(__COMBO_ARROW__);", "")
    app.setStyleSheet(style)
    if CHECKMARK_PATH.exists():
        app.setStyleSheet(
            app.styleSheet()
            + f"""
            QCheckBox::indicator:checked {{
                image: url({CHECKMARK_PATH.as_posix()});
            }}
            """
        )
    app.setFont(QFont("Microsoft YaHei UI", 10))


def main() -> int:
    apply_windows_app_id()
    app = QApplication(sys.argv)
    icon_file = ICON_ICO_PATH if ICON_ICO_PATH.exists() else ICON_PATH
    if icon_file.exists():
        app.setWindowIcon(QIcon(str(icon_file)))
    apply_style(app)
    try:
        fetch_network_time()
    except NetworkTimeError as exc:
        QMessageBox.critical(None, "无法打开", str(exc))
        return 1
    window = UnlockWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
