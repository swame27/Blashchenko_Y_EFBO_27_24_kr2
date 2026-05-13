from fastapi import FastAPI, Request, Response, HTTPException, Cookie
from fastapi.responses import JSONResponse
from typing import Optional, Annotated
import uuid
import time
import hmac
import hashlib
import re
from datetime import datetime

from models import (
    UserCreate,
    LoginRequest,
    CommonHeaders,
)

app = FastAPI(title="Контрольная работа №2")

# Вспомогательные данные

SECRET_KEY = "super-secret-key-kr2"

# Фиктивные пользователи для авторизации
FAKE_USERS = {
    "user123": {"password": "password123", "name": "Alice", "email": "alice@example.com"},
    "admin":   {"password": "admin",        "name": "Admin", "email": "admin@example.com"},
}

# Хранилище сессий: token -> {user_id, username}
SESSIONS: dict[str, dict] = {}

# UUID пользователей (генерируются при первом логине)
USER_IDS: dict[str, str] = {}

# Каталог товаров
sample_products = [
    {"product_id": 123, "name": "Smartphone",  "category": "Electronics",  "price": 599.99},
    {"product_id": 456, "name": "Phone Case",  "category": "Accessories",  "price": 19.99},
    {"product_id": 789, "name": "Iphone",      "category": "Electronics",  "price": 1299.99},
    {"product_id": 101, "name": "Headphones",  "category": "Accessories",  "price": 99.99},
    {"product_id": 202, "name": "Smartwatch",  "category": "Electronics",  "price": 299.99},
]


# Утилиты для подписи cookie (5.2 / 5.3)1

def make_signature(data: str) -> str:
    return hmac.new(SECRET_KEY.encode(), data.encode(), hashlib.sha256).hexdigest()


def make_token_5_2(user_id: str) -> str:
    sig = make_signature(user_id)
    return f"{user_id}.{sig}"


def verify_token_5_2(token: str) -> Optional[str]:
    """Возвращает user_id или None если подпись неверна."""
    try:
        user_id, sig = token.rsplit(".", 1)
        expected = make_signature(user_id)
        if hmac.compare_digest(sig, expected):
            return user_id
    except Exception:
        pass
    return None


def make_token_5_3(user_id: str, ts: float) -> str:
    payload = f"{user_id}.{int(ts)}"
    sig = make_signature(payload)
    return f"{payload}.{sig}"


def verify_token_5_3(token: str):
    """Возвращает (user_id, timestamp) или бросает 401."""
    try:
        parts = token.split(".")
        # UUID имеет 5 сегментов, timestamp — 1, signature — 1 → итого 7 частей
        # Собираем: user_id из первых 5, ts из 6-й, sig из 7-й
        if len(parts) < 7:
            raise ValueError("bad format")
        user_id = ".".join(parts[:5])   # UUID: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
        ts_str  = parts[5]
        sig     = parts[6]
        payload = f"{user_id}.{ts_str}"
        expected = make_signature(payload)
        if not hmac.compare_digest(sig, expected):
            raise ValueError("bad signature")
        return user_id, int(ts_str)
    except Exception:
        return None, None


# ─────────────────────────────────────────────
# ЗАДАНИЕ 3.1 — POST /create_user
# ─────────────────────────────────────────────

@app.post("/create_user", tags=["3.1 — Pydantic User"])
def create_user(user: UserCreate):
    """Принимает данные пользователя, валидирует и возвращает их."""
    return user.model_dump(exclude_none=True)


# ─────────────────────────────────────────────
# ЗАДАНИЕ 3.2 — продукты
# ─────────────────────────────────────────────

@app.get("/products/search", tags=["3.2 — Products"])
def search_products(
    keyword: str,
    category: Optional[str] = None,
    limit: int = 10,
):
    """Поиск товаров по ключевому слову и (опционально) категории."""
    results = [
        p for p in sample_products
        if keyword.lower() in p["name"].lower()
        and (category is None or p["category"].lower() == category.lower())
    ]
    return results[:limit]


@app.get("/product/{product_id}", tags=["3.2 — Products"])
def get_product(product_id: int):
    """Получить товар по ID."""
    for p in sample_products:
        if p["product_id"] == product_id:
            return p
    raise HTTPException(status_code=404, detail="Product not found")


# ─────────────────────────────────────────────
# ЗАДАНИЕ 5.1 — Cookie-аутентификация (простая)
# ─────────────────────────────────────────────

@app.post("/login", tags=["5.1 — Cookie Auth"])
def login(credentials: LoginRequest, response: Response):
    """Логин: устанавливает session_token в cookie (простой UUID)."""
    user = FAKE_USERS.get(credentials.username)
    if not user or user["password"] != credentials.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = str(uuid.uuid4())
    SESSIONS[token] = {"username": credentials.username, **user}
    response.set_cookie(key="session_token", value=token, httponly=True)
    return {"message": "Logged in", "session_token": token}


@app.get("/user", tags=["5.1 — Cookie Auth"])
def get_user(response: Response, session_token: Optional[str] = Cookie(default=None)):
    """Защищённый маршрут: возвращает профиль по session_token."""
    if not session_token or session_token not in SESSIONS:
        response.status_code = 401
        return {"message": "Unauthorized"}
    return SESSIONS[session_token]


# ─────────────────────────────────────────────
# ЗАДАНИЕ 5.2 — Cookie с подписью itsdangerous-style
# ─────────────────────────────────────────────

@app.post("/login/signed", tags=["5.2 — Signed Cookie"])
def login_signed(credentials: LoginRequest, response: Response):
    """Логин с подписанным cookie: <user_id>.<signature>."""
    user = FAKE_USERS.get(credentials.username)
    if not user or user["password"] != credentials.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if credentials.username not in USER_IDS:
        USER_IDS[credentials.username] = str(uuid.uuid4())
    user_id = USER_IDS[credentials.username]

    token = make_token_5_2(user_id)
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        max_age=3600,
    )
    return {"message": "Logged in (signed)", "session_token": token}


@app.get("/profile", tags=["5.2 — Signed Cookie"])
def get_profile(response: Response, session_token: Optional[str] = Cookie(default=None)):
    """Защищённый профиль: проверяет подпись cookie."""
    if not session_token:
        response.status_code = 401
        return {"message": "Unauthorized"}

    user_id = verify_token_5_2(session_token)
    if not user_id:
        response.status_code = 401
        return {"message": "Unauthorized"}

    username = next((u for u, uid in USER_IDS.items() if uid == user_id), None)
    if not username:
        response.status_code = 401
        return {"message": "Unauthorized"}

    user = FAKE_USERS[username]
    return {"user_id": user_id, "username": username, "name": user["name"], "email": user["email"]}


# ─────────────────────────────────────────────
# ЗАДАНИЕ 5.3 — Cookie с временем сессии
# ─────────────────────────────────────────────

SESSION_TTL    = 300   # 5 минут
SESSION_RENEW  = 180   # обновляем если прошло >= 3 минут

@app.post("/login/session", tags=["5.3 — Session Cookie"])
def login_session(credentials: LoginRequest, response: Response):
    """Логин с session-cookie: <user_id>.<timestamp>.<signature>."""
    user = FAKE_USERS.get(credentials.username)
    if not user or user["password"] != credentials.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if credentials.username not in USER_IDS:
        USER_IDS[credentials.username] = str(uuid.uuid4())
    user_id = USER_IDS[credentials.username]

    ts = time.time()
    token = make_token_5_3(user_id, ts)
    response.set_cookie(key="session_token", value=token, httponly=True, secure=False, max_age=SESSION_TTL)
    return {"message": "Logged in (session)", "session_token": token}


@app.get("/profile/session", tags=["5.3 — Session Cookie"])
def get_profile_session(response: Response, session_token: Optional[str] = Cookie(default=None)):
    """Защищённый профиль с динамическим продлением сессии."""
    if not session_token:
        response.status_code = 401
        return {"message": "Unauthorized"}

    user_id, last_ts = verify_token_5_3(session_token)

    if user_id is None:
        response.status_code = 401
        return {"message": "Invalid session"}

    now = time.time()
    elapsed = now - last_ts

    if elapsed >= SESSION_TTL:
        response.delete_cookie("session_token")
        response.status_code = 401
        return {"message": "Session expired"}

    username = next((u for u, uid in USER_IDS.items() if uid == user_id), None)
    if not username:
        response.status_code = 401
        return {"message": "Unauthorized"}

    user = FAKE_USERS[username]

    if elapsed >= SESSION_RENEW:
        # Обновляем куку
        new_token = make_token_5_3(user_id, now)
        response.set_cookie(key="session_token", value=new_token, httponly=True, secure=False, max_age=SESSION_TTL)
        cookie_updated = True
    else:
        cookie_updated = False

    return {
        "user_id": user_id,
        "username": username,
        "name": user["name"],
        "email": user["email"],
        "session_updated": cookie_updated,
        "elapsed_seconds": round(elapsed, 1),
    }


# ─────────────────────────────────────────────
# ЗАДАНИЕ 5.4 — Заголовки запроса
# ─────────────────────────────────────────────

ACCEPT_LANGUAGE_PATTERN = re.compile(
    r'^[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})?(,\s*[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})?(;q=\d(\.\d)?)?)*$'
)

@app.get("/headers", tags=["5.4 & 5.5 — Headers"])
def get_headers(
    request: Request,
    headers: Annotated[CommonHeaders, CommonHeaders],
):
    """Возвращает User-Agent и Accept-Language из заголовков запроса."""
    return {
        "User-Agent": headers.user_agent,
        "Accept-Language": headers.accept_language,
    }


# ─────────────────────────────────────────────
# ЗАДАНИЕ 5.5 — /info с CommonHeaders и X-Server-Time
# ─────────────────────────────────────────────

@app.get("/info", tags=["5.4 & 5.5 — Headers"])
def get_info(
    request: Request,
    response: Response,
    headers: Annotated[CommonHeaders, CommonHeaders],
):
    """Возвращает заголовки + приветствие + X-Server-Time в ответных заголовках."""
    server_time = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    response.headers["X-Server-Time"] = server_time

    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": headers.user_agent,
            "Accept-Language": headers.accept_language,
        },
    }
