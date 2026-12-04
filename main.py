# -*- coding: utf-8 -*-
"""
IVZ Keys - API de licenças (FastAPI + MongoDB Atlas)

O app do cliente só conversa com esta API. Nenhuma credencial do banco
sai do servidor.

Rodar local:   uvicorn main:app --reload
Produção:      uvicorn main:app --host 0.0.0.0 --port $PORT   (1 worker só)
"""

import hmac
import logging
import os
import re
import secrets
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import bcrypt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError

load_dotenv()

# ----------------------------------------------------------------------
# CONFIGURAÇÃO (tudo vem de variáveis de ambiente)
# ----------------------------------------------------------------------
MONGO_URI = os.getenv("MONGO_URI", "").strip()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
SECRET_KEY = os.getenv("SECRET_KEY", "") or secrets.token_hex(32)  # sem SECRET_KEY, o login do painel cai a cada reinício
DB_NAME = os.getenv("DB_NAME", "ivz")
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"
DEBUG = os.getenv("DEBUG", "0") == "1"

if not MONGO_URI:
    raise RuntimeError("Defina a variável de ambiente MONGO_URI (veja o .env.example).")
if len(ADMIN_PASSWORD) < 8:
    raise RuntimeError("Defina ADMIN_PASSWORD com pelo menos 8 caracteres (veja o .env.example).")

TOKEN_HORAS = 8
MASCARA = "••••••••"
ALFABETO_KEY = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # sem 0/O/1/I para não confundir

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ivz")

# ----------------------------------------------------------------------
# BANCO
# ----------------------------------------------------------------------
mongo = MongoClient(MONGO_URI, tz_aware=True, serverSelectionTimeoutMS=8000)
db = mongo[DB_NAME]
keys = db["keys"]
logs = db["logs"]


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        keys.create_index([("key", ASCENDING)], unique=True)
        keys.create_index([("cliente_usuario", ASCENDING)], unique=True)
        logs.create_index([("ts", ASCENDING)], expireAfterSeconds=90 * 24 * 3600)  # logs somem em 90 dias
        log.info("MongoDB conectado e índices OK.")
    except PyMongoError as e:
        log.error("Não consegui falar com o MongoDB: %s", e)
    yield


app = FastAPI(
    title="IVZ Keys",
    lifespan=lifespan,
    docs_url="/docs" if DEBUG else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DEBUG else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,  # vazio = nenhum site de terceiros pode chamar a API pelo navegador
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def cabecalhos_seguranca(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/admin"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ----------------------------------------------------------------------
# UTILIDADES
# ----------------------------------------------------------------------
def agora():
    return datetime.now(timezone.utc)


def aware(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt):
    dt = aware(dt)
    return dt.isoformat() if dt else None


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "?"


def mascarar_key(key: str) -> str:
    return key[:8] + "-****-****" if len(key) > 8 else "****"


def registrar(tipo: str, ip: str, ok: bool, key: str = "", usuario: str = "", detalhe: str = ""):
    """Log de tentativas (arquivo/console + coleção 'logs')."""
    k = mascarar_key(key) if key else ""
    log.info("[%s] ok=%s ip=%s key=%s usuario=%s %s", tipo, ok, ip, k, usuario, detalhe)
    try:
        logs.insert_one({"ts": agora(), "tipo": tipo, "ok": ok, "ip": ip,
                         "key": k, "usuario": usuario, "detalhe": detalhe})
    except PyMongoError:
        pass


# ---------- rate limit simples em memória (rode com 1 worker) ----------
class RateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)

    def permitido(self, balde: str, ident: str, limite: int, janela: int) -> bool:
        agora_m = time.monotonic()
        if len(self.hits) > 20000:  # faxina para não crescer sem fim
            for k in [k for k, q in self.hits.items() if not q or agora_m - q[-1] > 3600]:
                del self.hits[k]
        q = self.hits[(balde, ident)]
        while q and agora_m - q[0] > janela:
            q.popleft()
        if len(q) >= limite:
            return False
        q.append(agora_m)
        return True


limiter = RateLimiter()


def limitar(balde: str, ident: str, limite: int, janela: int):
    if not limiter.permitido(balde, ident, limite, janela):
        raise HTTPException(429, "Muitas tentativas. Aguarde um pouco e tente de novo.")


# ---------- senha (bcrypt) ----------
_HASH_FALSO = bcrypt.hashpw(b"nao-existe", bcrypt.gensalt())  # para gastar o mesmo tempo quando o usuário não existe


def hash_senha(senha: str) -> str:
    b = senha.encode("utf-8")
    if len(b) > 72:
        raise HTTPException(422, "Senha muito longa (máximo 72 bytes).")
    return bcrypt.hashpw(b, bcrypt.gensalt(rounds=12)).decode()


def confere_senha(senha: str, hash_: Optional[str]) -> bool:
    b = senha.encode("utf-8")[:72]
    try:
        if not hash_:
            bcrypt.checkpw(b, _HASH_FALSO)
            return False
        return bcrypt.checkpw(b, hash_.encode())
    except ValueError:
        return False


def gerar_key() -> str:
    def bloco():
        return "".join(secrets.choice(ALFABETO_KEY) for _ in range(4))
    return f"IVZ-{bloco()}-{bloco()}-{bloco()}"


def gerar_senha(n: int = 10) -> str:
    return "".join(secrets.choice(ALFABETO_KEY + ALFABETO_KEY.lower()) for _ in range(n))


# ---------- status ----------
def status_efetivo(d: dict) -> str:
    if d.get("status") == "bloqueado":
        return "bloqueado"
    exp = aware(d.get("expira_em"))
    if exp and agora() > exp:
        return "expirado"
    return "ativo"


def publico(d: dict) -> dict:
    exp = aware(d.get("expira_em"))
    return {
        "key": d["key"],
        "cliente_nome": d.get("cliente_nome", ""),
        "cliente_usuario": d.get("cliente_usuario", ""),
        "cliente_senha": MASCARA,  # o hash nunca sai do servidor
        "hwid": d.get("hwid") or "",
        "status": status_efetivo(d),
        "criado_em": iso(d.get("criado_em")),
        "expira_em": iso(exp),
        "vitalicio": exp is None,
        "ultimo_login": iso(d.get("ultimo_login")),
        "ip_ultimo_login": d.get("ip_ultimo_login") or "",
    }


def resposta(valido: bool, codigo: str, mensagem: str, doc: Optional[dict] = None) -> dict:
    out = {"valid": valido, "code": codigo, "message": mensagem, "data": None}
    if valido and doc:
        exp = aware(doc.get("expira_em"))
        out["data"] = {
            "cliente": doc.get("cliente_nome", ""),
            "usuario": doc.get("cliente_usuario", ""),
            "vitalicio": exp is None,
            "expira_em": iso(exp),
            "dias_restantes": None if exp is None else max(0, (exp - agora()).days),
        }
    return out


def liberar_acesso(doc: dict, hwid: str, ip: str, tipo: str, usuario: str = "") -> dict:
    """Regras comuns de /validate e /login_cliente: bloqueio, expiração e HWID."""
    key = doc["key"]
    st = status_efetivo(doc)
    if st == "bloqueado":
        registrar(tipo, ip, False, key, usuario, "bloqueada")
        return resposta(False, "blocked", "Key bloqueada")
    if st == "expirado":
        registrar(tipo, ip, False, key, usuario, "expirada")
        return resposta(False, "expired", "Key expirada")

    hwid = hwid.strip()
    if not doc.get("hwid"):
        # primeira ativação: grava o HWID de forma atômica (evita 2 PCs ao mesmo tempo)
        novo = keys.find_one_and_update(
            {"key": key, "$or": [{"hwid": ""}, {"hwid": None}]},
            {"$set": {"hwid": hwid}},
            return_document=ReturnDocument.AFTER,
        )
        doc = novo or keys.find_one({"key": key}) or doc
    if doc.get("hwid") != hwid:
        registrar(tipo, ip, False, key, usuario, "hwid diferente")
        return resposta(False, "hwid_mismatch", "Key já usada em outro PC")

    keys.update_one({"key": key}, {"$set": {"ultimo_login": agora(), "ip_ultimo_login": ip}})
    registrar(tipo, ip, True, key, usuario)
    return resposta(True, "ok", "Key válida! Acesso liberado.", doc)


# ---------- login do admin (token assinado, expira em 8h) ----------
def assinar(exp: int) -> str:
    return hmac.new(SECRET_KEY.encode(), f"admin:{exp}".encode(), "sha256").hexdigest()


def criar_token() -> str:
    exp = int(time.time()) + TOKEN_HORAS * 3600
    return f"{exp}.{assinar(exp)}"


def token_valido(token: str) -> bool:
    try:
        exp_s, sig = token.split(".", 1)
        exp = int(exp_s)
    except (ValueError, AttributeError):
        return False
    return exp > time.time() and hmac.compare_digest(sig, assinar(exp))


def exigir_admin(request: Request, authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    if not token_valido(token):
        registrar("admin_token", client_ip(request), False, detalhe=request.url.path)
        raise HTTPException(401, "Não autorizado")


# ----------------------------------------------------------------------
# MODELOS
# ----------------------------------------------------------------------
class ValidateIn(BaseModel):
    key: str = Field(min_length=1, max_length=64)
    hwid: str = Field(min_length=8, max_length=128)


class LoginClienteIn(BaseModel):
    usuario: str = Field(min_length=1, max_length=40)
    senha: str = Field(min_length=1, max_length=72)
    hwid: str = Field(min_length=8, max_length=128)


class AdminLoginIn(BaseModel):
    senha: str = Field(min_length=1, max_length=200)


class CreateKeyIn(BaseModel):
    cliente_nome: str = Field(min_length=1, max_length=80)
    cliente_usuario: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    cliente_senha: str = Field(min_length=6, max_length=72)
    dias: Optional[int] = Field(default=None, ge=1, le=3650)  # vazio/null = vitalício
    hwid: Optional[str] = Field(default=None, max_length=128)


class KeyIn(BaseModel):
    key: str = Field(min_length=1, max_length=64)


class BlockIn(KeyIn):
    bloquear: bool = True  # False = desbloquear


class ResetSenhaIn(KeyIn):
    nova_senha: Optional[str] = Field(default=None, min_length=6, max_length=72)  # vazio = gera uma aleatória


# ----------------------------------------------------------------------
# ROTAS PÚBLICAS (usadas pelo app do cliente)
# ----------------------------------------------------------------------
@app.get("/")
def saude():
    return {"status": "ok"}


@app.post("/validate")
def validate(body: ValidateIn, request: Request):
    ip = client_ip(request)
    limitar("validate", ip, 30, 60)
    key = body.key.strip().upper()
    doc = keys.find_one({"key": key})
    if not doc:
        registrar("validate", ip, False, key, detalhe="key inexistente")
        return resposta(False, "invalid", "Key inválida")
    return liberar_acesso(doc, body.hwid, ip, "validate")


@app.post("/login_cliente")
def login_cliente(body: LoginClienteIn, request: Request):
    ip = client_ip(request)
    usuario = body.usuario.strip().lower()
    limitar("login_ip", ip, 10, 60)
    limitar("login_user", usuario, 8, 300)  # trava força bruta contra um usuário específico
    doc = keys.find_one({"cliente_usuario": usuario})
    if not confere_senha(body.senha, doc.get("cliente_senha_hash") if doc else None):
        registrar("login_cliente", ip, False, usuario=usuario, detalhe="usuário/senha errados")
        return resposta(False, "bad_login", "Usuário ou senha incorretos")
    return liberar_acesso(doc, body.hwid, ip, "login_cliente", usuario)


# ----------------------------------------------------------------------
# ROTAS DO ADMIN
# ----------------------------------------------------------------------
@app.post("/admin/login")
def admin_login(body: AdminLoginIn, request: Request):
    ip = client_ip(request)
    limitar("admin_login", ip, 5, 60)
    ok = hmac.compare_digest(body.senha.encode(), ADMIN_PASSWORD.encode())
    registrar("admin_login", ip, ok)
    if not ok:
        raise HTTPException(401, "Senha incorreta")
    return {"token": criar_token(), "expira_em_horas": TOKEN_HORAS}


@app.get("/admin")
def painel():
    return FileResponse(Path(__file__).parent / "static" / "admin.html")


@app.post("/create_key", dependencies=[Depends(exigir_admin)])
def create_key(body: CreateKeyIn, request: Request):
    agora_ = agora()
    doc = {
        "cliente_nome": body.cliente_nome.strip(),
        "cliente_usuario": body.cliente_usuario.strip().lower(),
        "cliente_senha_hash": hash_senha(body.cliente_senha),
        "hwid": (body.hwid or "").strip(),
        "status": "ativo",
        "criado_em": agora_,
        "expira_em": agora_ + timedelta(days=body.dias) if body.dias else None,
        "ultimo_login": None,
        "ip_ultimo_login": "",
    }
    for _ in range(5):
        doc["key"] = gerar_key()
        try:
            keys.insert_one(dict(doc))
            registrar("create_key", client_ip(request), True, doc["key"], doc["cliente_usuario"])
            return publico(doc)
        except DuplicateKeyError as e:
            if "cliente_usuario" in str(e):
                raise HTTPException(409, "Esse usuário já existe.")
            # colisão de key (raríssima): tenta outra
    raise HTTPException(500, "Não consegui gerar uma key única.")


@app.get("/list_keys", dependencies=[Depends(exigir_admin)])
def list_keys(q: str = ""):
    filtro = {}
    q = q.strip()[:60]
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        filtro = {"$or": [{"key": rx}, {"cliente_nome": rx}, {"cliente_usuario": rx}]}
    docs = keys.find(filtro).sort("criado_em", DESCENDING).limit(2000)
    return [publico(d) for d in docs]


def _achar_ou_404(key: str) -> dict:
    d = keys.find_one({"key": key.strip().upper()})
    if not d:
        raise HTTPException(404, "Key não encontrada")
    return d


@app.post("/block_key", dependencies=[Depends(exigir_admin)])
def block_key(body: BlockIn, request: Request):
    d = _achar_ou_404(body.key)
    novo = "bloqueado" if body.bloquear else "ativo"
    keys.update_one({"key": d["key"]}, {"$set": {"status": novo}})
    registrar("block_key", client_ip(request), True, d["key"], detalhe=novo)
    return publico(keys.find_one({"key": d["key"]}))


@app.post("/reset_hwid", dependencies=[Depends(exigir_admin)])
def reset_hwid(body: KeyIn, request: Request):
    d = _achar_ou_404(body.key)
    keys.update_one({"key": d["key"]}, {"$set": {"hwid": ""}})
    registrar("reset_hwid", client_ip(request), True, d["key"])
    return publico(keys.find_one({"key": d["key"]}))


@app.post("/reset_senha", dependencies=[Depends(exigir_admin)])
def reset_senha(body: ResetSenhaIn, request: Request):
    d = _achar_ou_404(body.key)
    nova = body.nova_senha or gerar_senha()
    keys.update_one({"key": d["key"]}, {"$set": {"cliente_senha_hash": hash_senha(nova)}})
    registrar("reset_senha", client_ip(request), True, d["key"])
    # a senha em texto puro é devolvida UMA vez, só aqui, para você passar ao cliente
    return {"key": d["key"], "nova_senha": nova}


@app.post("/delete_key", dependencies=[Depends(exigir_admin)])
def delete_key(body: KeyIn, request: Request):
    d = _achar_ou_404(body.key)
    keys.delete_one({"key": d["key"]})
    registrar("delete_key", client_ip(request), True, d["key"])
    return {"deleted": True}
