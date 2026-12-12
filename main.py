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
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel, Field
from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument
from pymongo.errors import BulkWriteError, DuplicateKeyError, PyMongoError

load_dotenv()

# ----------------------------------------------------------------------
# CONFIGURAÇÃO (tudo vem de variáveis de ambiente)
# ----------------------------------------------------------------------
MONGO_URI = os.getenv("MONGO_URI", "").strip()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
SECRET_KEY = os.getenv("SECRET_KEY", "") or secrets.token_hex(32)  # sem SECRET_KEY, o login do painel cai a cada reinício
DB_NAME = os.getenv("DB_NAME", "ivz")
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
# o site da loja (ivz-store.onrender.com) fica em outro endereço e precisa chamar a API
SITE_LOJA = os.getenv("SITE_LOJA", "https://ivz-store.onrender.com").rstrip("/")
if SITE_LOJA not in CORS_ORIGINS:
    CORS_ORIGINS.append(SITE_LOJA)
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"
DEBUG = os.getenv("DEBUG", "0") == "1"

# Loja (site com PIX do Mercado Pago). Sem MP_ACCESS_TOKEN a loja mostra os apps mas não vende.
MP_ACCESS_TOKEN = os.getenv("MP_ACCESS_TOKEN", "").strip()
# Endereço público desta API (o Mercado Pago avisa os pagamentos em BASE_URL/loja/webhook)
BASE_URL = os.getenv("BASE_URL", "https://ivz-keys-api.onrender.com").rstrip("/")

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
pedidos = db["pedidos"]   # vendas feitas pelo site (loja)
versoes = db["versoes"]   # versão mais nova de cada app (aviso de atualização)


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        keys.create_index([("key", ASCENDING)], unique=True)
        # usuário único POR PRODUTO (o mesmo nome pode existir no CLIP e no FiveM Fix, mas não 2x no mesmo produto).
        # Só vale quando a key já tem dono (keys geradas em lote ainda não têm usuário).
        idx = keys.index_information().get("cliente_usuario_1")
        if idx:
            keys.drop_index("cliente_usuario_1")          # índice antigo: usuário único em TODOS os produtos
        keys.create_index([("cliente_usuario", ASCENDING), ("produto", ASCENDING)], unique=True,
                          name="cliente_usuario_produto_1",
                          partialFilterExpression={"cliente_usuario": {"$type": "string"}})
        logs.create_index([("ts", ASCENDING)], expireAfterSeconds=90 * 24 * 3600)  # logs somem em 90 dias
        preparar_indices_loja()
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
def dias_pendentes(d: dict) -> Optional[int]:
    """O tempo da key só começa a contar no 1º uso. Devolve quantos dias ela ainda vai receber
    (None = vitalícia, ou já está contando)."""
    if d.get("ativada_em") or d.get("ultimo_login"):
        return None                                  # já foi usada
    if d.get("dias"):
        return int(d["dias"])
    # key gerada antes desta regra e nunca usada: recebe de volta o tempo cheio
    exp, criado = aware(d.get("expira_em")), aware(d.get("criado_em"))
    if exp and criado:
        return max(1, round((exp - criado).total_seconds() / 86400))
    return None


def ativar(d: dict) -> dict:
    """1º uso: começa a contar o tempo. `d` é a key como estava ANTES deste uso."""
    dias = dias_pendentes(d)
    if dias:
        momento = agora()
        keys.update_one({"key": d["key"], "ativada_em": None},     # só uma vez, mesmo com 2 pedidos juntos
                        {"$set": {"ativada_em": momento, "expira_em": momento + timedelta(days=dias)}})
    return keys.find_one({"key": d["key"]}) or d


def status_efetivo(d: dict) -> str:
    if d.get("status") == "bloqueado":
        return "bloqueado"
    if dias_pendentes(d):
        return "ativo"                               # ainda não usada: não vence
    exp = aware(d.get("expira_em"))
    if exp and agora() > exp:
        return "expirado"
    return "ativo"


def norm_produto(p) -> str:
    """Nome do produto padronizado (ex.: 'ivz clip ' -> 'IVZ CLIP'). Vazio = sem produto."""
    return re.sub(r"\s+", " ", (p or "").strip()).upper()[:40]


SEM_PRODUTO = [{"produto": {"$exists": False}}, {"produto": ""}, {"produto": None}]


def achar_por_usuario(usuario: str, produto: str = ""):
    """Acha a conta pelo usuário DENTRO do produto do app.
    1) exatamente esse produto; 2) key antiga ainda sem produto; 3) qualquer produto (a senha é conferida
    antes, então só serve para o app mostrar 'key de outro produto' em vez de 'senha errada')."""
    p = norm_produto(produto)
    if not p:                                    # app antigo que não manda produto: comportamento de antes
        return keys.find_one({"cliente_usuario": usuario})
    doc = keys.find_one({"cliente_usuario": usuario, "produto": p})
    if doc:
        return doc
    doc = keys.find_one({"cliente_usuario": usuario, "$or": SEM_PRODUTO})
    if doc:
        return doc
    return keys.find_one({"cliente_usuario": usuario})


def publico(d: dict) -> dict:
    pendente = dias_pendentes(d)
    exp = None if pendente else aware(d.get("expira_em"))
    return {
        "key": d["key"],
        "produto": d.get("produto") or "",
        "cliente_nome": d.get("cliente_nome", ""),
        "cliente_usuario": d.get("cliente_usuario", ""),
        "cliente_senha": MASCARA if d.get("cliente_senha_hash") else "",  # o hash nunca sai do servidor
        "hwid": d.get("hwid") or "",
        "status": status_efetivo(d),
        "criado_em": iso(d.get("criado_em")),
        "expira_em": iso(exp),
        "vitalicio": exp is None and not pendente,
        "dias_pendentes": pendente,   # key ainda não usada: o tempo não começou
        "ultimo_login": iso(d.get("ultimo_login")),
        "ip_ultimo_login": d.get("ip_ultimo_login") or "",
        "trocar_senha": bool(d.get("trocar_senha")),   # admin pediu para o cliente criar uma senha nova
    }


def resposta(valido: bool, codigo: str, mensagem: str, doc: Optional[dict] = None) -> dict:
    out = {"valid": valido, "code": codigo, "message": mensagem, "data": None}
    if valido and doc:
        exp = aware(doc.get("expira_em"))
        out["data"] = {
            "key": doc.get("key", ""),
            "produto": doc.get("produto") or "",
            "cliente": doc.get("cliente_nome", ""),
            "usuario": doc.get("cliente_usuario", ""),
            "vitalicio": exp is None,
            "expira_em": iso(exp),
            "dias_restantes": None if exp is None else max(0, (exp - agora()).days),
        }
    return out


def conferir_produto(doc: dict, produto: str):
    """
    Cada key vale para UM produto só.
      - key com produto definido: o app precisa mandar exatamente esse produto;
      - key antiga sem produto: fica presa ao 1º produto que a usar (gravação atômica).
    Devolve (ok, doc_atualizado).
    """
    pedido = norm_produto(produto)
    atual = norm_produto(doc.get("produto"))
    if atual:
        return pedido == atual, doc
    if not pedido:
        return True, doc            # key antiga + app antigo que ainda não manda produto: não quebra
    keys.update_one(
        {"key": doc["key"], "$or": [{"produto": {"$exists": False}}, {"produto": ""}, {"produto": None}]},
        {"$set": {"produto": pedido}},
    )
    novo = keys.find_one({"key": doc["key"]}) or doc
    return norm_produto(novo.get("produto")) == pedido, novo


def liberar_acesso(doc: dict, hwid: str, ip: str, tipo: str, usuario: str = "", produto: str = "") -> dict:
    """Regras comuns de /validate e /login_cliente: bloqueio, expiração, produto e HWID."""
    key = doc["key"]
    st = status_efetivo(doc)
    if st == "bloqueado":
        registrar(tipo, ip, False, key, usuario, "bloqueada")
        return resposta(False, "blocked", "Key bloqueada")
    if st == "expirado":
        registrar(tipo, ip, False, key, usuario, "expirada")
        return resposta(False, "expired", "Key expirada")

    ok, doc = conferir_produto(doc, produto)
    if not ok:
        registrar(tipo, ip, False, key, usuario, "produto diferente (%s)" % norm_produto(produto))
        return resposta(False, "wrong_product", "Essa key é de outro produto")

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

    doc = ativar(doc)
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
    produto: Optional[str] = Field(default=None, max_length=40)


class LoginClienteIn(BaseModel):
    usuario: str = Field(min_length=1, max_length=40)
    senha: str = Field(min_length=1, max_length=72)
    hwid: str = Field(min_length=8, max_length=128)
    produto: Optional[str] = Field(default=None, max_length=40)


class RegisterIn(BaseModel):
    usuario: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    senha: str = Field(min_length=6, max_length=72)
    key: str = Field(min_length=1, max_length=64)
    hwid: str = Field(min_length=8, max_length=128)
    produto: Optional[str] = Field(default=None, max_length=40)


class AdminLoginIn(BaseModel):
    senha: str = Field(min_length=1, max_length=200)


class CreateKeyIn(BaseModel):
    # nome, usuário e senha são opcionais: a key pode ser gerada "sozinha" e vinculada depois
    cliente_nome: Optional[str] = Field(default=None, max_length=80)
    cliente_usuario: Optional[str] = Field(default=None, max_length=40)
    cliente_senha: Optional[str] = Field(default=None, max_length=72)
    dias: Optional[int] = Field(default=None, ge=1, le=3650)  # vazio/null = vitalício
    hwid: Optional[str] = Field(default=None, max_length=128)
    produto: Optional[str] = Field(default=None, max_length=40)


class CreateKeysIn(BaseModel):
    quantidade: int = Field(ge=1, le=1000)
    dias: Optional[int] = Field(default=None, ge=1, le=3650)  # vazio/null = vitalício
    produto: Optional[str] = Field(default=None, max_length=40)


class ProdutoIn(BaseModel):
    key: str = Field(min_length=1, max_length=64)
    produto: str = Field(default="", max_length=40)


class KeyIn(BaseModel):
    key: str = Field(min_length=1, max_length=64)


class BlockIn(KeyIn):
    bloquear: bool = True  # False = desbloquear


class StatusClienteIn(BaseModel):
    usuario: str = Field(min_length=1, max_length=40)
    hwid: str = Field(min_length=8, max_length=128)
    produto: Optional[str] = Field(default=None, max_length=40)


class TrocarSenhaClienteIn(StatusClienteIn):
    nova_senha: str = Field(min_length=6, max_length=72)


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
    return liberar_acesso(doc, body.hwid, ip, "validate", produto=body.produto or "")


def troca_pendente(doc: Optional[dict], hwid: str, produto: str) -> bool:
    """
    O admin pediu para este cliente criar uma senha nova (botão "Alterar senha" do gerador).
    Só vale no PC do próprio cliente (mesmo HWID da key) ou se o HWID foi resetado junto,
    e só no produto certo e com a key ativa.
    """
    if not doc or not doc.get("trocar_senha") or not doc.get("cliente_usuario"):
        return False
    if status_efetivo(doc) != "ativo":
        return False
    atual = norm_produto(doc.get("produto"))
    if atual and norm_produto(produto) and atual != norm_produto(produto):
        return False
    h = (doc.get("hwid") or "").strip()
    return not h or h == hwid.strip()


@app.post("/status_cliente")
def status_cliente(body: StatusClienteIn, request: Request):
    """O app pergunta ao abrir: este cliente precisa criar uma senha nova?"""
    ip = client_ip(request)
    limitar("status_ip", ip, 20, 60)
    usuario = body.usuario.strip().lower()
    doc = achar_por_usuario(usuario, body.produto or "")
    return {"trocar_senha": troca_pendente(doc, body.hwid, body.produto or "")}


@app.post("/trocar_senha_cliente")
def trocar_senha_cliente(body: TrocarSenhaClienteIn, request: Request):
    """O cliente cria a senha nova (só quando o admin pediu). Já devolve o acesso liberado."""
    ip = client_ip(request)
    limitar("trocar_ip", ip, 5, 60)
    usuario = body.usuario.strip().lower()
    limitar("trocar_user", usuario, 5, 300)
    doc = achar_por_usuario(usuario, body.produto or "")
    if not troca_pendente(doc, body.hwid, body.produto or ""):
        registrar("trocar_senha", ip, False, doc["key"] if doc else "", usuario, "sem troca pendente")
        return resposta(False, "no_change_pending", "Não há troca de senha pendente para esta conta.")
    novo_hash = hash_senha(body.nova_senha)
    # grava só se a troca ainda está pendente (evita duas trocas ao mesmo tempo)
    r = keys.update_one({"key": doc["key"], "trocar_senha": True},
                        {"$set": {"cliente_senha_hash": novo_hash}, "$unset": {"trocar_senha": ""}})
    if r.matched_count == 0:
        return resposta(False, "no_change_pending", "Não há troca de senha pendente para esta conta.")
    registrar("trocar_senha", ip, True, doc["key"], usuario)
    return liberar_acesso(keys.find_one({"key": doc["key"]}), body.hwid, ip, "login_cliente", usuario, body.produto or "")


@app.post("/login_cliente")
def login_cliente(body: LoginClienteIn, request: Request):
    ip = client_ip(request)
    usuario = body.usuario.strip().lower()
    limitar("login_ip", ip, 10, 60)
    limitar("login_user", usuario, 8, 300)  # trava força bruta contra um usuário específico
    doc = achar_por_usuario(usuario, body.produto or "")
    if troca_pendente(doc, body.hwid, body.produto or ""):
        # o admin pediu senha nova: o app abre a tela "Crie sua nova senha" (a senha antiga não vale mais)
        registrar("login_cliente", ip, False, doc["key"], usuario, "troca de senha pendente")
        return resposta(False, "must_change_password", "Crie uma nova senha para continuar.")
    if not confere_senha(body.senha, doc.get("cliente_senha_hash") if doc else None):
        registrar("login_cliente", ip, False, usuario=usuario, detalhe="usuário/senha errados")
        return resposta(False, "bad_login", "Usuário ou senha incorretos")
    return liberar_acesso(doc, body.hwid, ip, "login_cliente", usuario, body.produto or "")


@app.post("/register_cliente")
def register_cliente(body: RegisterIn, request: Request):
    """Cliente cria a conta (usuário + senha) usando uma key ainda sem dono."""
    ip = client_ip(request)
    limitar("register", ip, 5, 60)
    usuario = body.usuario.strip().lower()
    key = body.key.strip().upper()
    hwid = body.hwid.strip()

    doc = keys.find_one({"key": key})
    if not doc:
        registrar("register", ip, False, key, usuario, "key inexistente")
        return resposta(False, "invalid", "Key inválida")
    st = status_efetivo(doc)
    if st == "bloqueado":
        registrar("register", ip, False, key, usuario, "bloqueada")
        return resposta(False, "blocked", "Key bloqueada")
    if st == "expirado":
        registrar("register", ip, False, key, usuario, "expirada")
        return resposta(False, "expired", "Key expirada")
    if doc.get("cliente_usuario"):
        registrar("register", ip, False, key, usuario, "key já registrada")
        return resposta(False, "key_registered", "Essa key já foi registrada. Use Entrar.")
    ok, doc = conferir_produto(doc, body.produto or "")
    if not ok:
        registrar("register", ip, False, key, usuario, "produto diferente (%s)" % norm_produto(body.produto))
        return resposta(False, "wrong_product", "Essa key é de outro produto")
    if doc.get("hwid") and doc["hwid"] != hwid:
        registrar("register", ip, False, key, usuario, "hwid diferente")
        return resposta(False, "hwid_mismatch", "Key já usada em outro PC")
    p_reg = norm_produto(doc.get("produto") or body.produto)
    filtro_user = {"cliente_usuario": usuario, "produto": p_reg} if p_reg else {"cliente_usuario": usuario}
    if keys.find_one(filtro_user, {"_id": 1}):
        registrar("register", ip, False, key, usuario, "usuário já existe")
        return resposta(False, "user_taken", "Esse usuário já existe. Escolha outro.")

    campos = {
        "cliente_usuario": usuario,
        "cliente_senha_hash": hash_senha(body.senha),
        "hwid": hwid,
        "ultimo_login": agora(),
        "ip_ultimo_login": ip,
    }
    if not (doc.get("cliente_nome") or "").strip():
        campos["cliente_nome"] = body.usuario.strip()
    try:
        # só grava se a key continua sem dono (evita 2 registros ao mesmo tempo)
        r = keys.update_one({"key": key, "cliente_usuario": {"$in": [None, ""]}}, {"$set": campos})
    except DuplicateKeyError:
        registrar("register", ip, False, key, usuario, "usuário já existe")
        return resposta(False, "user_taken", "Esse usuário já existe. Escolha outro.")
    if r.matched_count == 0:
        registrar("register", ip, False, key, usuario, "key já registrada")
        return resposta(False, "key_registered", "Essa key já foi registrada. Use Entrar.")

    ativado = ativar(doc)   # doc = como estava antes do registro
    registrar("register", ip, True, key, usuario)
    return resposta(True, "ok", "Conta criada! Agora é só entrar.", ativado)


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


def _novo_doc(dias, nome="", usuario="", senha="", hwid="", produto=""):
    agora_ = agora()
    doc = {
        "cliente_nome": (nome or "").strip(),
        "produto": norm_produto(produto),
        "hwid": (hwid or "").strip(),
        "status": "ativo",
        "criado_em": agora_,
        "dias": dias or None,        # o tempo só começa a contar no 1º uso (ver ativar)
        "ativada_em": None,
        "expira_em": None,
        "ultimo_login": None,
        "ip_ultimo_login": "",
    }
    if usuario:
        doc["cliente_usuario"] = usuario
        doc["cliente_senha_hash"] = hash_senha(senha)
    return doc


@app.post("/create_key", dependencies=[Depends(exigir_admin)])
def create_key(body: CreateKeyIn, request: Request):
    usuario = (body.cliente_usuario or "").strip().lower()
    senha = body.cliente_senha or ""
    if usuario:
        if not re.fullmatch(r"[a-z0-9_.-]{3,40}", usuario):
            raise HTTPException(422, "Usuário inválido (3 a 40 letras, números, _ . -).")
        if len(senha) < 6:
            raise HTTPException(422, "A senha precisa ter pelo menos 6 caracteres.")
    elif senha:
        raise HTTPException(422, "Informe o usuário junto com a senha.")
    doc = _novo_doc(body.dias, body.cliente_nome, usuario, senha, body.hwid, body.produto)
    for _ in range(5):
        doc["key"] = gerar_key()
        try:
            keys.insert_one(dict(doc))
            registrar("create_key", client_ip(request), True, doc["key"], usuario)
            return publico(doc)
        except DuplicateKeyError as e:
            if "cliente_usuario" in str(e):
                raise HTTPException(409, "Esse usuário já existe.")
            # colisão de key (raríssima): tenta outra
    raise HTTPException(500, "Não consegui gerar uma key única.")


@app.post("/create_keys", dependencies=[Depends(exigir_admin)])
def create_keys(body: CreateKeysIn, request: Request):
    """Gera várias keys sem usuário (o cliente é vinculado depois)."""
    pendentes = [_novo_doc(body.dias, produto=body.produto) for _ in range(body.quantidade)]
    criadas = []
    for _ in range(5):
        for d in pendentes:
            d["key"] = gerar_key()
        try:
            keys.insert_many([dict(d) for d in pendentes], ordered=False)
            criadas += pendentes
            pendentes = []
            break
        except BulkWriteError as e:  # colisão de key (raríssima): refaz só as que falharam
            falhas = {w["index"] for w in e.details.get("writeErrors", [])}
            criadas += [d for i, d in enumerate(pendentes) if i not in falhas]
            pendentes = [d for i, d in enumerate(pendentes) if i in falhas]
    registrar("create_keys", client_ip(request), not pendentes, detalhe="%d key(s)" % len(criadas))
    if pendentes:
        raise HTTPException(500, "Só consegui gerar %d key(s)." % len(criadas))
    return [publico(d) for d in criadas]


@app.get("/list_keys", dependencies=[Depends(exigir_admin)])
def list_keys(q: str = ""):
    filtro = {}
    q = q.strip()[:60]
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        filtro = {"$or": [{"key": rx}, {"cliente_nome": rx}, {"cliente_usuario": rx}, {"produto": rx}]}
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
    if not d.get("cliente_usuario"):
        raise HTTPException(400, "Essa key ainda não tem usuário vinculado.")
    nova = body.nova_senha or gerar_senha()
    keys.update_one({"key": d["key"]}, {"$set": {"cliente_senha_hash": hash_senha(nova)}})
    registrar("reset_senha", client_ip(request), True, d["key"])
    # a senha em texto puro é devolvida UMA vez, só aqui, para você passar ao cliente
    return {"key": d["key"], "nova_senha": nova}


@app.post("/exigir_troca_senha", dependencies=[Depends(exigir_admin)])
def exigir_troca_senha(body: KeyIn, request: Request):
    """Botão "Alterar senha" do gerador: na próxima vez que abrir o app, o cliente cria uma senha nova."""
    d = _achar_ou_404(body.key)
    if not d.get("cliente_usuario"):
        raise HTTPException(400, "Essa key ainda não tem usuário vinculado.")
    keys.update_one({"key": d["key"]}, {"$set": {"trocar_senha": True}})
    registrar("exigir_troca_senha", client_ip(request), True, d["key"])
    return publico(keys.find_one({"key": d["key"]}))


@app.post("/cancelar_troca_senha", dependencies=[Depends(exigir_admin)])
def cancelar_troca_senha(body: KeyIn, request: Request):
    d = _achar_ou_404(body.key)
    keys.update_one({"key": d["key"]}, {"$unset": {"trocar_senha": ""}})
    registrar("cancelar_troca_senha", client_ip(request), True, d["key"])
    return publico(keys.find_one({"key": d["key"]}))


@app.post("/set_produto", dependencies=[Depends(exigir_admin)])
def set_produto(body: ProdutoIn, request: Request):
    """Define/troca o produto de uma key (ex.: marcar keys antigas)."""
    d = _achar_ou_404(body.key)
    keys.update_one({"key": d["key"]}, {"$set": {"produto": norm_produto(body.produto)}})
    registrar("set_produto", client_ip(request), True, d["key"], detalhe=norm_produto(body.produto) or "(nenhum)")
    return publico(keys.find_one({"key": d["key"]}))


@app.post("/delete_key", dependencies=[Depends(exigir_admin)])
def delete_key(body: KeyIn, request: Request):
    d = _achar_ou_404(body.key)
    keys.delete_one({"key": d["key"]})
    registrar("delete_key", client_ip(request), True, d["key"])
    return {"deleted": True}


# ---------- atualizações dos apps ----------
# Os instaladores só podem vir deste repositório: os apps também conferem este endereço.
URL_DOWNLOADS = "https://github.com/ivensano-code/ivz-downloads/releases/download/"


class VersaoIn(BaseModel):
    produto: str = Field(min_length=1, max_length=40)
    versao: str = Field(pattern=r"^\d{1,4}(\.\d{1,4}){1,3}$")
    url: str = Field(max_length=300)
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    tamanho: int = Field(gt=0)
    notas: str = Field(default="", max_length=1000)
    obrigatoria: bool = False


@app.get("/versao")
def versao_atual(request: Request, produto: str = ""):
    limitar("versao", client_ip(request), 60, 60)
    try:
        d = versoes.find_one({"_id": norm_produto(produto)})
    except PyMongoError:
        raise HTTPException(503, "Banco indisponível.")
    if not d:
        return {"versao": None}
    return {k: d.get(k) for k in ("versao", "url", "sha256", "tamanho", "notas", "obrigatoria")}


@app.post("/admin/versao", dependencies=[Depends(exigir_admin)])
def publicar_versao(body: VersaoIn):
    if not body.url.startswith(URL_DOWNLOADS) or ".." in body.url:
        raise HTTPException(422, "O instalador precisa estar no repositório ivz-downloads.")
    produto = norm_produto(body.produto)
    doc = {"versao": body.versao, "url": body.url, "sha256": body.sha256.lower(), "tamanho": body.tamanho,
           "notas": body.notas.strip(), "obrigatoria": body.obrigatoria, "publicado_em": agora()}
    try:
        versoes.update_one({"_id": produto}, {"$set": doc}, upsert=True)
    except PyMongoError:
        raise HTTPException(503, "Banco indisponível.")
    log.info("versão publicada: %s %s", produto, body.versao)
    return {"ok": True, "produto": produto, "versao": body.versao}


# ----------------------------------------------------------------------
# LOJA (site IVZ STORE com contas, carrinho e PIX do Mercado Pago)
#   O cliente cria a conta no site (usuário + e-mail + senha), coloca os apps
#   no carrinho e paga UM PIX. Quando o Mercado Pago confirma, a API cria uma
#   licença por app, com o MESMO usuário e senha da conta do site.
#   Preço e produto vêm SEMPRE daqui (nunca do navegador).
# ----------------------------------------------------------------------
import hashlib
import json
import urllib.error
import urllib.request
from typing import List


# id usado no site -> produto (igual ao que o app manda no login), preço e download
CATALOGO = {
    "clip":      {"produto": "IVZ CLIP",      "preco": 50.00, "download": os.getenv("DOWNLOAD_CLIP", "")},
    "reduct":    {"produto": "IVZ REDUCT",    "preco": 50.00, "download": os.getenv("DOWNLOAD_REDUCT", "")},
    "storage":   {"produto": "IVZ STORAGE",   "preco": 50.00, "download": os.getenv("DOWNLOAD_STORAGE", "")},
    "vozia":     {"produto": "IVZ VOZ IA",    "preco": 50.00, "download": os.getenv("DOWNLOAD_VOZIA", "")},
    "crosshair": {"produto": "IVZ CROSSHAIR", "preco": 50.00, "download": os.getenv("DOWNLOAD_CROSSHAIR", "")},
    "fivemfix":  {"produto": "IVZ FIVEM FIX", "preco": 50.00, "download": os.getenv("DOWNLOAD_FIVEMFIX", "")},
}
ID_DO_PRODUTO = {v["produto"]: k for k, v in CATALOGO.items()}
MP_API = "https://api.mercadopago.com"
SESSAO_DIAS = 30
MAX_AVATAR = 90_000          # tamanho máximo da foto (o site já reduz para 160x160)
RX_USUARIO = r"[a-z0-9_.-]{3,20}"
RX_EMAIL = r"[^@\s]+@[^@\s]+\.[^@\s]+"
RX_AVATAR = r"data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+"

contas = db["contas_site"]    # contas do site (login da loja)
sessoes = db["sessoes_site"]  # logins abertos (somem sozinhos quando vencem)


def preparar_indices_loja():
    pedidos.create_index([("mp_id", ASCENDING)])
    pedidos.create_index([("conta_id", ASCENDING)])
    contas.create_index([("usuario", ASCENDING)], unique=True)
    contas.create_index([("email", ASCENDING)], unique=True)
    sessoes.create_index([("expira_em", ASCENDING)], expireAfterSeconds=0)
    keys.create_index([("conta_id", ASCENDING)])


# ---------- modelos ----------
class RegistrarIn(BaseModel):
    usuario: str = Field(min_length=3, max_length=20)
    email: str = Field(min_length=5, max_length=120)
    senha: str = Field(min_length=6, max_length=72)


class EntrarIn(BaseModel):
    login: str = Field(min_length=1, max_length=120)   # usuário ou e-mail
    senha: str = Field(min_length=1, max_length=72)


class PerfilIn(BaseModel):
    nome: Optional[str] = Field(default=None, max_length=30)
    avatar: Optional[str] = Field(default=None, max_length=MAX_AVATAR)   # "" = tirar a foto


class SenhaSiteIn(BaseModel):
    atual: str = Field(min_length=1, max_length=72)
    nova: str = Field(min_length=6, max_length=72)


class CarrinhoIn(BaseModel):
    itens: List[str] = Field(min_length=1, max_length=20)


# ---------- sessão (login do site) ----------
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def criar_sessao(conta_id: str) -> str:
    token = secrets.token_urlsafe(32)
    sessoes.insert_one({"_id": _hash_token(token), "conta_id": conta_id,
                        "criado_em": agora(), "expira_em": agora() + timedelta(days=SESSAO_DIAS)})
    return token


def conta_logada(authorization: str = Header(default="")) -> dict:
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 100:
        raise HTTPException(401, "Entre na sua conta para continuar.")
    s = sessoes.find_one({"_id": _hash_token(token)})
    if not s or aware(s["expira_em"]) < agora():
        raise HTTPException(401, "Sua sessão expirou. Entre de novo.")
    c = contas.find_one({"_id": s["conta_id"]})
    if not c:
        raise HTTPException(401, "Entre na sua conta para continuar.")
    c["_sessao"] = s["_id"]
    return c


def perfil(c: dict) -> dict:
    return {"usuario": c["usuario"], "email": c["email"], "nome": c.get("nome") or c["usuario"],
            "avatar": c.get("avatar") or "", "criado_em": iso(c.get("criado_em"))}


def produtos_da_conta(c: dict) -> list:
    out = []
    for k in keys.find({"conta_id": c["_id"]}).sort("criado_em", ASCENDING):
        pid = ID_DO_PRODUTO.get(k.get("produto"), "")
        out.append({"id": pid, "produto": k.get("produto", ""), "usuario_app": k.get("cliente_usuario", ""),
                    "status": status_efetivo(k), "desde": iso(k.get("criado_em")),
                    "download": CATALOGO.get(pid, {}).get("download", "")})
    return out


def resposta_login(c: dict) -> dict:
    return {"token": criar_sessao(c["_id"]), "conta": perfil(c), "produtos": produtos_da_conta(c)}


# ---------- Mercado Pago ----------
def mercado_pago(metodo: str, caminho: str, corpo: Optional[dict] = None, idem: str = "") -> dict:
    """Chama a API do Mercado Pago. Levanta HTTPException 502 se der erro."""
    dados = json.dumps(corpo).encode() if corpo is not None else None
    req = urllib.request.Request(MP_API + caminho, data=dados, method=metodo)
    req.add_header("Authorization", "Bearer " + MP_ACCESS_TOKEN)
    req.add_header("Content-Type", "application/json")
    if idem:
        req.add_header("X-Idempotency-Key", idem)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        log.error("Mercado Pago %s %s -> %s %s", metodo, caminho, e.code, e.read()[:300])
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        log.error("Mercado Pago %s %s -> %s", metodo, caminho, e)
    raise HTTPException(502, "O Mercado Pago não respondeu. Tente de novo em instantes.")


def entregar(pedido: dict) -> dict:
    """Pagamento aprovado: cria uma licença por app do carrinho. Seguro contra entrega dupla."""
    p = pedidos.find_one_and_update({"_id": pedido["_id"], "status": "pendente"},
                                    {"$set": {"status": "entregando"}},
                                    return_document=ReturnDocument.AFTER)
    if not p:
        return pedidos.find_one({"_id": pedido["_id"]}) or pedido   # outra chamada já entregou
    conta = contas.find_one({"_id": p.get("conta_id")}) if p.get("conta_id") else None
    if not conta or not p.get("itens"):
        pedidos.update_one({"_id": p["_id"]}, {"$set": {"status": "erro_entrega"}})
        registrar("loja_entrega", "-", False, detalhe="pedido sem conta/itens %s" % p["_id"][:8])
        return pedidos.find_one({"_id": p["_id"]})

    entregues, falhou = [], False
    for item in p["itens"]:
        produto = item["produto"]
        ja = keys.find_one({"conta_id": conta["_id"], "produto": produto})
        if ja:   # já tinha esse app (pagou 2x): não duplica
            entregues.append({"id": item["id"], "produto": produto, "usuario_app": ja["cliente_usuario"], "key": ja["key"]})
            continue
        feito = None
        for tentativa in range(8):
            usuario = conta["usuario"] if tentativa == 0 else conta["usuario"][:16] + str(secrets.randbelow(9000) + 1000)
            doc = _novo_doc(None, nome=(usuario + " (" + conta["email"] + ")")[:80], produto=produto)
            doc.update({"key": gerar_key(), "cliente_usuario": usuario,
                        "cliente_senha_hash": conta["senha_hash"],   # mesma senha do site
                        "email": conta["email"], "conta_id": conta["_id"], "origem": "site", "pedido": p["_id"]})
            try:
                keys.insert_one(doc)
                feito = {"id": item["id"], "produto": produto, "usuario_app": usuario, "key": doc["key"]}
                break
            except DuplicateKeyError:
                continue   # nome já usado nesse app (cliente antigo do Gerador): tenta com números
        if feito:
            entregues.append(feito)
            registrar("loja_entrega", "-", True, feito["key"], feito["usuario_app"], produto)
        else:
            falhou = True
            registrar("loja_entrega", "-", False, usuario=conta["usuario"], detalhe="não criei %s" % produto)
    pedidos.update_one({"_id": p["_id"]}, {"$set": {
        "status": "erro_entrega" if falhou else "pago", "pago_em": agora(), "entregues": entregues}})
    return pedidos.find_one({"_id": p["_id"]})


def conferir_pagamento(pedido: dict) -> dict:
    """Pergunta ao Mercado Pago como está o PIX deste pedido e entrega se foi pago."""
    if pedido.get("status") != "pendente":
        return pedido
    pg = mercado_pago("GET", "/v1/payments/%s" % pedido["mp_id"])
    pedidos.update_one({"_id": pedido["_id"]}, {"$set": {"conferido_em": agora(), "mp_status": pg.get("status")}})
    aprovado = (pg.get("status") == "approved"
                and pg.get("external_reference") == pedido["_id"]
                and abs(float(pg.get("transaction_amount") or 0) - pedido["valor"]) < 0.01)
    if aprovado:
        return entregar(pedido)
    if pg.get("status") in ("cancelled", "rejected", "refunded", "charged_back"):
        pedidos.update_one({"_id": pedido["_id"], "status": "pendente"}, {"$set": {"status": "cancelado"}})
    return pedidos.find_one({"_id": pedido["_id"]}) or pedido


# ---------- rotas: catálogo e conta ----------
@app.get("/loja/api/catalogo")
def loja_catalogo():
    return {"vendendo": bool(MP_ACCESS_TOKEN),
            "apps": {k: {"produto": v["produto"], "preco": v["preco"]} for k, v in CATALOGO.items()}}


@app.post("/loja/api/conta/registrar")
def loja_registrar(body: RegistrarIn, request: Request):
    ip = client_ip(request)
    limitar("loja_registro", ip, 10, 600)
    usuario = body.usuario.strip().lower()
    email = body.email.strip().lower()
    if not re.fullmatch(RX_USUARIO, usuario):
        raise HTTPException(422, "Usuário: de 3 a 20 letras ou números, sem espaço.")
    if not re.fullmatch(RX_EMAIL, email):
        raise HTTPException(422, "Digite um e-mail válido.")
    # o usuário do site vira o login nos apps: não pode bater com cliente antigo do Gerador
    if contas.find_one({"usuario": usuario}, {"_id": 1}) or keys.find_one({"cliente_usuario": usuario}, {"_id": 1}):
        raise HTTPException(409, "Esse usuário já existe. Escolha outro.")
    if contas.find_one({"email": email}, {"_id": 1}):
        raise HTTPException(409, "Esse e-mail já tem conta. Use Entrar.")
    c = {"_id": secrets.token_hex(12), "usuario": usuario, "email": email, "nome": body.usuario.strip(),
         "senha_hash": hash_senha(body.senha), "avatar": "", "criado_em": agora(), "ip": ip}
    try:
        contas.insert_one(c)
    except DuplicateKeyError:
        raise HTTPException(409, "Esse usuário ou e-mail já tem conta.")
    registrar("loja_registro", ip, True, usuario=usuario)
    return resposta_login(c)


@app.post("/loja/api/conta/entrar")
def loja_entrar(body: EntrarIn, request: Request):
    ip = client_ip(request)
    limitar("loja_login_ip", ip, 10, 60)
    login = body.login.strip().lower()
    limitar("loja_login_user", login, 8, 300)
    c = contas.find_one({"email": login} if "@" in login else {"usuario": login})
    if not confere_senha(body.senha, c.get("senha_hash") if c else None):
        registrar("loja_login", ip, False, usuario=login)
        raise HTTPException(401, "Usuário ou senha incorretos.")
    registrar("loja_login", ip, True, usuario=c["usuario"])
    return resposta_login(c)


@app.post("/loja/api/conta/sair")
def loja_sair(c: dict = Depends(conta_logada)):
    sessoes.delete_one({"_id": c["_sessao"]})
    return {"ok": True}


@app.get("/loja/api/conta/eu")
def loja_eu(c: dict = Depends(conta_logada)):
    return {"conta": perfil(c), "produtos": produtos_da_conta(c)}


@app.post("/loja/api/conta/perfil")
def loja_perfil(body: PerfilIn, c: dict = Depends(conta_logada)):
    mud = {}
    if body.nome is not None:
        nome = re.sub(r"\s+", " ", body.nome).strip()
        mud["nome"] = nome or c["usuario"]
    if body.avatar is not None:
        if body.avatar and not re.fullmatch(RX_AVATAR, body.avatar):
            raise HTTPException(422, "Foto inválida. Use uma imagem JPG, PNG ou WEBP.")
        mud["avatar"] = body.avatar
    if mud:
        contas.update_one({"_id": c["_id"]}, {"$set": mud})
    return {"conta": perfil(contas.find_one({"_id": c["_id"]}))}


@app.post("/loja/api/conta/senha")
def loja_senha(body: SenhaSiteIn, request: Request, c: dict = Depends(conta_logada)):
    limitar("loja_senha", c["_id"], 5, 300)
    if not confere_senha(body.atual, c.get("senha_hash")):
        raise HTTPException(400, "A senha atual está errada.")
    novo = hash_senha(body.nova)
    contas.update_one({"_id": c["_id"]}, {"$set": {"senha_hash": novo}})
    # a senha dos apps comprados acompanha a do site
    keys.update_many({"conta_id": c["_id"]}, {"$set": {"cliente_senha_hash": novo}, "$unset": {"trocar_senha": ""}})
    # derruba os outros logins abertos (outros PCs/celulares)
    sessoes.delete_many({"conta_id": c["_id"], "_id": {"$ne": c["_sessao"]}})
    registrar("loja_senha", client_ip(request), True, usuario=c["usuario"])
    return {"ok": True}


# ---------- rotas: compra ----------
@app.post("/loja/api/criar_pagamento")
def loja_criar_pagamento(body: CarrinhoIn, request: Request, c: dict = Depends(conta_logada)):
    ip = client_ip(request)
    limitar("loja_pix_ip", ip, 10, 300)
    limitar("loja_pix_conta", c["_id"], 6, 300)
    if not MP_ACCESS_TOKEN:
        raise HTTPException(503, "As vendas pelo site ainda não foram liberadas. Chame no Discord.")
    ids = []
    for i in body.itens:
        i = i.strip().lower()
        if i not in CATALOGO:
            raise HTTPException(404, "Um dos apps do carrinho não existe mais.")
        if i not in ids:
            ids.append(i)
    meus = {p["id"] for p in produtos_da_conta(c)}
    repetidos = [CATALOGO[i]["produto"] for i in ids if i in meus]
    if repetidos:
        raise HTTPException(409, "Você já tem: " + ", ".join(repetidos) + ". Tire do carrinho.")
    itens = [{"id": i, "produto": CATALOGO[i]["produto"], "preco": CATALOGO[i]["preco"]} for i in ids]
    valor = round(sum(x["preco"] for x in itens), 2)

    pedido_id = secrets.token_urlsafe(24)
    pg = mercado_pago("POST", "/v1/payments", {
        "transaction_amount": valor,
        "description": ("IVZ STORE - " + ", ".join(x["produto"] for x in itens))[:250],
        "payment_method_id": "pix",
        "payer": {"email": c["email"]},
        "external_reference": pedido_id,
        "notification_url": BASE_URL + "/loja/api/webhook",
    }, idem=pedido_id)
    pix = (pg.get("point_of_interaction") or {}).get("transaction_data") or {}
    if not pg.get("id") or not pix.get("qr_code"):
        log.error("Resposta do Mercado Pago sem PIX: status=%s", pg.get("status"))
        raise HTTPException(502, "Não consegui gerar o PIX. Tente de novo.")
    pedidos.insert_one({
        "_id": pedido_id, "mp_id": str(pg["id"]), "conta_id": c["_id"], "usuario": c["usuario"],
        "email": c["email"], "itens": itens, "valor": valor, "status": "pendente", "criado_em": agora(), "ip": ip,
    })
    registrar("loja_pix", ip, True, usuario=c["usuario"], detalhe=", ".join(x["produto"] for x in itens))
    return {"id": pedido_id, "valor": valor, "copia_cola": pix["qr_code"], "qr_base64": pix.get("qr_code_base64", "")}


@app.get("/loja/api/status/{pedido_id}")
def loja_status(pedido_id: str, request: Request, c: dict = Depends(conta_logada)):
    limitar("loja_status", client_ip(request), 60, 60)
    pedido = pedidos.find_one({"_id": pedido_id[:64], "conta_id": c["_id"]})
    if not pedido:
        raise HTTPException(404, "Pedido não encontrado.")
    ultimo = aware(pedido.get("conferido_em"))
    if pedido["status"] == "pendente" and (not ultimo or (agora() - ultimo).total_seconds() >= 4):
        pedido = conferir_pagamento(pedido)
    if pedido["status"] not in ("pago", "erro_entrega"):
        return {"pago": False, "status": pedido["status"]}
    return {"pago": True, "status": pedido["status"],
            "itens": [{"id": e["id"], "produto": e["produto"], "usuario_app": e["usuario_app"],
                       "download": CATALOGO.get(e["id"], {}).get("download", "")}
                      for e in pedido.get("entregues", [])]}


@app.post("/loja/api/webhook")
async def loja_webhook(request: Request):
    """O Mercado Pago avisa aqui quando um pagamento muda. Nunca confiamos no aviso: perguntamos ao MP."""
    limitar("loja_webhook", client_ip(request), 120, 60)
    mp_id = request.query_params.get("data.id") or request.query_params.get("id") or ""
    try:
        corpo = await request.json()
        mp_id = str((corpo.get("data") or {}).get("id") or mp_id)
    except Exception:
        pass
    if mp_id.isdigit():
        pedido = pedidos.find_one({"mp_id": mp_id})
        if pedido:
            try:
                conferir_pagamento(pedido)
            except HTTPException:
                pass   # o MP tenta de novo, e o site também confere sozinho
    return {"ok": True}


# o site agora mora em ivz-store.onrender.com: o endereço antigo /loja manda o cliente para lá
# (precisa vir DEPOIS das rotas /loja/api)
@app.get("/loja", include_in_schema=False)
@app.get("/loja/{resto:path}", include_in_schema=False)
def loja_mudou(resto: str = ""):
    if resto.startswith("api/"):
        raise HTTPException(404, "Não encontrado")
    return RedirectResponse(SITE_LOJA + "/", status_code=302)
