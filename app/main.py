"""教材用の架空サービス「書類メール送信デモ」（main：脆弱構成）。

見積書・請求書などの書類を、取引先へメールで送る小さなサービスです。
誰でも新規登録でき、登録したアカウントで書類のメール送信機能を使えます。
送信されるメールは、すべてサービス共通の送信専用アドレスから届きます。

このブランチは演習用の脆弱構成です。新規登録・送信量・送信内容・運用（停止と記録）に
関する抑止が送信経路に組み込まれていません（教材用の仮定であり、実在サービスの実装ではありません）。
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")

SERVICE_ID = "jusnity-docmail-lab"
VARIANT = "vulnerable-main"
SENDER_ADDRESS = "noreply@docmail-lab.example.invalid"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}")
DOC_KIND_LABEL = {"quote": "見積書", "invoice": "請求書", "delivery": "納品書"}

logger = logging.getLogger("docmail_lab")
app = FastAPI(title="Document Mail Demo Service", docs_url=None, redoc_url=None, openapi_url=None)


class SignupIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    company_name: str = Field(min_length=1, max_length=80)
    contact_name: str = Field(min_length=1, max_length=40)


class VerifyIn(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class SendIn(BaseModel):
    to: list[str] = Field(min_length=1, max_length=1000)
    subject: str = Field(min_length=1, max_length=120)
    message: str = Field(default="", max_length=2000)


@app.exception_handler(psycopg.errors.UniqueViolation)
async def handle_unique(_request: Request, _exc: psycopg.Error):
    return JSONResponse(status_code=409, content={"detail": "email_already_registered"})


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def client_ip(request: Request) -> str:
    # ゲートウェイ（nginx）が X-Real-IP を上書きして渡す
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")


def valid_email(value: str) -> bool:
    return bool(EMAIL_RE.fullmatch(value))


def one_line(value: str) -> str:
    # 件名などヘッダーに入る値から改行を取り除く（メールヘッダ・インジェクション対策は両ブランチ共通）
    return re.sub(r"[\r\n\t]+", " ", value).strip()


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, email, company_name, contact_name, email_verified,
                   verify_code_sha256, trust_level, status
            FROM lab_accounts WHERE api_token_sha256 = %s
            """,
            (sha256_hex(token),),
        )
        return cur.fetchone()


def require_admin(x_admin_token: Optional[str]) -> bool:
    if not ADMIN_TOKEN or not x_admin_token:
        return False
    return hmac.compare_digest(x_admin_token.encode("utf-8"), ADMIN_TOKEN.encode("utf-8"))


def enqueue_mail(cur, account_id: int, doc_id: Optional[int], kind: str, to_addr: str, subject: str, body: str) -> None:
    cur.execute(
        """
        INSERT INTO outbound_mails (account_id, doc_id, mail_kind, from_addr, to_addr, subject, body)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (account_id, doc_id, kind, SENDER_ADDRESS, to_addr, subject, body),
    )


def render_document_mail(account: dict, doc: dict, subject: str, message: str) -> tuple[str, str]:
    label = DOC_KIND_LABEL.get(doc["doc_kind"], "書類")
    mail_subject = f"[書類送付] {one_line(subject)}"
    body = (
        f"{account['company_name']} から{label}が届きました。\n\n"
        "---- 送信者からのメッセージ ----\n"
        f"{message}\n"
        "--------------------------------\n"
        f"書類: {doc['title']}（{doc['amount_yen']:,}円）\n\n"
        f"このメールは送信専用アドレス {SENDER_ADDRESS} から自動送信されています。\n"
    )
    return mail_subject, body


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "accounts": cnt}


@app.post("/api/signup", status_code=201)
def signup(payload: SignupIn, request: Request):
    email = payload.email.strip().lower()
    if not valid_email(email):
        return err(400, "invalid_email")
    token = "lab_" + secrets.token_urlsafe(24)
    code = secrets.token_hex(4)
    ip = client_ip(request)

    # 教材用の仮定：登録の回数に上限が無く、登録した直後のアカウントで送信機能を使える
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO lab_accounts (email, company_name, contact_name, api_token_sha256,
                                      email_verified, verify_code_sha256, trust_level, status, signup_ip)
            VALUES (%s, %s, %s, %s, FALSE, %s, 'new', 'active', %s)
            RETURNING account_id
            """,
            (email, one_line(payload.company_name), one_line(payload.contact_name), sha256_hex(token), sha256_hex(code), ip),
        )
        account_id = cur.fetchone()["account_id"]
        cur.execute(
            """
            INSERT INTO lab_documents (account_id, doc_kind, title, amount_yen, client_name)
            VALUES (%s, 'quote', '見積書（サンプル）', 0, '（未設定）')
            RETURNING doc_id
            """,
            (account_id,),
        )
        doc_id = cur.fetchone()["doc_id"]
        enqueue_mail(
            cur, account_id, None, "verification", email,
            "[書類メール送信デモ] メールアドレスの確認",
            f"メールアドレスの確認コード: {code}\n画面またはAPI（POST /api/signup/verify）で入力してください。\n",
        )
    return JSONResponse(
        status_code=201,
        content={"account_id": account_id, "api_token": token, "document_id": doc_id, "email_verified": False},
    )


@app.post("/api/signup/verify")
def verify_email(payload: VerifyIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authenticate(conn, authorization)
        if not acct:
            return err(401, "authentication_required")
        if acct["email_verified"]:
            return {"email_verified": True}
        stored = acct["verify_code_sha256"] or ""
        if not stored or not hmac.compare_digest(sha256_hex(payload.code.strip()), stored):
            return err(400, "invalid_code")
        conn.execute(
            "UPDATE lab_accounts SET email_verified = TRUE, verify_code_sha256 = NULL WHERE account_id = %s",
            (acct["account_id"],),
        )
    return {"email_verified": True}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authenticate(conn, authorization)
        if not acct:
            return err(401, "authentication_required")
    return {k: acct[k] for k in ("account_id", "email", "company_name", "email_verified", "trust_level", "status")}


@app.get("/api/documents")
def list_documents(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authenticate(conn, authorization)
        if not acct:
            return err(401, "authentication_required")
        with conn.cursor() as cur:
            cur.execute(
                "SELECT doc_id, doc_kind, title, amount_yen, client_name FROM lab_documents WHERE account_id = %s ORDER BY doc_id",
                (acct["account_id"],),
            )
            rows = cur.fetchall()
    return {"documents": rows}


@app.post("/api/documents/{doc_id}/send")
def send_document(doc_id: int, payload: SendIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authenticate(conn, authorization)
        if not acct:
            return err(401, "authentication_required")
        with conn.cursor() as cur:
            cur.execute(
                "SELECT doc_id, doc_kind, title, amount_yen FROM lab_documents WHERE doc_id = %s AND account_id = %s",
                (doc_id, acct["account_id"]),
            )
            doc = cur.fetchone()
            if not doc:
                return err(404, "document_not_found")
            recipients = [r.strip().lower() for r in payload.to]
            if not all(valid_email(r) for r in recipients):
                return err(400, "invalid_recipient")

            # 教材用の仮定：アカウントの状態・確認の有無・宛先の数・送信の頻度・本文の中身を見ずに、
            # 指定された宛先すべてへ送信キューに積む（送信の記録も残さない）
            subject, body = render_document_mail(acct, doc, payload.subject, payload.message)
            for to_addr in recipients:
                enqueue_mail(cur, acct["account_id"], doc_id, "document", to_addr, subject, body)
    return {"queued": len(recipients), "from": SENDER_ADDRESS}


@app.post("/admin/accounts/{account_id}/suspend")
def admin_suspend(account_id: int, x_admin_token: Optional[str] = Header(default=None)):
    if not require_admin(x_admin_token):
        return err(403, "admin_token_required")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE lab_accounts SET status = 'suspended' WHERE account_id = %s RETURNING account_id, status",
            (account_id,),
        )
        row = cur.fetchone()
    if not row:
        return err(404, "account_not_found")
    return row


@app.get("/admin/outbox")
def admin_outbox(limit: int = 20, x_admin_token: Optional[str] = Header(default=None)):
    """演習用の受信箱ビューア（送信キューに積まれたメールを新しい順に見る）。"""
    if not require_admin(x_admin_token):
        return err(403, "admin_token_required")
    limit = max(1, min(limit, 200))
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT mail_id, account_id, doc_id, mail_kind, from_addr, to_addr, subject, body, created_at
            FROM outbound_mails ORDER BY mail_id DESC LIMIT %s
            """,
            (limit,),
        )
        rows = cur.fetchall()
    return {"mails": rows}
