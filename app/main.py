"""教材用の架空サービス「書類メール送信デモ」（solution：多層修正済み）。

見積書・請求書などの書類を、取引先へメールで送る小さなサービスです。
送信されるメールは、すべてサービス共通の送信専用アドレスから届きます。

正規の機能の悪用を抑える4つの層を送信経路に組み込んでいます（上限の数値は教材用の仮定）。
  層1 新規登録：メールの到達確認が済むまで送信不可／同一クライアントの新規登録は1時間3件まで
  層2 送信量：new は1回3件・1時間10件まで、established は1回50件・1時間200件まで（超えたら1通も積まない）
  層3 送信内容：new は件名・本文・本文に差し込まれる会社名に URL（http:// https:// www.）を含められない
       （登録時に会社名・担当者名の URL を拒否し、送信時は組み立てた後の件名・本文全体を検査する）
  層4 運用・監視：停止済みアカウントの送信を拒否し、許可・拒否を問わず認証済みの送信の試行を send_events に記録
       （停止の操作は SECURITY DEFINER の関数経由で、アプリロールは status 列を直接書き換えられない）
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
import unicodedata
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")

SERVICE_ID = "jusnity-docmail-lab"
VARIANT = "hardened-solution"
SENDER_ADDRESS = "noreply@docmail-lab.example.invalid"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}")
# 教材用の簡易な検査（全角は NFKC で半角にそろえてから見る）。スキームの無いドメイン名（example.com/login など）は対象外
URL_RE = re.compile(r"(?:https?://|www\.)", re.IGNORECASE)
SUBJECT_MAX = 120
MESSAGE_MAX = 2000
SIGNUP_LIMIT_PER_HOUR = 3
# trust_level ごとの（1回あたりの宛先数, 直近1時間の宛先数の合計）
RECIPIENT_LIMITS = {"new": (3, 10), "established": (50, 200)}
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
    # 入力検証（422）で弾くと送信の試行が send_events に残らないため、宛先数・件名・本文の上限は関数の中で判定して記録する。
    # ここの上限は、リクエストの大きさを抑えるための外枠（ゲートウェイの client_max_body_size とあわせる）
    to: list[str] = Field(min_length=1, max_length=5000)
    subject: str = Field(min_length=1, max_length=2000)
    message: str = Field(default="", max_length=20000)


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


def contains_url(value: str) -> bool:
    return bool(URL_RE.search(unicodedata.normalize("NFKC", value)))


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
    # 層3：会社名は送信メールの本文に差し込まれるため、URL を含む会社名・担当者名では登録させない
    if contains_url(payload.company_name) or contains_url(payload.contact_name):
        return err(422, "url_not_allowed_in_profile")
    token = "lab_" + secrets.token_urlsafe(24)
    code = secrets.token_hex(4)
    ip = client_ip(request)

    with get_conn() as conn, conn.cursor() as cur:
        # 層1：同一クライアントからの新規登録の数を制限する（同時の登録はアドバイザリロックで直列化）
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("signup:" + ip,))
        cur.execute(
            "SELECT count(*) AS cnt FROM lab_accounts WHERE signup_ip = %s AND created_at > now() - interval '1 hour'",
            (ip,),
        )
        if cur.fetchone()["cnt"] >= SIGNUP_LIMIT_PER_HOUR:
            return err(429, "signup_rate_limited")
        cur.execute(
            """
            INSERT INTO lab_accounts (email, company_name, contact_name, api_token_sha256, verify_code_sha256, signup_ip)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING account_id
            """,
            (email, one_line(payload.company_name), one_line(payload.contact_name), sha256_hex(token), sha256_hex(code), ip),
        )
        # email_verified・trust_level・status は表の既定値（FALSE・'new'・'active'）。アプリロールはこの3列を INSERT・UPDATE できない
        # （email_verified は確認コードの照合後の UPDATE だけを許す）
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


def record_send_event(cur, account_id: int, doc_id: int, recipient_count: int, decision: str, reason: str) -> None:
    # 層4：本文・件名・宛先は記録せず、誰が何件をどう判定されたかだけを残す
    cur.execute(
        """
        INSERT INTO send_events (account_id, doc_id, recipient_count, decision, reason)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (account_id, doc_id, recipient_count, decision, reason),
    )


def decide_send(cur, account: dict, doc: Optional[dict], recipients: list[str], subject: str, message: str) -> tuple[int, str]:
    # 層4：停止済みアカウントは送れない（停止の直後から効くよう、ロックした最新の行で判定する）
    if account["status"] != "active":
        return 403, "account_suspended"
    # 層1：メールの到達確認が済んでいないアカウントは送れない
    if not account["email_verified"]:
        return 403, "email_not_verified"
    if not doc:
        return 404, "document_not_found"
    if not all(valid_email(r) for r in recipients):
        return 400, "invalid_recipient"
    if len(subject) > SUBJECT_MAX:
        return 400, "subject_too_long"
    if len(message) > MESSAGE_MAX:
        return 400, "message_too_long"
    trust = account["trust_level"] if account["trust_level"] in RECIPIENT_LIMITS else "new"
    # 層3：登録したばかりのアカウントは、共通の送信専用アドレスの信頼を使って URL へ誘導できない。
    # 件名・本文だけでなく、会社名など本文に差し込まれる値も含めて、組み立てた後のメール全体を検査する
    if trust != "established":
        mail_subject, body = render_document_mail(account, doc, subject, message)
        if contains_url(mail_subject) or contains_url(body):
            return 422, "url_not_allowed_for_new_accounts"
    # 層2：1回あたり・直近1時間あたりの宛先数の上限（送信キューの実績で数える）
    per_request, per_hour = RECIPIENT_LIMITS[trust]
    if len(recipients) > per_request:
        return 429, "per_request_recipient_limit"
    cur.execute(
        """
        SELECT count(*) AS cnt FROM outbound_mails
        WHERE account_id = %s AND mail_kind = 'document' AND created_at > now() - interval '1 hour'
        """,
        (account["account_id"],),
    )
    if cur.fetchone()["cnt"] + len(recipients) > per_hour:
        return 429, "hourly_recipient_limit"
    return 200, "ok"


@app.post("/api/documents/{doc_id}/send")
def send_document(doc_id: int, payload: SendIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = authenticate(conn, authorization)
        if not acct:
            return err(401, "authentication_required")
        with conn.cursor() as cur:
            # 同じアカウントの送信を直列化し、上限の数え漏れ（同時送信のすり抜け）を防ぐ
            cur.execute(
                """
                SELECT account_id, company_name, email_verified, trust_level, status
                FROM lab_accounts WHERE account_id = %s FOR UPDATE
                """,
                (acct["account_id"],),
            )
            locked = cur.fetchone()
            cur.execute(
                "SELECT doc_id, doc_kind, title, amount_yen FROM lab_documents WHERE doc_id = %s AND account_id = %s",
                (doc_id, acct["account_id"]),
            )
            doc = cur.fetchone()
            recipients = [r.strip().lower() for r in payload.to]
            status, reason = decide_send(cur, locked, doc, recipients, payload.subject, payload.message)
            record_send_event(cur, locked["account_id"], doc_id, len(recipients), "allowed" if status == 200 else "denied", reason)
            if status != 200:
                conn.commit()
                return err(status, reason)
            subject, body = render_document_mail(locked, doc, payload.subject, payload.message)
            for to_addr in recipients:
                enqueue_mail(cur, locked["account_id"], doc_id, "document", to_addr, subject, body)
    return {"queued": len(recipients), "from": SENDER_ADDRESS}


@app.post("/admin/accounts/{account_id}/suspend")
def admin_suspend(account_id: int, x_admin_token: Optional[str] = Header(default=None)):
    if not require_admin(x_admin_token):
        return err(403, "admin_token_required")
    with get_conn() as conn, conn.cursor() as cur:
        # 停止だけができる関数（SECURITY DEFINER）を通す。アプリロールは status 列を直接書き換えられない（停止の解除もできない）
        cur.execute("SELECT account_id, status FROM lab_suspend_account(%s)", (account_id,))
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
