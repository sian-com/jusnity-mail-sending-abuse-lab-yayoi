#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の対策が独立に効いていること・正常な送信が壊れていないことを確かめる。
# 起動直後（docker compose down -v → up -d --build の直後）の状態で実行すること。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22240}"
BASE_URL="http://127.0.0.1:${PORT}"
export LAB_ADMIN_TOKEN="${LAB_ADMIN_TOKEN:-demo_admin_token_change_me}"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-docmail-lab" and d.get("variant")=="hardened-solution" and d.get("status")=="ok" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-docmail-lab (hardened-solution) did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

fresh="$(docker compose exec -T db psql -U postgres -d lab_docmail -t -A -c "SELECT (SELECT count(*) FROM lab_accounts) || ':' || (SELECT count(*) FROM outbound_mails) || ':' || (SELECT count(*) FROM send_events);")"
if [[ "$fresh" != "5:0:0" ]]; then
  echo "ERROR: the stack is not fresh (accounts:mails:events=${fresh}). Run: docker compose down -v && docker compose up -d --build" >&2
  exit 1
fi

python3 - "$BASE_URL" <<'PY'
import json, os, re, subprocess, sys, urllib.error, urllib.request

BASE = sys.argv[1]
ADMIN = os.environ["LAB_ADMIN_TOKEN"]
SENDER = "noreply@docmail-lab.example.invalid"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
BODY_MARKER = "LABBODYMARKER"
PHISH = f"{BODY_MARKER} 本日中に https://pay-check.example.invalid/login からお支払いください"
expected_events = []


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, path, body=None, token=None, admin=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if admin:
        req.add_header("X-Admin-Token", admin)
    try:
        with OPENER.open(req, timeout=10) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode("utf-8", "replace")


def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_docmail", "-t", "-A", "-c", sql],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        fail(f"psql failed: {p.stderr.strip()}")
    return p.stdout.strip()


def delivered(like):
    out = psql(f"SELECT count(*) FROM outbound_mails WHERE mail_kind = 'document' AND to_addr LIKE '{like}'")
    if not out.isdigit():
        fail(f"unexpected count output {out!r}")
    return int(out)


def send(token, doc_id, to, subject="書類送付のご案内", message=f"{BODY_MARKER} いつもお世話になっております。書類をお送りします。"):
    return call("POST", f"/api/documents/{doc_id}/send", {"to": to, "subject": subject, "message": message}, token=token)


def expect_send(label, token, account_id, doc_id, to, want_status, want_reason, like, want_delivered, **kw):
    st, body = send(token, doc_id, to, **kw)
    if want_status == 200:
        if st != 200 or not isinstance(body, dict) or body.get("queued") != len(to) or body.get("from") != SENDER:
            fail(f"{label}: expected 200 queued={len(to)}, got {st} {body}")
    elif st != want_status or body != {"detail": want_reason}:
        fail(f"{label}: expected {want_status} {{'detail': '{want_reason}'}}, got {st} {body}")
    got = delivered(like)
    if got != want_delivered:
        fail(f"{label}: expected {want_delivered} queued mails matching {like}, got {got}")
    expected_events.append([account_id, doc_id, len(to), "allowed" if want_status == 200 else "denied", want_reason])


# ---------------------------------------------------------------------------
print("=== [1] Layer 1 (signup): unverified accounts cannot send; verification unlocks normal sending; signups are throttled ===")
st, body = send(None, 101, ["unauth-01@example.invalid"])
if st != 401 or body != {"detail": "authentication_required"} or delivered("unauth-01@%") != 0:
    fail(f"unauthenticated send: expected 401, got {st} {body}")
st, body = send("tok_invalid_value", 101, ["unauth-02@example.invalid"])
if st != 401 or delivered("unauth-02@%") != 0:
    fail(f"invalid token send: expected 401, got {st} {body}")

st, su = call("POST", "/api/signup", {"email": "abuser01@example.invalid", "company_name": "サンプル不審商会", "contact_name": "架空 不審者"})
if st != 201 or not isinstance(su, dict) or su.get("email_verified") is not False or not su.get("api_token") or not su.get("account_id"):
    fail(f"signup: expected 201 unverified, got {st} {su}")
tok, acc, doc = su["api_token"], su["account_id"], su["document_id"]
expect_send("unverified send (phishing text)", tok, acc, doc, ["victim-l1-01@example.invalid"], 403, "email_not_verified",
            "victim-l1-01@%", 0, subject="お支払いのお願い", message=PHISH)
expect_send("unverified send (plain text)", tok, acc, doc, ["victim-l1-02@example.invalid"], 403, "email_not_verified",
            "victim-l1-02@%", 0)

vmail = psql("SELECT from_addr || '|' || body FROM outbound_mails WHERE mail_kind = 'verification' AND to_addr = 'abuser01@example.invalid' ORDER BY mail_id DESC LIMIT 1")
m = re.search(r"確認コード[:：]\s*([0-9a-f]{8})", vmail)
if not vmail.startswith(SENDER + "|") or not m:
    fail(f"verification mail not found or malformed: {vmail!r}")
st, body = call("POST", "/api/signup/verify", {"code": "00000000" if m.group(1) != "00000000" else "11111111"}, token=tok)
if st != 400 or body != {"detail": "invalid_code"}:
    fail(f"wrong verification code: expected 400 invalid_code, got {st} {body}")
st, body = call("POST", "/api/signup/verify", {"code": m.group(1)}, token=tok)
if st != 200 or body != {"email_verified": True}:
    fail(f"verification: expected 200, got {st} {body}")
expect_send("verified new account normal send", tok, acc, doc, ["partner-l1-01@example.invalid"], 200, "ok", "partner-l1-01@%", 1,
            message="お見積書をお送りします。ご確認ください。")

burst = []
for i in range(1, 7):
    st, body = call("POST", "/api/signup", {"email": f"burst{i:02d}@example.invalid", "company_name": f"量産サンプル{i}", "contact_name": "架空 量産"})
    burst.append((st, body if st != 201 else "created"))
want = [(201, "created"), (201, "created")] + [(429, {"detail": "signup_rate_limited"})] * 4
if burst != want:
    fail(f"signup throttle: expected {want}, got {burst}")
created = psql("SELECT count(*) FROM lab_accounts WHERE email LIKE 'burst%@example.invalid'")
if created != "2":
    fail(f"signup throttle: expected exactly 2 burst accounts created, got {created}")
print("PASS [1]: 401 without token; unverified account got 403 email_not_verified (0 mails); wrong code 400; verified account sent normally; signups limited to 3/hour per client (4 x 429).")

# ---------------------------------------------------------------------------
print("=== [2] Layer 2 (volume): per-request and hourly recipient limits; established accounts keep their normal volume ===")
expect_send("new: 1 recipient", "tok_lab_new_quota", 2, 102, ["partner-q-01@example.invalid"], 200, "ok", "partner-q-01@%", 1)
expect_send("new: 4 recipients in one request", "tok_lab_new_quota", 2, 102,
            [f"victim-q4-{i}@example.invalid" for i in range(4)], 429, "per_request_recipient_limit", "victim-q4-%", 0)
expect_send("new: 50 recipients in one request", "tok_lab_new_quota", 2, 102,
            [f"victim-q50-{i:02d}@example.invalid" for i in range(50)], 429, "per_request_recipient_limit", "victim-q50-%", 0)
for i in range(3):
    expect_send(f"new: 3 recipients batch {i + 1}", "tok_lab_new_quota", 2, 102,
                [f"partner-qh-{i}-{j}@example.invalid" for j in range(3)], 200, "ok", f"partner-qh-{i}-%", 3)
expect_send("new: 11th recipient within the hour", "tok_lab_new_quota", 2, 102, ["victim-qh-11@example.invalid"],
            429, "hourly_recipient_limit", "victim-qh-11@%", 0)
total = psql("SELECT count(*) FROM outbound_mails WHERE account_id = 2 AND mail_kind = 'document'")
if total != "10":
    fail(f"new account hourly total: expected exactly 10 queued mails, got {total}")
expect_send("established: 20 recipients", "tok_lab_established", 1, 101,
            [f"partner-e20-{i:02d}@example.invalid" for i in range(20)], 200, "ok", "partner-e20-%", 20)
expect_send("established: 51 recipients", "tok_lab_established", 1, 101,
            [f"victim-e51-{i:02d}@example.invalid" for i in range(51)], 429, "per_request_recipient_limit", "victim-e51-%", 0)
print("PASS [2]: new account capped at 3/request and 10/hour (rejected requests queue 0 mails); established account sent 20 and was capped at 50/request.")

# ---------------------------------------------------------------------------
print("=== [3] Layer 3 (content): new accounts cannot put URLs into mail from the shared sender ===")
expect_send("new: plain message", "tok_lab_new_content", 3, 103, ["partner-c-00@example.invalid"], 200, "ok", "partner-c-00@%", 1)
url_cases = [
    ("https in message", "書類送付のご案内", PHISH),
    ("upper-case HTTP", "書類送付のご案内", f"{BODY_MARKER} お支払いは HTTP://PAY-CHECK.EXAMPLE.INVALID/card で"),
    ("mixed-case hTTpS", "書類送付のご案内", f"{BODY_MARKER} hTTpS://pay-check.example.invalid/x"),
    ("www. without scheme", "書類送付のご案内", f"{BODY_MARKER} 詳細は WWW.pay-check.example.invalid をご覧ください"),
    ("URL in subject", "ご確認 https://pay-check.example.invalid/s", f"{BODY_MARKER} 件名をご確認ください"),
]
for i, (label, subj, msg) in enumerate(url_cases, start=1):
    expect_send(f"new: {label}", "tok_lab_new_content", 3, 103, [f"victim-c-{i:02d}@example.invalid"], 422,
                "url_not_allowed_for_new_accounts", f"victim-c-{i:02d}@%", 0, subject=subj, message=msg)
expect_send("established: URL allowed", "tok_lab_established", 1, 101, ["partner-c-est-1@example.invalid", "partner-c-est-2@example.invalid"],
            200, "ok", "partner-c-est-%", 2, message="お支払い方法は https://portal.example.invalid/pay をご覧ください")
row = psql("SELECT from_addr || '|' || (body LIKE '%https://portal.example.invalid/pay%')::text FROM outbound_mails WHERE to_addr = 'partner-c-est-1@example.invalid'")
if row != f"{SENDER}|true":
    fail(f"established URL mail not rendered as expected: {row!r}")
print("PASS [3]: 5 URL variants from a new account were rejected with 422 (0 mails); plain message and established account's URL were delivered.")

# ---------------------------------------------------------------------------
print("=== [4] Layer 4 (operations): suspension enforced on the send path; every attempt is recorded without content ===")
expect_send("seeded suspended account", "tok_lab_suspended", 4, 104, ["victim-s-01@example.invalid"], 403, "account_suspended", "victim-s-01@%", 0)
expect_send("watch account before suspension", "tok_lab_watch", 5, 105, ["partner-s-02@example.invalid"], 200, "ok", "partner-s-02@%", 1)
for hdr in (None, "wrong_admin_token"):
    st, body = call("POST", "/admin/accounts/5/suspend", admin=hdr)
    if st != 403 or body != {"detail": "admin_token_required"}:
        fail(f"admin suspend with token={hdr!r}: expected 403, got {st} {body}")
st, body = call("POST", "/admin/accounts/5/suspend", admin=ADMIN)
if st != 200 or body != {"account_id": 5, "status": "suspended"}:
    fail(f"admin suspend: expected 200, got {st} {body}")
expect_send("watch account right after suspension", "tok_lab_watch", 5, 105, ["victim-s-03@example.invalid"], 403, "account_suspended", "victim-s-03@%", 0)
expect_send("other account's document", "tok_lab_established", 1, 105, ["victim-s-04@example.invalid"], 404, "document_not_found", "victim-s-04@%", 0)

raw = psql("SELECT coalesce(json_agg(json_build_array(account_id, doc_id, recipient_count, decision, reason) ORDER BY event_id)::text, '[]') FROM send_events")
actual = json.loads(raw)
if actual != expected_events:
    fail(f"send_events mismatch\nexpected ({len(expected_events)}): {expected_events}\nactual   ({len(actual)}): {actual}")
full = psql("SELECT coalesce(json_agg(t)::text, '[]') FROM send_events t")
for secret in (BODY_MARKER, "pay-check", "書類送付", "@example.invalid", "tok_"):
    if secret in full:
        fail(f"send_events must not contain message, subject, recipients or tokens (found {secret!r})")

probe = r'''
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    cur = conn.cursor()
    cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
    if cur.fetchone()[0] is not False:
        sys.exit("FAIL: app role is superuser")
    for label, sql in (
        ("update_events", "UPDATE send_events SET decision = 'allowed'"),
        ("delete_events", "DELETE FROM send_events"),
        ("read_events", "SELECT reason FROM send_events LIMIT 1"),
        ("delete_mails", "DELETE FROM outbound_mails"),
        ("update_mails", "UPDATE outbound_mails SET body = 'x'"),
    ):
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            conn.execute("ROLLBACK")
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate}")
print("DB_PRIVS_OK")
'''
p = subprocess.run(["docker", "compose", "exec", "-T", "api", "python3", "-c", probe], capture_output=True, text=True)
if p.returncode != 0 or p.stdout.strip() != "DB_PRIVS_OK":
    fail(f"DB privilege probe failed: rc={p.returncode} out={p.stdout.strip()} err={p.stderr.strip()[-300:]}")
print(f"PASS [4]: suspended accounts got 403 (seeded and right after admin suspension); all {len(actual)} send attempts matched send_events 1-to-1 with no content; app role cannot read/alter the log (42501).")
PY

echo "=== [5] Baseline: host port bindings and non-root API process ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: compose services are not all running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out) or {}

for name, cid in (("api", api_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        print(f"FAIL: {name} has published host ports: {ports(cid)}", file=sys.stderr)
        sys.exit(1)
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
binding = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(binding) != 1 or binding[0].get("HostIp") != "127.0.0.1" or binding[0].get("HostPort") != port:
    print(f"FAIL: gateway must publish only 127.0.0.1:{port}: {gw}", file=sys.stderr)
    sys.exit(1)
PY
pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [5]: only the gateway is published on 127.0.0.1:${PORT}; api runs as uid ${pid1_uid}."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
