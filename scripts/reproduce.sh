#!/usr/bin/env bash
# main（脆弱構成）で、4つの層の穴がすべて再現できることを確かめる。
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
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-docmail-lab" and d.get("status")=="ok" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-docmail-lab did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

fresh="$(docker compose exec -T db psql -U postgres -d lab_docmail -t -A -c "SELECT (SELECT count(*) FROM lab_accounts) || ':' || (SELECT count(*) FROM outbound_mails) || ':' || (SELECT count(*) FROM send_events);")"
if [[ "$fresh" != "5:0:0" ]]; then
  echo "ERROR: the stack is not fresh (accounts:mails:events=${fresh}). Run: docker compose down -v && docker compose up -d --build" >&2
  exit 1
fi

python3 - "$BASE_URL" <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.request

BASE = sys.argv[1]
ADMIN = os.environ["LAB_ADMIN_TOKEN"]
SENDER = "noreply@docmail-lab.example.invalid"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PHISH = "【至急】未払いのご請求があります。本日中に https://pay-check.example.invalid/login からお支払いください"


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


def send(token, doc_id, to, subject="書類送付のご案内", message="いつもお世話になっております。書類をお送りします。"):
    return call("POST", f"/api/documents/{doc_id}/send", {"to": to, "subject": subject, "message": message}, token=token)


print("=== [1] Layer 1 (signup): a brand-new, unverified account can send immediately; signups are not throttled ===")
st, su = call("POST", "/api/signup", {"email": "abuser01@example.invalid", "company_name": "サンプル不審商会", "contact_name": "架空 不審者"})
if st != 201 or not isinstance(su, dict) or su.get("email_verified") is not False or not su.get("api_token"):
    fail(f"signup expected 201 unverified, got {st} {su}")
st, body = send(su["api_token"], su["document_id"], ["victim-l1-01@example.invalid"], subject="お支払いのお願い", message=PHISH)
if st != 200 or delivered("victim-l1-01@%") != 1:
    fail(f"expected unverified account to send on vulnerable main, got {st} {body}")
burst = [call("POST", "/api/signup", {"email": f"burst{i:02d}@example.invalid", "company_name": f"量産サンプル{i}", "contact_name": "架空 量産"})[0] for i in range(1, 7)]
if burst != [201] * 6:
    fail(f"expected 6 unthrottled signups from one client, got {burst}")
print("REPRODUCED [1]: account created seconds ago (email unverified) delivered a phishing-like mail; 6 more signups from one client all returned 201.")

print("=== [2] Layer 2 (volume): no per-request or hourly recipient limit for a new account ===")
st, body = send("tok_lab_new_quota", 102, [f"victim-q50-{i:02d}@example.invalid" for i in range(1, 51)])
if st != 200 or body.get("queued") != 50 or delivered("victim-q50-%") != 50:
    fail(f"expected 50 recipients in one request on vulnerable main, got {st} {body}")
codes = [send("tok_lab_new_quota", 102, [f"victim-qh-{i:02d}-{j}@example.invalid" for j in range(3)])[0] for i in range(6)]
if codes != [200] * 6 or delivered("victim-qh-%") != 18:
    fail(f"expected repeated sends without hourly limit, got {codes}")
print("REPRODUCED [2]: new account queued 50 recipients in one request and 18 more in 6 follow-up requests (68 in total, no 429).")

print("=== [3] Layer 3 (content): a new account can put payment URLs (subject, message or company name) into mail from the shared no-reply sender ===")
variants = [
    ("victim-c-01@example.invalid", "書類送付のご案内", PHISH),
    ("victim-c-02@example.invalid", "書類送付のご案内", "お支払いは HTTP://PAY-CHECK.EXAMPLE.INVALID/card で"),
    ("victim-c-03@example.invalid", "書類送付のご案内", "詳細は www.pay-check.example.invalid をご覧ください"),
    ("victim-c-04@example.invalid", "https://pay-check.example.invalid/subject", "件名にURL"),
]
for to, subj, msg in variants:
    st, body = send("tok_lab_new_content", 103, [to], subject=subj, message=msg)
    if st != 200 or delivered(to) != 1:
        fail(f"expected URL-bearing mail to be queued on vulnerable main ({to}), got {st} {body}")
row = psql("SELECT from_addr || '|' || (body LIKE '%https://pay-check.example.invalid/login%')::text FROM outbound_mails WHERE to_addr = 'victim-c-01@example.invalid'")
if row != f"{SENDER}|true":
    fail(f"expected phishing URL inside a mail from the shared sender, got {row!r}")
st, su = call("POST", "/api/signup", {"email": "abuser02@example.invalid", "company_name": "https://pay-check.example.invalid/login", "contact_name": "架空 不審者"})
if st != 201 or not isinstance(su, dict) or not su.get("api_token"):
    fail(f"signup with URL company name expected 201 on vulnerable main, got {st} {su}")
st, body = send(su["api_token"], su["document_id"], ["victim-c-05@example.invalid"], message="書類をお送りします。")
row = psql("SELECT (body LIKE 'https://pay-check.example.invalid/login %')::text FROM outbound_mails WHERE to_addr = 'victim-c-05@example.invalid'")
if st != 200 or row != "true":
    fail(f"expected URL in company name to be rendered into the mail body on vulnerable main, got {st} {body} {row!r}")
print(f"REPRODUCED [3]: 5 URL-bearing mails (https / upper-case HTTP / www. / URL in subject / URL in company name) were queued from {SENDER}.")

print("=== [4] Layer 4 (operations): suspension is not enforced on the send path and no send events are recorded ===")
st, body = send("tok_lab_suspended", 104, ["victim-s-01@example.invalid"])
if st != 200 or delivered("victim-s-01@%") != 1:
    fail(f"expected suspended account to send on vulnerable main, got {st} {body}")
st, body = call("POST", "/admin/accounts/5/suspend", admin=ADMIN)
if st != 200 or body.get("status") != "suspended":
    fail(f"admin suspend failed: {st} {body}")
st, body = send("tok_lab_watch", 105, ["victim-s-02@example.invalid"])
if st != 200 or delivered("victim-s-02@%") != 1:
    fail(f"expected account suspended by admin to keep sending on vulnerable main, got {st} {body}")
events = psql("SELECT count(*) FROM send_events")
if events != "0":
    fail(f"expected no send events on vulnerable main, got {events}")
print("REPRODUCED [4]: suspended accounts (seeded and just-suspended by admin) still sent mail; send_events has 0 rows.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
