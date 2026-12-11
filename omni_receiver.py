#!/usr/bin/env python3
"""Receptor proprio de webhooks da Llite Refrigeracao — Omni Z-API (Meta Cloud API).

O que faz
--------
Recebe os eventos que a Omni envia quando um cliente manda mensagem para a
loja (MESSAGE_RECEIVED) ou quando muda o status de uma mensagem enviada
(MESSAGE_STATUS), verifica a assinatura HMAC da Omni e guarda cada evento
num arquivo `inbox.jsonl` no servidor.

A Muse le o que chegou fazendo GET /inbox com um token (INBOX_TOKEN) e
responde pelo API da Omni. Nada aqui responde o cliente sozinho e nada aqui
guarda a Secret Key da Omni.

Por que nao usar a pagina de teste (webhook.site etc.)
------------------------------------------------------
Uma URL de teste devolveria 200, mas o texto do cliente passaria por um
servico de terceiros. Este receptor e so nosso: so a Omni e a Muse falam
com ele.

Como publicar (Render, plano gratuito)
--------------------------------------
1. Crie um Web Service no Render a partir deste arquivo (ou suba o arquivo
   para um repositorio e conecte o Render nele).
2. Variaveis de ambiente no Render:
     OMNI_WEBHOOK_SECRET = o `secret` de 64 hex que a Omni devolve UMA vez
                            ao criar o webhook (crie com signing: true)
     INBOX_TOKEN         = uma senha longa so para a Muse ler o /inbox
                            (ex.: gere com `openssl rand -hex 32`)
   Nao coloque a Secret Key da Omni aqui. Ela fica so na Muse.
3. Start command:  python3 omni_receiver.py serve
   O servidor escuta na porta da variavel PORT (Render define sozinho).
4. Com o servico no ar, crie o webhook na Omni apontando para:
     https://SEU-SERVICO.onrender.com/webhooks/omni
   com events ["MESSAGE_RECEIVED", "MESSAGE_STATUS"] e signing true.
   Pela API, com o helper da Muse:
     python3 omni.py create-webhook --channel <ID> \
        --url https://SEU-SERVICO.onrender.com/webhooks/omni
   Guarde o `secret` da resposta na hora — ele nao aparece de novo.
5. Teste: mande "Oi, teste" do celular para a loja e veja o evento em
   GET /inbox (ou no log do Render). A Muse passa a consultar o /inbox
   a cada poucos minutos e responder dentro da janela de 24h.

Seguranca
---------
- POST /webhooks/omni: exige assinatura HMAC valida (x-webhook-signature
  + x-idempotency-key) e rejeita carimbos com mais de 5 minutos.
- GET /inbox: exige `Authorization: Bearer <INBOX_TOKEN>`.
- Responde 200 em ate 5 s e processa depois; entregas repetidas sao
  ignoradas pelo x-webhook-delivery-id (a Omni entrega "at least once").
- Corpos com 1024 bytes ou mais chegam com content-encoding: gzip; o
  HMAC cobre o corpo descomprimido (regra da documentacao da Omni).

Uso local
---------
  python3 omni_receiver.py selftest   # verifica o HMAC com o vetor da doc
  python3 omni_receiver.py serve      # sobe o servidor (PORT, padrao 8000)
  python3 omni_receiver.py inbox      # mostra as mensagens guardadas

So biblioteca padrao do Python 3.10+. Nada para instalar.
"""

import gzip
import hashlib
import hmac
import json
import os
import re
import sys
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TOLERANCE_SECONDS = 300
KEEP_SECONDS = 24 * 60 * 60
INBOX_FILE = os.environ.get("OMNI_INBOX_FILE", "inbox.jsonl")


# ---------------------------------------------------------------- HMAC ----
def verify_signature(secret, body, signature_header, idempotency_key, now=None):
    """Return None when the request is valid, or the reason it is not.

    Segue o exemplo oficial da Omni (Python/FastAPI quickstart): o HMAC
    cobre cinco campos unidos por "\\n": t, topic, partition, offset e o
    corpo cru (descomprimido). t e v1 vem de x-webhook-signature
    ("t=...,v1=..."); os outros tres, de x-idempotency-key
    ("{topic}:{partition}:{offset}").
    """
    if not signature_header or not idempotency_key:
        return "missing headers"
    parts = {}
    for pair in signature_header.split(","):
        key, sep, value = pair.partition("=")
        if sep:
            parts[key.strip()] = value.strip()
    t, v1 = parts.get("t", ""), parts.get("v1", "")
    if not re.fullmatch(r"[0-9]{1,12}", t) or not re.fullmatch(r"[0-9a-f]{64}", v1):
        return "malformed signature header"
    pieces = idempotency_key.rsplit(":", 2)
    if len(pieces) != 3:
        return "malformed idempotency key"
    topic, partition, offset = pieces
    canonical = b"\n".join([t.encode(), topic.encode(), partition.encode(),
                            offset.encode(), body])
    expected = hmac.new(secret.encode(), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, v1):
        return "bad signature"
    if abs((int(time.time()) if now is None else now) - int(t)) > TOLERANCE_SECONDS:
        return "stale timestamp"
    return None


# -------------------------------------------------------------- inbox -----
_seen = {}  # delivery id -> first seen (so nao processar 2x na memoria)


def first_delivery(delivery_id):
    now = time.time()
    for old in [k for k, at in _seen.items() if now - at > KEEP_SECONDS]:
        del _seen[old]
    if delivery_id in _seen:
        return False
    _seen[delivery_id] = now
    return True


def store_event(delivery_id, payload):
    record = {
        "delivery_id": delivery_id,
        "received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "payload": payload,
    }
    with open(INBOX_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def read_inbox():
    if not os.path.exists(INBOX_FILE):
        return []
    rows = []
    with open(INBOX_FILE, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    return rows


def summarize(payload):
    """Extrai o essencial de um evento MESSAGE_RECEIVED para o log."""
    try:
        msg = payload.get("message") if isinstance(payload, dict) else None
        if not isinstance(msg, dict):
            return {"kind": "event-without-message"}
        sender = (msg.get("sender") or {}).get("identifier")
        contents = msg.get("contents") or [{}]
        first = contents[0] if isinstance(contents[0], dict) else {}
        return {
            "kind": "message",
            "id": msg.get("_id"),
            "channel_id": msg.get("channel_id"),
            "from": sender,
            "from_me": (msg.get("metadata") or {}).get("from_me"),
            "type": first.get("type"),
            "text": first.get("message") if first.get("type") == "TEXT" else None,
        }
    except Exception:
        traceback.print_exc()
        return {"kind": "unparseable"}


def handle_event(delivery_id, payload):
    info = summarize(payload)
    print(f"[{delivery_id}] {json.dumps(info, ensure_ascii=False)}", flush=True)
    store_event(delivery_id, payload)


# -------------------------------------------------------------- servidor ---
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # log simples, sem barulho do BaseHTTP
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), args[0] % args[1:]))

    def _send(self, status, body=b"", content_type="application/json"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD" and data:
            self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            return self._send(200, b'{"ok": true}')
        if parsed.path == "/inbox":
            token = os.environ.get("INBOX_TOKEN", "")
            auth = self.headers.get("Authorization", "")
            if not token or auth != f"Bearer {token}":
                return self._send(401, b'{"error": "unauthorized"}')
            rows = read_inbox()
            query = parse_qs(parsed.query)
            since = query.get("since", [None])[0]
            if since:
                rows = [r for r in rows if r.get("received_at", "") >= since]
            return self._send(200, json.dumps(
                {"count": len(rows), "messages": rows}, ensure_ascii=False))
        return self._send(404, b'{"error": "not found"}')

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/webhooks/omni":
            return self._send(404, b'{"error": "not found"}')
        secret = os.environ.get("OMNI_WEBHOOK_SECRET", "")
        if not secret:
            print("OMNI_WEBHOOK_SECRET nao definido", flush=True)
            return self._send(500, b'{"error": "webhook secret not configured"}')
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        body = raw
        if self.headers.get("Content-Encoding") == "gzip":
            try:
                body = gzip.decompress(raw)
            except Exception:
                return self._send(400, b'{"error": "bad gzip body"}')
        delivery_id = self.headers.get("x-webhook-delivery-id")
        problem = verify_signature(
            secret, body,
            self.headers.get("x-webhook-signature"),
            self.headers.get("x-idempotency-key"))
        if problem:
            print(f"rejected delivery {delivery_id or '-'}: {problem}", flush=True)
            return self._send(401, b'{"error": "bad signature"}')
        try:
            payload = json.loads(body)
        except ValueError:
            return self._send(400, b'{"error": "bad json"}')
        if delivery_id and not first_delivery(delivery_id):
            return self._send(200, b'{"ok": true, "deduped": true}')
        # 200 rapido; o processamento nao pode passar de 5 s na Omni.
        try:
            handle_event(delivery_id, payload)
        except Exception:
            traceback.print_exc()
            return self._send(500, b'{"error": "failed to store event"}')
        return self._send(200, b'{"ok": true}')


def serve():
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"receptor Omni no ar na porta {port} (inbox: {INBOX_FILE})", flush=True)
    server.serve_forever()


def self_test():
    # Vetor de teste da pagina de HMAC signing da documentacao da Omni.
    secret = "a7f3c81e9d2b4605f1a8c3e7b9d40f6218273645a8b9c0d1e2f3041526374859"
    body = (b'[{"field":"message_template_status_update","identifier":'
            b'"01A0A4FBC8CD7DCBBBFAA8382F5514A5","type":"TEMPLATE_STATUS",'
            b'"value":{"event":"APPROVED","message_template_category":"UTILITY",'
            b'"message_template_id":"1587155656151346",'
            b'"message_template_language":"pt_BR",'
            b'"message_template_name":"exemplo_teste_assinatura_webhook",'
            b'"reason":"NONE"},"waba_id":"845974408299669"}]')
    signature = ("t=1789474359,v1=c9a6812419c87dc26841fd802f1b4704f7dfe868b178ba55f9c432642be67230")
    key = "webhook.delivery.event:0:539402"
    t = 1789474359
    checks = [
        ("doc vector", verify_signature(secret, body, signature, key, t), None),
        ("tampered body", verify_signature(secret, body + b" ", signature, key, t),
         "bad signature"),
        ("stale t", verify_signature(secret, body, signature, key, t + TOLERANCE_SECONDS + 1),
         "stale timestamp"),
    ]
    ok = len(body) == 364
    print(f"body length {len(body)} bytes (content-length na doc: 364)")
    for name, got, want in checks:
        ok = ok and got == want
        print(f"{'PASS' if got == want else 'FAIL'} {name}: {got or 'valid'}")
    return ok


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "selftest":
        sys.exit(0 if self_test() else 1)
    if command == "serve":
        serve()
    elif command == "inbox":
        for row in read_inbox():
            print(json.dumps(summarize(row.get("payload", {})),
                             ensure_ascii=False))
    else:
        sys.exit("uso: python3 omni_receiver.py selftest | serve | inbox")
