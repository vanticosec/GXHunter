"""
GXHunter :: core.http
Cliente HTTP stdlib-only (urllib + ThreadPoolExecutor).

Nenhuma dependencia externa, de proposito: a ferramenta precisa rodar em qualquer
maquina de engajamento (jump host, VM do cliente, Python de sistema travado por
PEP 668) sem `pip install`.

O que ele faz:
  controle de concorrencia e limite global de requisicoes por segundo;
  redirect desligado por padrao, porque o 302 para o login e o sinal que
  distingue objeto protegido de objeto aberto;
  verificacao de TLS opcional, proxy para Burp ou ZAP, cabecalhos e cookies
  que persistem entre requisicoes;
  log de tudo que foi pedido e respondido, que alimenta a evidencia do
  relatorio;
  escopo travado no host do alvo, para nenhuma requisicao sair dele.
"""

from __future__ import annotations

import gzip
import hashlib
import http.cookiejar
import io
import os
import random
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

MAX_BODY = 512 * 1024  # 512 KiB: suficiente para analise, evita estourar memoria


# --------------------------------------------------------------------------- #
# Modelo de resposta
# --------------------------------------------------------------------------- #

@dataclass
class Resp:
    """Resposta normalizada + metadados de evidencia."""

    method: str
    url: str
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    raw_len: int = 0
    elapsed: float = 0.0
    error: Optional[str] = None
    req_headers: Dict[str, str] = field(default_factory=dict)
    req_body: Optional[str] = None
    location: Optional[str] = None
    seq: int = 0
    ts: float = 0.0
    tag: str = ""

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def body_hash(self) -> str:
        return hashlib.sha1(self.body.encode("utf-8", "replace")).hexdigest()[:16]

    @property
    def ctype(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status < 400 and bool(self.location)

    @property
    def path(self) -> str:
        try:
            return urllib.parse.urlsplit(self.url).path or "/"
        except Exception:
            return self.url

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def to_evidence(self, body_chars: int = 1200) -> Dict[str, Any]:
        """Serializa para o dashboard (corpo truncado)."""
        return {
            "seq": self.seq,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "elapsed_ms": round(self.elapsed * 1000, 1),
            "len": self.raw_len,
            "ctype": self.ctype,
            "location": self.location,
            "error": self.error,
            "req_headers": self.req_headers,
            "req_body": (self.req_body or "")[:body_chars] or None,
            "res_headers": self.headers,
            "body_excerpt": self.body[:body_chars],
            "body_truncated": len(self.body) > body_chars,
            "tag": self.tag,
        }


# --------------------------------------------------------------------------- #
# Handlers urllib
# --------------------------------------------------------------------------- #

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Nao segue redirect: queremos ver o 302 -> /login.aspx."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


class _Method(urllib.request.Request):
    def __init__(self, url, data=None, headers=None, method="GET"):
        super().__init__(url, data=data, headers=headers or {})
        self._m = method

    def get_method(self):  # noqa: D102
        return self._m


class _RateLimiter:
    """Rate limit global simples (req/s). 0 = ilimitado."""

    def __init__(self, rps: float):
        self.interval = (1.0 / rps) if rps and rps > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                delay = self._next - now
            else:
                delay = 0.0
                self._next = now
            self._next += self.interval
        if delay > 0:
            time.sleep(delay)


# --------------------------------------------------------------------------- #
# Cliente
# --------------------------------------------------------------------------- #

class HttpClient:
    def __init__(
        self,
        base_url: str,
        *,
        concurrency: int = 10,
        rps: float = 0.0,
        timeout: float = 12.0,
        proxy: Optional[str] = None,
        insecure: bool = True,
        user_agent: str = DEFAULT_UA,
        extra_headers: Optional[Dict[str, str]] = None,
        cookies: Optional[str] = None,
        retries: int = 1,
        jitter: float = 0.0,
        scope_lock: bool = True,
        log_limit: int = 4000,
        on_request: Optional[Callable[[Resp], None]] = None,
    ):
        self.base_url = base_url.rstrip("/")
        parts = urllib.parse.urlsplit(self.base_url)
        self.scheme = parts.scheme or "https"
        self.host = parts.netloc
        self.root_path = parts.path.rstrip("/")
        self.concurrency = max(1, concurrency)
        self.timeout = timeout
        self.retries = max(0, retries)
        self.jitter = jitter
        self.scope_lock = scope_lock
        self.user_agent = user_agent
        self.extra_headers = {k: v for k, v in (extra_headers or {}).items()}
        self.on_request = on_request

        self._limiter = _RateLimiter(rps)
        self._seq_lock = threading.Lock()
        self._seq = 0
        self._log: List[Resp] = []
        self._log_limit = log_limit
        self._log_lock = threading.Lock()
        # Trace leve de TODA requisicao, sem corpo nem cabecalho. O log acima
        # guarda respostas inteiras porque alguns modulos releem o corpo, e por
        # isso tem limite baixo. O trace custa poucas centenas de bytes por
        # entrada, entao cabe a varredura completa: sem ele, as fases finais
        # (escrita em REST, injecao) ficavam fora do dashboard, que e justo
        # onde estao as requisicoes que interessam.
        self._trace: List[Dict[str, Any]] = []
        self._trace_limit = 40000

        self.stats = {
            "requests": 0,
            "errors": 0,
            "bytes": 0,
            "by_status": {},
            "started": time.time(),
        }

        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=1")
            except ssl.SSLError:
                pass

        self.jar = http.cookiejar.CookieJar()
        handlers: List[Any] = [
            _NoRedirect(),
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar),
        ]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        self._ssl_ctx = ctx
        self._proxy = proxy
        self._opener = urllib.request.build_opener(*handlers)

        # opener sem cookiejar: usado nos testes de access control (sem sessao)
        anon_handlers: List[Any] = [
            _NoRedirect(),
            urllib.request.HTTPSHandler(context=ctx),
        ]
        anon_handlers.append(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
            if proxy else urllib.request.ProxyHandler({})
        )
        self._anon_opener = urllib.request.build_opener(*anon_handlers)
        self._opener_lock = threading.Lock()

        self.static_cookies = cookies or ""

    # ---------------------------------------------------------------- utils

    def url(self, path: str) -> str:
        """Resolve path relativo ao alvo. Aceita URL absoluta ja no escopo."""
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.scheme}://{self.host}{self.root_path}{path}"

    def in_scope(self, url: str) -> bool:
        try:
            netloc = urllib.parse.urlsplit(url).netloc
        except Exception:
            return False
        if not netloc:
            return True
        return netloc.split(":")[0].lower() == self.host.split(":")[0].lower()

    def _next_seq(self) -> int:
        with self._seq_lock:
            self._seq += 1
            return self._seq

    @property
    def log(self) -> List[Resp]:
        with self._log_lock:
            return list(self._log)

    @property
    def trace(self) -> List[Dict[str, Any]]:
        """Registro leve de todas as requisicoes, para o dashboard."""
        with self._log_lock:
            return list(self._trace)

    def _record(self, r: Resp) -> None:
        with self._log_lock:
            self.stats["requests"] += 1
            self.stats["bytes"] += r.raw_len
            key = str(r.status) if r.ok else "ERR"
            self.stats["by_status"][key] = self.stats["by_status"].get(key, 0) + 1
            if r.error:
                self.stats["errors"] += 1
            if len(self._log) < self._log_limit:
                self._log.append(r)
            if len(self._trace) < self._trace_limit:
                self._trace.append({
                    "seq": r.seq, "method": r.method, "url": r.url,
                    "status": r.status, "len": r.raw_len,
                    "elapsed_ms": round(r.elapsed * 1000, 1),
                    "ctype": r.ctype, "tag": r.tag, "error": r.error,
                    "location": r.location,
                })
        if self.on_request:
            try:
                self.on_request(r)
            except Exception:
                pass

    # ------------------------------------------------------------- request

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        data: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        tag: str = "",
        cookies: Optional[str] = None,
        use_session: bool = True,
        timeout: Optional[float] = None,
    ) -> Resp:
        url = self.url(path)
        if self.scope_lock and not self.in_scope(url):
            return Resp(method=method, url=url, status=0,
                        error="fora-de-escopo", tag=tag, seq=self._next_seq())

        hdrs: Dict[str, str] = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        hdrs.update(self.extra_headers)
        if headers:
            hdrs.update(headers)

        cookie_val = cookies if cookies is not None else (self.static_cookies if use_session else "")
        if cookie_val:
            hdrs["Cookie"] = cookie_val

        body: Optional[bytes] = None
        req_body_str: Optional[str] = None
        if data is not None:
            if isinstance(data, dict):
                req_body_str = urllib.parse.urlencode(data)
                body = req_body_str.encode()
                hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
            elif isinstance(data, bytes):
                body = data
                req_body_str = data.decode("utf-8", "replace")
            else:
                req_body_str = str(data)
                body = req_body_str.encode()

        last: Optional[Resp] = None
        for attempt in range(self.retries + 1):
            self._limiter.wait()
            if self.jitter:
                time.sleep(random.uniform(0, self.jitter))
            r = self._do(url, method, body, hdrs, req_body_str, tag,
                         timeout or self.timeout, use_session)
            last = r
            # retry apenas em falha de transporte
            if r.ok or r.error in (None, "fora-de-escopo"):
                break
            if attempt < self.retries:
                time.sleep(0.4 * (attempt + 1))
        assert last is not None
        self._record(last)
        return last

    def _do(self, url, method, body, hdrs, req_body_str, tag, timeout, use_session) -> Resp:
        seq = self._next_seq()
        req = _Method(url, data=body, headers=hdrs, method=method.upper())
        t0 = time.monotonic()
        try:
            opener = self._opener if use_session else self._anon_opener
            resp = opener.open(req, timeout=timeout)
            status = resp.getcode()
            raw = resp.read(MAX_BODY)
            rh = {k.lower(): v for k, v in resp.headers.items()}
            resp.close()
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                raw = e.read(MAX_BODY)
            except Exception:
                raw = b""
            rh = {k.lower(): v for k, v in (e.headers or {}).items()}
        except (urllib.error.URLError, socket.timeout, ssl.SSLError, ConnectionError,
                OSError, ValueError) as e:
            return Resp(method=method.upper(), url=url, status=0,
                        error=f"{type(e).__name__}: {e}"[:200],
                        elapsed=time.monotonic() - t0, req_headers=hdrs,
                        req_body=req_body_str, seq=seq, ts=time.time(), tag=tag)

        elapsed = time.monotonic() - t0
        text = _decode(raw, rh)
        return Resp(
            method=method.upper(), url=url, status=status, headers=rh, body=text,
            raw_len=len(raw), elapsed=elapsed, req_headers=hdrs,
            req_body=req_body_str, location=rh.get("location"),
            seq=seq, ts=time.time(), tag=tag,
        )

    # convenience
    def get(self, path, **kw) -> Resp:
        return self.request(path, method="GET", **kw)

    def post(self, path, data=None, **kw) -> Resp:
        return self.request(path, method="POST", data=data, **kw)

    def head(self, path, **kw) -> Resp:
        return self.request(path, method="HEAD", **kw)

    def anon(self, path, **kw) -> Resp:
        """Requisicao deliberadamente sem sessao (teste de access control)."""
        kw["use_session"] = False
        kw.setdefault("tag", "anon")
        return self.request(path, **kw)

    # -------------------------------------------------------------- paralelo

    def map(
        self,
        items: Sequence[Any],
        fn: Callable[[Any], Any],
        *,
        desc: str = "",
        progress: Optional[Callable[[int, int, str], None]] = None,
    ) -> List[Any]:
        """Executa fn sobre items em paralelo, preservando ordem de entrada."""
        out: List[Any] = [None] * len(items)
        if not items:
            return []
        done = 0
        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futs = {pool.submit(_guard, fn, it): i for i, it in enumerate(items)}
            for fut in as_completed(futs):
                idx = futs[fut]
                out[idx] = fut.result()
                done += 1
                if progress:
                    progress(done, len(items), desc)
        return out


def _guard(fn, item):
    try:
        return fn(item)
    except Exception as e:  # modulo nunca derruba o scan
        return ("__error__", f"{type(e).__name__}: {e}")


def _decode(raw: bytes, headers: Dict[str, str]) -> str:
    enc = (headers.get("content-encoding") or "").lower()
    try:
        if "gzip" in enc:
            raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read()
        elif "deflate" in enc:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:
        pass
    ctype = headers.get("content-type", "")
    charset = "utf-8"
    if "charset=" in ctype:
        charset = ctype.split("charset=")[-1].split(";")[0].strip().strip('"') or "utf-8"
    for cs in (charset, "utf-8", "latin-1"):
        try:
            return raw.decode(cs)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")
