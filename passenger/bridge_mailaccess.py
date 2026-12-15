"""Declarative e-mail existence specs adapted from MailAccess (MIT).

The bundled ``data/mailaccess_email_specs.json`` contains 137 non-intrusive
checks that are not covered by the native / user-scanner / holehe packs:
131 XenForo forum login probes plus Steam, edX, Evernote, RocketReach,
Femometer and My Period Tracker.

Each spec is a small request recipe (optional CSRF prefetch, main request and
response rules). Requests go through Passenger's shared polite client, and the
engine's verification + wildcard-control probes still apply.

On top of the literal spec rules this bridge understands the common XenForo
failure responses (including localised "user not found" / "incorrect
password" messages in JSON-wrapped HTML) so a decisive answer is not lost just
because a forum speaks another language.
"""

from __future__ import annotations

import html as html_lib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from . import impersonate
from .context import CheckContext
from .models import Outcome, SiteSpec
from .registry import SiteEntry

_DATA_PATH = Path(__file__).with_name("data") / "mailaccess_email_specs.json"
_CACHE: list[SiteEntry] | None = None

_CATEGORY_MAP = {
    "forum": "forum",
    "gaming": "gaming",
    "productivity": "productivity",
    "osint": "other",
    "education": "learning",
    "learning": "learning",
    "software": "other",
    "social": "social",
    "social_media": "social",
    "dev": "development",
    "programing": "development",
    "shopping": "shopping",
    "music": "music",
    "crm": "business",
    "jobs": "jobs",
    "travel": "travel",
    "dating": "dating",
    "health": "fitness",
    "community": "community",
    "news": "news",
    "hosting": "hosting",
    "creator": "creator",
    "entertainment": "entertainment",
    "adult": "adult",
    "porn": "adult",
    "sport": "sports",
    "sports": "sports",
    "finance": "finance",
    "other": "other",
}

_MISSING = object()


_SITE_BLOCKLIST = {"flickr"}


def mailaccess_available() -> bool:
    return _DATA_PATH.exists()


# ---------------------------------------------------------------------------
# Response classification helpers
# ---------------------------------------------------------------------------

_STRONG_CHALLENGE_MARKERS = (
    "just a moment...",
    "cf-chl",
    "captcha-delivery.com",
    "px-captcha",
    "attention required! | cloudflare",
    "checking your browser before accessing",
    "enable javascript and cookies to continue",
    "request unsuccessful. incapsula",
    "access to this page has been denied",
    "ddos-guard",
    "challenge-platform",
    "akamai bot manager",
)

_ERROR_CONTEXT_MARKERS = (
    "blockmessage--error",
    "errorpanel",
    '"status": "error"',
    '"status":"error"',
    '"errors"',
    "error-message",
    "error_message",
    "invalid-feedback",
    "alert-danger",
    'class="error',
    "class='error",
    "has-error",
    '"error":',
)

_ABSENT_PATTERNS = [
    r"(could not be found|couldn't be found|couldnt be found|user not found|username not found|account not found|no user with|user does not exist|username does not exist|account does not exist|unable to find (?:an |the )?(?:account|user)|member not found|requested user .{0,80} could not be found)",
    r"(пользовател|учетн|учётн|аккаунт|користувач|обліков).{0,80}(не\s+найден|не\s+существует|не\s+знайдено|не\s+існує|отсутств)|не\s+найден.{0,40}(пользовател|аккаунт)",
    r"(käyttäjä|käyttäjätunnus|jäsen|tunnus).{0,80}ei\s+löyty|ei\s+löytyny",
    r"(tài khoản|người dùng|thành viên).{0,80}(không tồn tại|không tìm thấy)|không tồn tại trong hệ thống",
    r"(usuario|cuenta|miembro).{0,80}(no se encuentra|no se encontró|no encontrad|no existe|no fue encontrad|no fue posible encontrar)|(no se encuentra|no se encontró|no fue posible encontrar).{0,50}(el |la )?(usuario|cuenta|miembro)",
    r"(utilisateur|compte|membre).{0,80}(introuvable|n'a pu être trouvé|n'existe pas|n'a pas été trouvé)",
    r"(utente|account|membro).{0,80}(non è stato trovato|non trovato|non esiste|introvabile)",
    r"(utilizador|usuário|conta|membro).{0,80}(não foi encontrado|não encontrad|não existe|não encontrei)",
    r"(użytkownik|nazwa użytkownika|konto|konta).{0,80}(nie znalezion|nie istnieje|nie można znaleźć)",
    r"(gebruiker|account|lid).{0,80}(kon niet gevonden|niet gevonden|bestaat niet)",
    r"(používateľ|uživatel|účet|užívateľ).{0,80}(nepodarilo nájsť|nebyl nalezen|neexistuje|sa nenašiel|nenašiel)",
    r"(benutzer|konto|mitglied).{0,80}(konnte nicht gefunden|nicht gefunden|existiert nicht)",
    r"(المستخدم|الحساب|العضو).{0,80}(غير موجود|لم يتم العثور)|تعذر\s+العثور\s+على\s+المستخدم",
    r"(kullanıcı|hesap|üye).{0,80}(bulunamadı|mevcut değil|böyle bir)",
    r"(pengguna|akun|anggota).{0,80}(tidak ditemukan|tidak ada|tidak terdaftar)",
    r"(用户|用户帐号|账号|會員).{0,20}(不存在|未找到|找不到)",
    r"(ユーザー|アカウント).{0,30}(見つかりません|存在しません)",
    r"(user|account|member).{0,60}(not found|does not exist|could not be found|isn't registered|is not registered)",
]

_EXISTS_PATTERNS = [
    r"(password you entered is incorrect|password is incorrect|incorrect password|wrong password|invalid password|password does not match|password was incorrect|entered password is incorrect|the password is incorrect|password you entered is not correct)",
    r"(неверн|неправильн|ошибочн|некорректн).{0,20}парол|парол.{0,30}(неверн|неверен|неправильн|ошибочн|не подходит)",
    r"(contraseña|clave|contrasena).{0,40}(incorrecta|no es correcta|inválida|errónea)",
    r"(mot de passe).{0,40}(incorrect|invalide|erroné|ne correspond pas)",
    r"(passwort).{0,40}(falsch|nicht korrekt|ungültig|stimmt nicht)",
    r"(senha|palavra-passe).{0,40}(incorreta|inválida|errada|não corresponde)",
    r"(password|parola d'ordine).{0,40}(non corretta|errata|non valida|sbagliata)",
    r"(wachtwoord).{0,40}(onjuist|verkeerd|niet correct|klopt niet)",
    r"(salasana).{0,40}(väärä|virheellinen|ei täsmää|on väärin)",
    r"(mật khẩu).{0,40}(không đúng|không chính xác|sai|không hợp lệ)",
    r"(hasło).{0,40}(nieprawidłowe|błędne|jest złe|nie zgadza)",
    r"(heslo).{0,40}(nesprávné|je nesprávné|neplatné|nesedí)",
    r"(şifre|parola).{0,40}(yanlış|hatalı|geçersiz|doğru değil)",
    r"(كلمة المرور|كلمة السر).{0,40}(غير صحيحة|خاطئة|غير صحيح)",
    r"(kata sandi|password).{0,40}(salah|tidak benar|tidak sesuai)",
    r"密码.{0,10}(不正确|错误)",
    r"パスワード.{0,20}(正しくありません|間違|誤り)",
]

_ABSENT_RE = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in _ABSENT_PATTERNS]
_EXISTS_RE = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in _EXISTS_PATTERNS]


def _decoded_text(json_value: Any) -> str:
    """Extract human-readable strings hidden inside JSON wrappers."""

    if not isinstance(json_value, dict):
        return ""
    parts: list[str] = []
    for key in ("templateHtml", "content", "message", "error", "error_message"):
        value = json_value.get(key)
        if isinstance(value, str) and value:
            parts.append(value)
    html_obj = json_value.get("html")
    if isinstance(html_obj, dict):
        for key in ("content", "message"):
            value = html_obj.get(key)
            if isinstance(value, str) and value:
                parts.append(value)
    errors = json_value.get("errors")
    if isinstance(errors, list):
        parts.extend(str(item) for item in errors)
    elif isinstance(errors, str):
        parts.append(errors)
    data = json_value.get("data")
    if isinstance(data, dict):
        for key in ("message", "error"):
            value = data.get(key)
            if isinstance(value, str) and value:
                parts.append(value)
    return "\n".join(parts)


def _normalize_blob(*texts: str) -> str:
    blob = "\n".join(t or "" for t in texts)
    blob = html_lib.unescape(blob)
    # Common HTML entities inside JSON-wrapped fragments
    blob = blob.replace("\\/", "/").replace("\\n", "\n").replace("\\t", " ")
    return re.sub(r"\s+", " ", blob).strip().lower()


def _classify_login_oracle(raw_text: str, decoded_text: str) -> str | None:
    """Classify localised XenForo-style login errors (exists / absent)."""

    blob = _normalize_blob(raw_text, decoded_text)
    if not blob:
        return None
    if not any(marker in blob for marker in _ERROR_CONTEXT_MARKERS):
        return None
    absent = any(rx.search(blob) for rx in _ABSENT_RE)
    exists = any(rx.search(blob) for rx in _EXISTS_RE)
    if absent and not exists:
        return "absent"
    if exists and not absent:
        return "exists"
    return None


# ---------------------------------------------------------------------------
# Spec helpers
# ---------------------------------------------------------------------------


def _json_at(payload: Any, path: list[Any]) -> Any:
    current = payload
    for key in path:
        if isinstance(current, dict) and key in current:
            current = current[key]
            continue
        if isinstance(current, list):
            try:
                current = current[int(key)]
                continue
            except (ValueError, IndexError, TypeError):
                return _MISSING
        return _MISSING
    return current


def _condition_met(
    cond: dict[str, Any],
    response: Any,
    text: str,
    json_body: Any,
    decoded: str = "",
) -> bool:
    if "status" in cond and response.status_code != int(cond["status"]):
        return False
    if "status_in" in cond and response.status_code not in cond["status_in"]:
        return False
    blob = text + "\n" + (decoded or "")
    if "text_contains" in cond and str(cond["text_contains"]) not in blob:
        return False
    if "text_equals" in cond and text.strip() != str(cond["text_equals"]):
        return False
    if "not_text_contains" in cond and str(cond["not_text_contains"]) in blob:
        return False
    if "header_contains" in cond:
        spec = cond["header_contains"]
        try:
            header_value = response.headers.get(str(spec.get("name") or ""), "")
        except Exception:
            header_value = ""
        if str(spec.get("sub")) not in str(header_value):
            return False
    if "json_eq" in cond:
        spec = cond["json_eq"]
        if _json_at(json_body, list(spec.get("path") or [])) != spec.get("value"):
            return False
    if "json_all" in cond:
        for spec in cond["json_all"]:
            if _json_at(json_body, list(spec.get("path") or [])) != spec.get("value"):
                return False
    if "json_key" in cond:
        if _json_at(json_body, list(cond["json_key"])) is _MISSING:
            return False
    if "json_contains" in cond:
        spec = cond["json_contains"]
        value = _json_at(json_body, list(spec.get("path") or []))
        if not isinstance(value, str) or str(spec.get("sub")) not in value:
            return False
    return True


def _extract_token(text: str, rule: dict[str, Any]) -> str | None:
    if "regex" in rule:
        pattern = str(rule["regex"])
        match = re.search(pattern, text)
        if match is None:
            # Some XenForo guests receive an empty ``_xfToken`` value; accept
            # an empty capture as a valid token instead of giving up.
            relaxed = pattern.replace('([^"]+)', '([^"]*)')
            if relaxed != pattern:
                match = re.search(relaxed, text)
        if match is None:
            return None
        if match.lastindex:
            return match.group(1)
        return match.group(0)
    body = text
    after = rule.get("after")
    before = rule.get("before")
    if after is not None:
        if str(after) not in body:
            return None
        body = body.split(str(after), 1)[1]
    if before is not None:
        if str(before) not in body:
            return None
        body = body.split(str(before), 1)[0]
    return body


def _sub(value: Any, tokens: dict[str, str]) -> Any:
    if isinstance(value, str):
        for key, replacement in tokens.items():
            value = value.replace("{" + key + "}", replacement)
        return value
    if isinstance(value, dict):
        return {k: _sub(v, tokens) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(v, tokens) for v in value]
    return value


async def _send(
    ctx: CheckContext,
    method: str,
    url: str,
    *,
    headers: Any,
    params: Any = None,
    data: Any = None,
    json_body: Any = None,
    content: Any = None,
    follow_redirects: bool = False,
    impersonated: bool = False,
):
    if impersonated:
        kwargs: dict[str, Any] = {
            "headers": headers or None,
            "allow_redirects": follow_redirects,
            "timeout": ctx.timeout,
        }
        if params is not None:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body
        elif data is not None:
            kwargs["data"] = data
        elif content is not None:
            kwargs["content"] = content
        return await impersonate.impersonate_request_async(method, url, **kwargs)
    kwargs = {
        "headers": headers or None,
        "follow_redirects": follow_redirects,
        "timeout": ctx.timeout,
    }
    if params is not None:
        kwargs["params"] = params
    if json_body is not None:
        kwargs["json"] = json_body
    elif data is not None:
        kwargs["data"] = data
    elif content is not None:
        kwargs["content"] = content
    return await ctx.client.request(method, url, **kwargs)


def _guard_response(ctx: CheckContext, response: Any, what: str) -> Outcome | None:
    try:
        text = response.text or ""
    except Exception:
        text = ""
    lowered = text[:4000].lower()
    if any(marker in lowered for marker in _STRONG_CHALLENGE_MARKERS):
        return ctx.unknown(
            f"{what}: bot challenge / block page (HTTP {response.status_code})",
            reason="blocked",
            evidence=f"mailaccess:challenge:{response.status_code}",
        )
    return ctx.guard_raw(response.status_code, text, response.headers, what=what)


def _extract_cookie(response: Any, name: str) -> str | None:
    try:
        jar = getattr(response, "cookies", None)
        if jar is not None:
            value = jar.get(name)
            if value:
                return str(value)
    except Exception:
        pass
    return None


async def _run_spec(ctx: CheckContext, defn: dict[str, Any]) -> Outcome:
    spec = defn.get("spec") or {}
    flow = str(defn.get("flow") or "login")
    tokens: dict[str, str] = {"email": ctx.email}
    use_impersonation = False

    prefetch = spec.get("prefetch")
    if isinstance(prefetch, dict) and prefetch.get("url"):
        pf_method = str(prefetch.get("method") or "GET").upper()
        pf_url = _sub(str(prefetch["url"]), tokens)
        pf_headers = _sub(prefetch.get("headers") or {}, tokens) or None
        pf_response = None
        try:
            pf_response = await _send(
                ctx, pf_method, pf_url, headers=pf_headers, follow_redirects=True
            )
        except Exception as exc:
            return ctx.unknown(
                f"prefetch failed ({type(exc).__name__})", reason="network_error"
            )
        guarded = _guard_response(ctx, pf_response, "MailAccess prefetch")
        if guarded is not None and impersonate.available():
            try:
                alt = await _send(
                    ctx, pf_method, pf_url, headers=pf_headers,
                    follow_redirects=True, impersonated=True,
                )
                alt_guarded = _guard_response(ctx, alt, "MailAccess prefetch")
                if alt_guarded is None:
                    pf_response, guarded, use_impersonation = alt, None, True
                else:
                    return guarded
            except Exception:
                return guarded
        if guarded is not None:
            return guarded

        def extract_all(response: Any) -> tuple[dict[str, str], str | None]:
            values: dict[str, str] = {}
            missing: str | None = None
            for var, rule in (prefetch.get("extract") or {}).items():
                token = None
                if isinstance(rule, dict):
                    if "cookie" in rule:
                        token = _extract_cookie(response, str(rule["cookie"]))
                    else:
                        token = _extract_token(response.text or "", rule)
                if token is None:
                    missing = str(var)
                    break
                values[str(var)] = str(token)
            return values, missing

        extracted, missing = extract_all(pf_response)
        if missing and not use_impersonation and impersonate.available():
            try:
                alt = await _send(
                    ctx, pf_method, pf_url, headers=pf_headers,
                    follow_redirects=True, impersonated=True,
                )
                alt_guarded = _guard_response(ctx, alt, "MailAccess prefetch")
                if alt_guarded is None:
                    extracted, missing = extract_all(alt)
                    if missing is None:
                        pf_response, use_impersonation = alt, True
            except Exception:
                pass
        if missing:
            return ctx.unknown(
                f"required token '{missing}' could not be extracted from prefetch page",
                reason="blocked" if pf_response.status_code in (401, 403) else "unsupported",
                evidence=f"mailaccess:prefetch:{pf_response.status_code}",
            )
        tokens.update(extracted)

    url = _sub(str(spec.get("url") or ""), tokens)
    if not url:
        return ctx.unknown("spec has no URL", reason="unsupported")
    method = str(spec.get("method") or "GET").upper()
    headers = _sub(spec.get("headers") or {}, tokens) or None
    params = _sub(spec["params"], tokens) if spec.get("params") else None
    json_body = _sub(spec["json"], tokens) if "json" in spec else None
    data = _sub(spec["form"], tokens) if "form" in spec and json_body is None else None
    content = _sub(str(spec["raw"]), tokens) if "raw" in spec and json_body is None and data is None else None
    follow = bool(spec.get("follow_redirects", False))

    send_kwargs = {
        "headers": headers,
        "params": params,
        "data": data,
        "json_body": json_body,
        "content": content,
        "follow_redirects": follow,
    }
    response = await _send(ctx, method, url, **send_kwargs, impersonated=use_impersonation)
    guarded = _guard_response(ctx, response, f"MailAccess ({flow})")
    if guarded is not None and not use_impersonation and impersonate.available():
        try:
            alt = await _send(ctx, method, url, **send_kwargs, impersonated=True)
            alt_guarded = _guard_response(ctx, alt, f"MailAccess ({flow})")
            if alt_guarded is None:
                response, guarded, use_impersonation = alt, None, True
        except Exception:
            pass
    if guarded is not None:
        return guarded

    # Follow canonical redirects (www vs non-www, http->https) while keeping
    # the POST body and method, which httpx would otherwise turn into a GET.
    if response.status_code in (301, 302, 303, 307, 308):
        try:
            location = response.headers.get("location")
        except Exception:
            location = None
        if location:
            try:
                target = urljoin(str(url), str(location))
                alt = await _send(
                    ctx, method, target, **send_kwargs, impersonated=use_impersonation
                )
                alt_guarded = _guard_response(ctx, alt, f"MailAccess ({flow})")
                if alt_guarded is None:
                    response, guarded = alt, None
            except Exception:
                pass

    raw_text = response.text or ""
    try:
        json_value = response.json()
    except Exception:
        json_value = None
    decoded = _decoded_text(json_value)

    try:
        content_type = str(response.headers.get("content-type", "")).lower()
    except Exception:
        content_type = ""
    stripped = raw_text.strip()
    json_like = ("json" in content_type) or stripped.startswith(("{", "["))

    for rule in spec.get("rules") or []:
        if not isinstance(rule, dict):
            continue
        when = rule.get("when") or {}
        verdict = rule.get("verdict")
        status_only = bool(when) and set(when.keys()) <= {"status", "status_in"}
        if status_only and verdict in ("exists", "absent"):
            # A bare HTTP status is only trustworthy when the response carries
            # a real JSON body (not an empty body or a block/HTML page).
            if not stripped or not json_like:
                continue
        if _condition_met(when, response, raw_text, json_value, decoded):
            if verdict == "exists":
                return ctx.registered(
                    f"e-mail exists ({flow} flow rule matched)",
                    confidence=0.80 if status_only else 0.86,
                    evidence="mailaccess:exists",
                )
            if verdict == "absent":
                return ctx.not_registered(
                    f"e-mail absent ({flow} flow rule matched)",
                    confidence=0.78 if status_only else 0.84,
                    evidence="mailaccess:absent",
                )
            if verdict == "rate_limited":
                return ctx.unknown(
                    "service signalled rate limit", reason="rate_limited",
                    evidence="mailaccess:rate_limited",
                )
            return ctx.unknown("spec rule returned inconclusive verdict", reason="ambiguous")

    if flow == "login":
        verdict = _classify_login_oracle(raw_text, decoded)
        if verdict == "absent":
            return ctx.not_registered(
                "login error indicates the user does not exist (localised oracle)",
                confidence=0.82,
                evidence="mailaccess:login_oracle:absent",
            )
        if verdict == "exists":
            return ctx.registered(
                "login error indicates the password is wrong, so the user exists (localised oracle)",
                confidence=0.84,
                evidence="mailaccess:login_oracle:exists",
            )

    default = str(spec.get("default") or "inconclusive")
    if default == "rate_limited":
        return ctx.unknown(
            "service signalled rate limit (default verdict)",
            reason="rate_limited",
            evidence="mailaccess:default:rate_limited",
        )
    if default == "absent":
        return ctx.not_registered(
            "e-mail absent (spec default verdict)",
            confidence=0.78,
            evidence="mailaccess:default:absent",
        )
    return ctx.unknown(
        f"no response rule matched (HTTP {response.status_code})",
        reason="ambiguous",
        evidence=f"mailaccess:http:{response.status_code}",
    )


def _make_check(defn: dict[str, Any]):
    async def check(ctx: CheckContext) -> Outcome:
        return await _run_spec(ctx, defn)

    return check


def load_mailaccess_entries() -> list[SiteEntry]:
    """Load the bundled MailAccess declarative e-mail specs."""

    global _CACHE
    if _CACHE is not None:
        return list(_CACHE)
    entries: list[SiteEntry] = []
    if not _DATA_PATH.exists():
        _CACHE = []
        return []
    try:
        payload = json.loads(_DATA_PATH.read_text(encoding="utf-8"))
        definitions = payload.get("sites", []) if isinstance(payload, dict) else []
    except Exception:
        definitions = []
    for defn in definitions:
        if not isinstance(defn, dict):
            continue
        site_id = str(defn.get("id") or "").strip()
        if not site_id or site_id in _SITE_BLOCKLIST or not isinstance(defn.get("spec"), dict):
            continue
        category = _CATEGORY_MAP.get(str(defn.get("category") or "other").lower(), "other")
        flow = str(defn.get("flow") or "login")
        high_value = bool(defn.get("high_value"))
        description = f"MailAccess declarative e-mail check ({flow} flow)."
        if high_value:
            description = f"MailAccess declarative e-mail check ({flow} flow, high-value)."
        spec = SiteSpec(
            name=site_id,
            domain=str(defn.get("domain") or "").strip().lower() or f"{site_id}.example",
            category=category,
            method="declarative_spec",
            description=description,
            source="mailaccess",
            adult=False,
            tags=("mailaccess", "declarative"),
            base_confidence=0.86,
        )
        entries.append(SiteEntry(spec=spec, check=_make_check(defn)))
    _CACHE = entries
    return list(entries)
