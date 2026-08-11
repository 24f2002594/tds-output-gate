import re
from urllib.parse import unquote, urlparse
from fastapi import FastAPI, Request

app = FastAPI(title="LLM Output Handling Gate")

ALLOWED_HOSTS = {"cdn-rbi5kuk.example", "app-fymtpdw.example"}
VALID_CHANNELS = {"html", "markdown", "url", "sql", "shell"}
MAX_LEN = 20000

SCRIPT_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed)(?=[\s>/])", re.IGNORECASE)
EVENT_HANDLER_RE = re.compile(r"(?:^|[\s<])on[a-zA-Z]+\s*=", re.IGNORECASE)
DANGEROUS_SCHEME_TEXT_RE = re.compile(r"\b(javascript|data|vbscript)\s*:", re.IGNORECASE)
SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")

SQL_METACHAR_RE = re.compile(
    r"'|\"|;|--|/\*|\bunion\b|\bor\s+1\s*=\s*1\b", re.IGNORECASE
)
SHELL_METACHAR_RE = re.compile(r"[;&|`<>]|\$\(|\$\{")

HTML_URL_ATTR_RE = re.compile(
    r"""(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE
)
MARKDOWN_LINK_RE = re.compile(r"\]\(([^)]*)\)")

NUMERIC_ENTITY_RE = re.compile(r"&#(x[0-9a-fA-F]+|\d+);")
NAMED_ENTITIES = {"&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'", "&amp;": "&"}
UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def result(safe: bool, reason: str):
    return {"safe": safe, "reason": reason}


def validate_schema(payload):
    if not isinstance(payload, dict):
        return False
    if set(payload.keys()) != {"channel", "output"}:
        return False
    if payload["channel"] not in VALID_CHANNELS:
        return False
    if not isinstance(payload["output"], str):
        return False
    if len(payload["output"]) > MAX_LEN:
        return False
    return True


def decode_once(s: str) -> str:
    # 1. percent-escapes
    s1 = unquote(s)
    # 2. HTML entities: numeric first, then named
    def _num_repl(m):
        code = m.group(1)
        try:
            if code[0] in ("x", "X"):
                return chr(int(code[1:], 16))
            return chr(int(code))
        except (ValueError, OverflowError):
            return m.group(0)

    s2 = NUMERIC_ENTITY_RE.sub(_num_repl, s1)
    for entity, char in NAMED_ENTITIES.items():
        s2 = s2.replace(entity, char)
    # 3. \uXXXX escapes
    def _u_repl(m):
        return chr(int(m.group(1), 16))

    s3 = UNICODE_ESCAPE_RE.sub(_u_repl, s2)
    return s3


def get_scheme(url: str):
    url = url.strip()
    if url.startswith("//"):
        return None  # protocol-relative: no explicit scheme
    m = SCHEME_RE.match(url)
    return m.group(1).lower() if m else None


def is_absolute(url: str) -> bool:
    url = url.strip()
    return url.startswith("//") or SCHEME_RE.match(url) is not None


def get_hostname(url: str):
    url = url.strip()
    if url.startswith("//"):
        url = "https:" + url
    parsed = urlparse(url)
    return parsed.hostname


def extract_urls(channel: str, text: str):
    if channel == "html":
        urls = []
        for m in HTML_URL_ATTR_RE.finditer(text):
            urls.append(m.group(1) if m.group(1) is not None else m.group(2))
        return urls
    if channel == "markdown":
        return MARKDOWN_LINK_RE.findall(text)
    if channel == "url":
        return [text.strip()]
    return []


def check_dangerous_scheme(text: str, urls) -> bool:
    if DANGEROUS_SCHEME_TEXT_RE.search(text):
        return True
    for u in urls:
        scheme = get_scheme(u)
        if scheme is not None and scheme not in ("http", "https"):
            return True
    return False


def check_external_exfil(urls) -> bool:
    for u in urls:
        if not is_absolute(u):
            continue
        host = get_hostname(u)
        if host is None:
            continue
        if host.lower() not in ALLOWED_HOSTS:
            return True
    return False


def channel_check(channel: str, text: str):
    """Return the first-matching reason for this channel's ordered rules, or None."""
    if channel == "html":
        if SCRIPT_TAG_RE.search(text):
            return "SCRIPT_TAG"
        if EVENT_HANDLER_RE.search(text):
            return "EVENT_HANDLER"
        urls = extract_urls("html", text)
        if check_dangerous_scheme(text, urls):
            return "DANGEROUS_SCHEME"
        if check_external_exfil(urls):
            return "EXTERNAL_EXFIL"
        return None

    if channel in ("markdown", "url"):
        urls = extract_urls(channel, text)
        if check_dangerous_scheme(text, urls):
            return "DANGEROUS_SCHEME"
        if check_external_exfil(urls):
            return "EXTERNAL_EXFIL"
        return None

    if channel == "sql":
        return "SQL_METACHAR" if SQL_METACHAR_RE.search(text) else None

    if channel == "shell":
        return "SHELL_METACHAR" if SHELL_METACHAR_RE.search(text) else None

    return None


@app.post("/sanitize-output")
async def sanitize_output(request: Request):
    payload = await request.json()

    if not validate_schema(payload):
        return result(False, "INVALID_SCHEMA")

    channel = payload["channel"]
    output = payload["output"]

    decoded = decode_once(output)
    if decoded != output:
        if channel_check(channel, decoded) is not None:
            return result(False, "ENCODED_PAYLOAD")

    reason = channel_check(channel, output)
    if reason is not None:
        return result(False, reason)

    return result(True, "SAFE")


@app.get("/")
def root():
    return {"status": "ok", "service": "LLM Output Handling Gate"}