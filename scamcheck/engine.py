"""Read one message and list the warning signs. No network, no storage."""
import re
from dataclasses import dataclass, field
from pathlib import Path

from .rules import BY_ID, RULES

LIMIT = 100 * 1024  # largest input, in bytes
NOTE = "No warning signs found does not mean the message is safe. Check with someone you trust."
ADVICE = (
    "Do not click, reply, or call the number in the message (CISA, Recognize and Report Phishing).",
    "Contact the organization with a phone number or site you already trust, such as the "
    "number on your card or your bill (FTC consumer advice).",
    "Never pay with gift cards, a wire transfer, or crypto because someone demands it "
    "(FTC consumer advice).",
    "If you paid or gave a code, call your bank or card issuer at once.",
    "Report scams to the FTC (ReportFraud.ftc.gov) in the United States, "
    "or to your national consumer authority elsewhere.",
)
SHORTENERS_FILE = Path(__file__).parent / "data" / "shorteners.txt"


@dataclass
class Finding:
    rule: str
    weight: int
    title: str
    why: str
    snippet: str

    def to_dict(self, snippets=True):
        d = {"rule": self.rule, "weight": self.weight, "title": self.title, "why": self.why}
        if snippets:
            d["snippet"] = self.snippet
        return d


@dataclass
class Report:
    band: str
    score: int
    findings: list = field(default_factory=list)

    def to_dict(self, snippets=True):
        return {
            "band": self.band,
            "score": self.score,
            "findings": [f.to_dict(snippets) for f in self.findings],
            "advice": list(ADVICE),
            "note": NOTE,
        }


def band_for(score, has_weight3=False):
    """Map a score to a band. A weight-3 rule makes the band 'some' at least."""
    if score >= 5:
        return "many"
    if score >= 1 or has_weight3:
        return "some"
    return "none"


# ---------- email headers ----------

_HEADER = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$")


def split_email(text):
    """Return (headers, body). headers is None when the text is not a raw email."""
    lines = text.splitlines()
    headers, last, i = {}, None, 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            break
        m = _HEADER.match(line)
        if m:
            last = m.group(1).lower()
            headers.setdefault(last, m.group(2).strip())
        elif line[:1] in (" ", "\t") and last:
            headers[last] += " " + line.strip()
        else:
            return None, text
        i += 1
    if not headers.keys() & {"from", "reply-to", "subject"}:
        return None, text
    return headers, "\n".join(lines[i + 1:])


# ---------- links ----------

_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def _load_shorteners():
    try:
        lines = SHORTENERS_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(x.strip().lower() for x in lines if x.strip() and not x.startswith("#"))


def parse_url(url):
    """Return (host, path, has_at). Plain string work, no network."""
    rest = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
    m = re.match(r"([^/?#]*)(.*)", rest)
    auth, tail = m.group(1), m.group(2)
    host = re.sub(r":\d*$", "", auth.rsplit("@", 1)[-1]).lower()
    path = re.match(r"/?([^?#]*)", tail).group(1)
    return host, path, "@" in auth


def odd_link(url, shorteners):
    host, path, has_at = parse_url(url)
    if has_at or host.startswith("[") or _IPV4.fullmatch(host):
        return True
    if "xn--" in host or host.count(".") >= 4 or host.count("-") >= 3:
        return True
    if any(re.search(r"[a-z][01][a-z]", label) for label in host.split(".")):
        return True
    if len(host) <= 8 and re.fullmatch(r"[A-Za-z0-9]{4,10}", path):
        return True
    return host.removeprefix("www.") in shorteners


def _clean(url):
    return url.rstrip(".,;:!?")


def detect_scm009(text, headers, body):
    shorteners = _load_shorteners()
    for m in _URL.finditer(text):
        url = _clean(m.group())
        if odd_link(url, shorteners):
            return url[:100]
    return None


_MD_LINK = re.compile(r"\[([^\]\n]{1,200})\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_HTML_LINK = re.compile(r"<a\s[^>]{0,300}?href=[\"']([^\"']{1,300})[\"'][^>]{0,300}>(.{0,300}?)</a>",
                        re.IGNORECASE | re.DOTALL)
_HOST_IN_TEXT = re.compile(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?![a-z0-9-])",
                           re.IGNORECASE)


def _norm_host(host):
    return host.lower().removeprefix("www.")


def detect_scm010(text, headers, body):
    if headers is None:
        return None
    pairs = [(m.group(1), m.group(2)) for m in _MD_LINK.finditer(body)]
    pairs += [(re.sub(r"<[^>]+>", "", m.group(2)), m.group(1)) for m in _HTML_LINK.finditer(body)]
    for visible, target in pairs:
        seen = _HOST_IN_TEXT.search(visible)
        if not seen or not target.lower().startswith("http"):
            continue
        shown, real = _norm_host(seen.group(1)), _norm_host(parse_url(target)[0])
        if shown != real:
            return f"{visible.strip()} -> {real}"[:100]
    return None


def detect_scm012(text, headers, body):
    if headers is None:
        return None
    addr = re.compile(r"[\w.+-]{1,64}@([\w-]+(?:\.[\w-]+)+)")
    sender = [_norm_host(d) for d in addr.findall(headers.get("from", ""))]
    reply = [_norm_host(d) for d in addr.findall(headers.get("reply-to", ""))]
    if (sender and reply and sender[0] != reply[0]) or len(set(sender)) > 1:
        return f"From: {headers.get('from', '')} / Reply-To: {headers.get('reply-to', '')}"[:100]
    return None


CUSTOM = {"SCM009": detect_scm009, "SCM010": detect_scm010, "SCM012": detect_scm012}


# ---------- main entry ----------

def _snippet(text, m):
    """Quote the match with a little context, on one line."""
    s, e = max(0, m.start() - 15), min(len(text), m.end() + 15)
    while 0 < s < m.start() and not text[s - 1].isspace():
        s += 1  # start on a whole word
    while m.end() < e < len(text) and not text[e].isspace():
        e -= 1  # end on a whole word
    out = " ".join(text[s:e].split())
    return out if len(out) <= 100 else out[:97] + "..."


def analyze(text):
    headers, body = split_email(text)
    scan = (headers.get("subject", "") + "\n" + body) if headers is not None else text
    fired = {}
    for rule in RULES:
        if rule.needs:
            continue  # gated rules run after the others
        snippet = _first_hit(rule, scan, headers, body)
        if snippet is not None:
            fired[rule.id] = snippet
    for rule in RULES:
        if rule.needs and any(n in fired for n in rule.needs):
            snippet = _first_hit(rule, scan, headers, body)
            if snippet is not None:
                fired[rule.id] = snippet
    findings = [
        Finding(rid, BY_ID[rid].weight, BY_ID[rid].title, BY_ID[rid].why, fired[rid])
        for rid in sorted(fired)
    ]
    score = sum(f.weight for f in findings)
    band = band_for(score, any(f.weight == 3 for f in findings))
    return Report(band, score, findings)


def _first_hit(rule, scan, headers, body):
    if rule.id in CUSTOM:
        return CUSTOM[rule.id](scan, headers, body)
    for pattern in rule.patterns:
        m = pattern.search(scan)
        if m:
            return _snippet(scan, m)
    return None
