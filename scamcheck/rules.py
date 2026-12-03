"""The warning-sign rules, kept as data.

Each rule has an ID, a weight (1 to 3), patterns, a title and plain-language text.
Rules SCM009, SCM010 and SCM012 need code (links and headers) and live in engine.py.
"""
import re
from dataclasses import dataclass


def _c(*patterns):
    """Compile patterns, case-insensitive."""
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


@dataclass(frozen=True)
class Rule:
    id: str
    weight: int
    title: str
    why: str
    more: str
    patterns: tuple = ()
    needs: tuple = ()  # fires only if one of these rules also fired


APOS = "['’]"
PHONE = r"(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])?\d{3}[\s.-]\d{4}"

RULES = (
    Rule(
        "SCM001", 2, "Rushes you to act",
        "The message tries to make you hurry. Scammers do this so you do not stop to think. "
        "Real offices give you time to check.",
        "Scammers set short deadlines so you will not ask a family member or call the real "
        "office. A real bank or agency does not mind if you take time to check. Stop, breathe, "
        "and talk to someone you trust before you do anything.",
        _c(r"\bact now\b", r"\bimmediately\b",
           r"\bwithin (?:the next )?\d+ (?:hours?|minutes?)\b",
           r"\blast chance\b", r"\bfinal notice\b", r"\burgent(?:ly)?\b"),
    ),
    Rule(
        "SCM002", 3, "Makes a threat",
        "The message scares you with arrest, a lawsuit, or a locked account. "
        "Fear is a tool scammers use to make you obey.",
        "Real police and courts do not threaten arrest by text or phone call to get money. "
        "A locked or closed account is also a common scare. Do not answer the threat. "
        "Contact the real organization with a number you already trust.",
        _c(r"\barrest(?:ed)?\b", r"\blawsuit\b", r"\blegal action\b",
           r"\b(?:account|card|access)\b[^.\n]{0,40}\b(?:suspended|locked|closed)\b",
           r"\bdeport(?:ed|ation)?\b", r"\bwarrants?\b"),
    ),
    Rule(
        "SCM003", 3, "Asks for an odd way to pay",
        "The message names a payment method that is hard to undo, such as gift cards, "
        "a wire, or crypto. Scammers like these because the money is hard to get back.",
        "Gift cards, prepaid cards, wire transfers, crypto, payment apps, and cash by courier "
        "are hard to trace and hard to reverse. Real offices do not demand them. "
        "If someone tells you to pay this way, stop.",
        _c(r"\bgift ?cards?\b", r"\bprepaid (?:debit |credit )?cards?\b",
           r"\bwire (?:transfer|the money|money)\b", r"\bcrypto(?:currency)?\b", r"\bbitcoin\b",
           r"\b(?:payment|send[- ]money) apps?\b",
           r"\bcourier\b[^.\n]{0,60}\bcash\b", r"\bcash\b[^.\n]{0,60}\bcourier\b"),
    ),
    Rule(
        "SCM004", 3, "Asks for a secret",
        "The message asks for a password, PIN, code, or ID number. "
        "A real company does not ask you to send these.",
        "Passwords, PINs, one-time codes, and Social Security numbers open your accounts. "
        "A one-time code sent to you is for you alone. Never read it to a caller "
        "or send it in a reply.",
        _c(r"\bpasswords?\b", rf"\b(?:your|the|a) pin\b", r"\bpin (?:number|code)\b",
           r"\b(?:one[- ]time|verification|security|confirmation) (?:pass)?codes?\b",
           r"\bsocial security (?:number|no)\b", r"\bssn\b",
           r"\b(?:full |entire )?card number\b",
           r"\bbank (?:login|log-in|details|account (?:number|login))\b"),
    ),
    Rule(
        "SCM005", 3, "Asks for remote access to your device",
        "The message asks you to install a program or let someone connect to your computer. "
        "This lets a stranger see and control your device.",
        "Scammers who get remote access can see your bank pages and your files. "
        "Do not install software or share your screen because a message or caller asks. "
        "If you did, turn off the device's network and call your bank.",
        _c(r"\binstall\b[^.\n]{0,40}\b(?:software|apps?|program|application|tool)\b",
           r"\bremote (?:access|desktop|support|control)\b", r"\bshare your screen\b",
           r"\b(?:let|allow) (?:me|us|him|her|them) (?:to )?connect\b"),
    ),
    Rule(
        "SCM006", 2, "Asks you to keep it secret",
        "The message tells you not to talk to anyone. "
        "Scammers want you alone so no one can warn you.",
        "A request for secrecy keeps family, friends, and your bank from stopping the scam. "
        "Real emergencies can be shared with people you trust. "
        "Tell someone about the message.",
        _c(rf"\b(?:do not|don{APOS}?t) (?:tell|share (?:this )?with) "
           r"(?:anyone|anybody|your (?:family|bank))\b",
           r"\bbetween us\b",
           r"\bkeep (?:this|it) (?:a )?(?:secret|quiet|confidential)\b",
           rf"\b(?:do not|don{APOS}?t) (?:call|contact|talk to) (?:the |your )?(?:bank|police)\b"),
    ),
    Rule(
        "SCM007", 2, "Offers something too good to be true",
        "The message offers a prize, a refund, or easy money. "
        "Real prizes do not ask you to pay first.",
        "Scammers promise prizes, lotteries, inheritances, or big returns to get your money "
        "or your data. If you did not enter a contest, you did not win. "
        "Any fee to collect a prize is a warning sign.",
        _c(r"\bprizes?\b", r"\blottery\b", rf"\byou(?:{APOS}ve| have)? won\b",
           r"\binheritance\b", r"\bunclaimed (?:funds|money|property)\b",
           r"\bguaranteed (?:returns?|profits?)\b",
           r"\brefund\b[^.\n]{0,40}\b(?:owed|due|waiting|pending|approved)\b",
           r"\b(?:easy|simple|fast)\b[^.\n]{0,30}\b(?:money|income|cash)\b",
           r"\bearn \$?\d[\d,]*(?:\.\d+)? ?(?:a|per|every|each) (?:day|week|hour)\b"),
    ),
    Rule(
        "SCM008", 1, "Claims to be an authority or a family member",
        "The message names an agency, a bank, or a relative in need, and it also hurries "
        "you, threatens you, or asks for odd payment.",
        "Scammers pretend to be a tax office, a bank, tech support, or your grandchild. "
        "This sign only counts when the message also hurries you, threatens you, "
        "or asks for an odd payment. Call the real organization or person on a number you know.",
        _c(r"\bgovernment (?:agency|office|department)\b",
           r"\b(?:tax office|revenue service|internal revenue|irs)\b",
           r"\bsocial security administration\b", r"\bbank\b",
           r"\bdelivery (?:service|company)\b", r"\btech(?:nical)? support\b",
           r"\byour (?:grandchild|grandson|granddaughter)\b"),
        needs=("SCM001", "SCM002", "SCM003"),
    ),
    Rule(
        "SCM009", 2, "Has a link that looks odd",
        "A link in the message looks wrong. It may use numbers, a lookalike spelling, "
        "or a short form that hides where it goes. Do not click it.",
        "The tool looks at the link's host name only. It flags a number host, "
        "a host with xn--, many dots, many hyphens, a digit hidden between letters "
        "(like a zero in place of an o), a user name before an @, or a short link. "
        "It never opens the link.",
    ),
    Rule(
        "SCM010", 2, "Link text and link target do not match",
        "The words you see in a link name one site, but the link goes to another site.",
        "In an email, the visible words of a link can say one thing while the link "
        "goes somewhere else. This sign needs a raw email with link markup. "
        "Type the real site into your browser yourself.",
    ),
    Rule(
        "SCM011", 1, "Asks you to call or text a number in the message",
        "The message tells you to call or text a phone number it gives. "
        "Use a number from your card, your bill, or the official site instead.",
        "A number in the message may reach the scammer, not the real office. "
        "Look up the real number on your card, your bill, or the official site. "
        "Then call that number.",
        _c(r"\b(?:call|text|dial|phone|contact|ring)\b[^\n]{0,40}?(?<!\d)" + PHONE + r"(?!\d)"),
    ),
    Rule(
        "SCM012", 2, "Sender and reply address do not match",
        "The email comes from one address, but replies go to a different address.",
        "In a raw email, the From address and the Reply-To address are on different sites, "
        "or the sender name shows one address while the real address is on another site. "
        "This sign needs the header lines at the top of the email.",
    ),
    Rule(
        "SCM013", 2, "Names a risky attachment",
        "The message names a file type that can run programs, or a file with two endings "
        "like .pdf.exe.",
        "Files ending in .exe, .scr, .js, .zip, or .iso can run code or hide it. "
        "A double ending such as .pdf.exe tries to look like a document. "
        "Do not open it. The tool only reads the file name in the text.",
        _c(r"[\w()-]{1,60}\.(?:exe|scr|js|zip|iso)\b",
           r"[\w()-]{1,60}\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf)"
           r"\.(?:exe|scr|js|bat|cmd|com|vbs|zip|iso|msi|lnk)\b"),
    ),
    Rule(
        "SCM014", 1, "Uses a generic greeting",
        "The message does not use your name. It says things like \"dear customer\". "
        "Real companies you deal with often use your name.",
        "Mass messages often start with a generic greeting because the sender does not "
        "know who you are. This sign is weak by itself. Look at the other signs too.",
        _c(r"\bdear (?:valued )?(?:customer|user|client|member|account holder)\b",
           r"\bdear sir(?: or |/| and )madam\b", r"\bvalued member\b"),
    ),
)

BY_ID = {r.id: r for r in RULES}
