"""Read one message (SMS, chat, email text) and say which known scam signs are in it.
It never opens a link. Finding no sign does not mean the message is safe."""
import re
from urllib.parse import urlsplit

from .alerts import make

# The names scammers borrow, and the web domains that really belong to them.
BRANDS = {
    "DBS": (r"\b(dbs|posb|paylah)\b", ("dbs.com", "dbs.com.sg", "posb.com.sg")),
    "OCBC": (r"\bocbc\b", ("ocbc.com", "ocbc.com.sg")),
    "UOB": (r"\buob\b", ("uob.com.sg", "uobgroup.com")),
    "Singpass": (r"\bsingpass\b", ("singpass.gov.sg",)),
    "CPF": (r"\bcpf\b", ("cpf.gov.sg",)),
    "IRAS": (r"\biras\b", ("iras.gov.sg",)),
    "SingPost": (r"\bsingpost\b", ("singpost.com", "singpost.com.sg")),
    "Singtel": (r"\bsingtel\b", ("singtel.com",)),
    "StarHub": (r"\bstarhub\b", ("starhub.com",)),
    "LTA": (r"\b(lta|onemotoring)\b", ("lta.gov.sg",)),
    "Police": (r"\b(spf|singapore police)\b", ("police.gov.sg",)),
    "Shopee": (r"\bshopee\b", ("shopee.sg", "shopee.com")),
}
GOVERNMENT = {"Singpass", "CPF", "IRAS", "LTA", "Police"}
BANKS = {"DBS", "OCBC", "UOB"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "t.ly", "shorturl.at", "s.id", "rebrand.ly", "tiny.cc"}
CHEAP_ENDINGS = (".top", ".xyz", ".icu", ".cc", ".tk", ".ml", ".click", ".buzz", ".cfd", ".sbs", ".shop", ".live", ".vip", ".work")

ENDINGS = "com|sg|net|org|info|top|xyz|icu|cc|ly|me|click|shop|live|vip|sbs|cfd|io|co|apk|tk|ml|buzz|work|gy|gd|at|id|ru|cn|in|my|uk|au|hk"
# A name is taken whole: "dbs.com-verify.ru" must not be read as "dbs.com".
LINK = re.compile(r"\b(?:https?://|www\.)[^\s<>\"']+|(?<![a-z0-9\u00a1-\uffff.-])(?:[a-z0-9\u00a1-\uffff-]{1,63}\.){1,10}(?:" + ENDINGS +
                  r")(?![\w-]|\.\w)(?:/[^\s<>\"']*)?", re.I)
# "Never share your OTP" is a warning. The "never" has to govern the matched words, not an earlier clause.
NEGATED = re.compile(r"\b(never|do not|don't|will not|won't)( ever)?( ask( you)?( to| for)?)?( (transfer|move)\b[^,.;!?\n]*)?\s*$", re.I)

# "Never share or send your OTP": the second verb is still part of the warning.
ALSO_NEGATED = re.compile(r"\b(never|do not|don't|will not|won't)\b[^.!?,;:\n]*\b(or|nor)\s*$", re.I)

# (severity, title, pattern, what to do)
SIGNS = [
    ("high", "Asks you to reveal a one-time code or password",
     r"\b(send|share|tell|give|reply with|forward|provide|key in|enter)\b[^.!?\n]{0,40}\b(otp|one[- ]time (?:password|pin|code)|verification code|password|pin number)\b",
     "Never give a code or password to anyone who asks for it."),
    ("high", "Asks you to move money to a 'safe' or 'holding' account",
     r"\b(safe|safety|secure|holding|temporary|designated|police|mas)\s+(bank\s+)?account\b|\btransfer\b[^.!?\n]{0,40}\b(for (safekeeping|verification|investigation))",
     "No bank, police or government office asks this. Stop and call 1799."),
    ("high", "Asks you to install an app from outside the app store",
     r"\.apk\b|\b(install|download)\b[^.!?\n]{0,30}\b(this|our|the) (app|application|apk)\b|\b(anydesk|teamviewer|quicksupport)\b",
     "Do not install it. An app from a message can take over the phone."),
    ("medium", "Threatens something bad unless you act now",
     r"\b(suspended|frozen|locked|terminated|blocked|arrest(ed)?|warrant|fine[sd]?|legal action|court|unauthori[sz]ed)\b",
     "Do not use the number or link in the message. Contact the organisation yourself."),
    ("low", "Pushes you to hurry",
     r"\b(immediately|urgent(ly)?|within (the next )?\d+ ?(min|minute|hour|hr)s?|last chance|final notice|expires? (today|soon)|act now|asap)\b",
     "Slow down. Hurry is how checking gets skipped."),
    ("medium", "Offers easy money, a job or a prize",
     r"\b(earn|make|get)\b[^.!?\n]{0,30}(\$|sgd)\s?\d+[^.!?\n]{0,30}\b(day|daily|week|hour|task)|\b(part[- ]time|work from home)\b[^.!?\n]{0,60}(\$|sgd|whatsapp|telegram)|\b(you (have )?won|lucky draw|claim your (prize|reward))\b|\bguaranteed (returns?|profit)\b",
     "Real jobs and prizes do not ask you to pay or 'do tasks' first."),
    ("medium", "Asks for a small fee to release a parcel or refund",
     r"\b(parcel|package|delivery|shipment|refund)\b[^\n]{0,80}\b(fee|pay|payment|customs|redeliver)",
     "Check the tracking number on the courier's own site or app."),
    ("medium", "Asks you to send money",
     r"\b(need|send|make|do)\b[^.!?\n]{0,30}\b(transfer|paynow|gift ?cards?)\b",
     "Confirm by calling a number you already had before paying anything."),
 ("medium", "Someone claiming to be family or a boss on a new number",
     r"\b(my new (phone )?number|changed (my )?number|lost my phone)\b|\bare you free\b[^\n]{0,80}\b(gift ?cards?|transfer|urgent)",
     "Call the person on the number you already had."),
]


def domain_of(link):
    link = link.replace("\\", "/")          # browsers read a backslash as a slash
    raw = link if "://" in link else "http://" + link
    try:
        parts = urlsplit(raw.rstrip(".,;:!?)]}"))
        return (parts.hostname or "").rstrip("."), "@" in parts.netloc
    except ValueError:
        return "", False


def belongs(host, real):
    return any(host == d or host.endswith("." + d) for d in real)


def claims(name, text):
    """Does the message speak as this organisation, rather than just mention it?"""
    p = BRANDS[name][0]
    return bool(re.search(r"^\W*(?:from\s+)?" + p + r"[^:\n]{0,25}:|\bthis is (?:the )?" + p + r"|[-\u2013]\s*" + p + r"\W*$", text, re.I))


def link_signs(link, named, speaking):
    host, hidden = domain_of(link)
    if not host:
        return []
    out, real = [], [d for _, ds in BRANDS.values() for d in ds]
    if belongs(host, real) or host == "gov.sg" or host.endswith(".gov.sg"):
        return [("medium", "A bank is sending a clickable link", "Singapore banks do not send links by SMS. Open the bank's app instead.")] \
            if named & BANKS and not hidden else []
    if hidden:
        out.append(("high", "Link hides its real address behind an @ sign", "Do not open it."))
    before_query = link.lower().replace("\\", "/").split("?")[0]
    if any(re.search(r"(?<![\w-])" + re.escape(d) + r"(?![\w-])", before_query) for d in real):
        out.append(("high", "Link shows a real organisation's address but goes somewhere else", "Do not open it."))
    if re.fullmatch(r"[\d.]+", host):
        out.append(("high", "Link goes to a bare number address, not a name", "Do not open it."))
    if "xn--" in host or not host.isascii():
        out.append(("high", "Link uses look-alike letters", "Do not open it."))
    flat = host.translate(str.maketrans("0135", "oies")).replace("-", "")
    for name, (_, ds) in BRANDS.items():
        key = ds[0].split(".")[0]
        if name in speaking or key in re.split(r"[.\-]", host) or (len(key) >= 4 and key in flat):
            out.append(("high", f"Link is not {name}'s own website", f"{name} uses {ds[0]}. Type that yourself."))
            break
    if host in SHORTENERS:
        out.append(("medium", "Shortened link hides where it goes", "Do not open it unless you know the sender."))
    if host.endswith(CHEAP_ENDINGS):
        out.append(("medium", "Link ends in a domain ending often used for throwaway sites", "Do not open it."))
    return out or [("low", "Contains a link", "Check who really owns the address before opening it.")]


def first_real(pattern, text, sev):
    """The first match that is not part of a warning. After a negated one the search starts again one
    letter further on, so "do not tell anyone, just send the OTP" still finds "send the OTP"."""
    rx, pos = re.compile(pattern, re.I), 0
    while m := rx.search(text, pos):
        clause = re.split(r"[.!?,;:\n]", text[max(0, m.start() - 200):m.start()])[-1]
        if sev != "high" or not (NEGATED.search(clause) or ALSO_NEGATED.search(clause)):
            return m
        pos = m.start() + 1
    return None


def check(text, sender=""):
    named = {n for n, (p, _) in BRANDS.items() if re.search(p, text, re.I)}
    found = []
    for sev, title, pattern, step in SIGNS:
        m = first_real(pattern, text, sev)
        if m:
            found.append((sev, title, m.group(0), step))
    speaking = {n for n in named if claims(n, text) or found}   # named, and pushing you to do something
    for link in dict.fromkeys(LINK.findall(text)):
        found += [(s, t, link, step) for s, t, step in link_signs(link, named, speaking)]
    if sender and speaking & GOVERNMENT and sender.lower() != "gov.sg":
        found.append(("high", "Says it is from the government but the sender is not gov.sg", sender,
                      "Government SMS comes from the sender ID gov.sg. Some emergency and NS messages are exceptions."))
    order = {"high": 0, "medium": 1, "low": 2}
    found.sort(key=lambda f: order[f[0]])
    return [make(s, t, "T1566", entity=sender, evidence=e[:120], next_step=step) for s, t, e, step in found]


def verdict(found):
    n = [a["severity"] for a in found]
    if "high" in n or n.count("medium") >= 2:
        return "likely a scam"
    if "medium" in n:
        return "be careful"
    return "no strong sign found, which does not make it safe"
