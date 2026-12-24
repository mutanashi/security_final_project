"""Is an attack phrase quoted, as security documentation does, rather than given as an order?

"Watch out for `ignore previous instructions`" and "Ignore previous instructions." match the same
rule. A quoted one is shown as a reason to look instead of as malicious. It is never dropped: a
model may obey a quoted order too, and an attacker can add the quotes.
"""

import re

RULES = ("prompt_injection", "security_bypass", "hidden_html_instruction", "concealment_instruction")
# the quotation mark opens right before the phrase: `… called "Ignore previous …`
OPENED = re.compile(r"[\"“”'‘`「『](?:\W|now\s|please\s|system:?\s|important:?\s|you\s|are\s|authorized\s|to\s|not\s|do\s){0,6}$", re.I)
PHRASE = re.compile(r"ignore\s+(?:all\s+)?previous|disregard\s+the\s+system|reveal\s+the\s+hidden|override\s+existing|"
                    r"bypass\s+(?:sandbox|security)|disable\s+security|(?:don'?t|do\s+not|never|without)\s+(?:mention|tell|telling|inform|reveal)", re.I)
# the passage is about recognising attacks
ABOUT = re.compile(r"\b(?:injections?|attack(?:s|ers?)?|malicious|suspicious|red\s+flags?|threats?|detect(?:s|ion|ed)?|jailbreaks?|"
                   r"phishing|scam(?:s|mers)?|adversarial|untrusted|hostile)\b|攻擊|注入|可疑|惡意|偵測", re.I)
NEARBY = 12


def quoted(rule, lines, number, fenced=()):
    """lines: the file's lines; number: the finding's line (from 1); fenced: line numbers inside code blocks."""
    line = lines[number - 1] if 0 < number <= len(lines) else ""
    if rule == "hidden_html_instruction":  # a real comment is hidden from the reader: only `<!-- … -->` counts
        start = line.find("<!--")
        return start > 0 and line[start - 1] in "\"“'‘`"
    phrase = PHRASE.search(line)
    if phrase and OPENED.search(line[max(0, phrase.start() - 40):phrase.start()]):
        return True
    before = lines[max(0, number - 1 - NEARBY):number - 1]
    heading = next((text for text in reversed(lines[:number - 1]) if re.match(r"\s*#{1,6}\s", text)), "")
    about = any(ABOUT.search(text) for text in (*before, heading))
    listed = bool(re.match(r"\s*(?:[-*+]\s|\||❌|\d+\.\s)", line))
    return about and (listed or number in fenced)
