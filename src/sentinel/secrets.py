"""Remove credentials from text that is stored, printed or sent to a model."""

from __future__ import annotations

import re

_NAME = (
    r"(?:password|passwd|pwd|secret|(?:api|access|private|secret|signing)[_-]?key|token|credential)"
)
# A value that is only a placeholder, such as ${DB_PASSWORD}, {token} or <your-key>, is kept.
_REAL = (
    r"(?!\$[{(]|\$(?-i:[A-Z_][A-Z0-9_]*|[a-z_]+)(?:[\s\"',;@]|$)"
    r"|\{[^{}\s]*\}|\{\{|<[^<>\s]*>|%[(s])"
)
# The end of a line in a settings file: spaces, a comment, or the first half of a Windows line end.
_END = r"(?=[ \t]*\r?$|[ \t]+\#)"
# What stands between the lines of a private key: line ends, also written as \n in a string, the
# quotes around parts of it, and the headers of an encrypted one.
_KEY_GAP = r"(?:[\s\"'+,]|\\[nr]|(?:Proc-Type|DEK-Info|Comment):[^\n\\\"']*)"

# A named group "keep" stays in the text, so readers can still see that a credential is there.
SECRET_PATTERNS = (
    re.compile(
        r"(?P<keep>-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----)"
        rf"{_KEY_GAP}*+[A-Za-z0-9+/=]{{16,}}+(?:{_KEY_GAP}|[A-Za-z0-9+/=]{{16,}}+)*+"
        rf"(?:[A-Za-z0-9+/=]+(?={_KEY_GAP}*-----END))?"
    ),
    re.compile(r"sk-(?:proj|or|live)-[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?=[A-Za-z_-]{0,200}\d)[A-Za-z0-9_-]{20,}"),
    re.compile(r"AIza[A-Za-z0-9_-]{20,}"),
    re.compile(r"AQ\.[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}|\bglpat-[\w-]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\beyJ[\w-]{10,2000}\.eyJ[\w-]{10,}\.[\w-]*"),
    re.compile(
        r"(?i)(?P<keep>authorization[\"']?\]?\s*[:=,]\s*f?[\"']?(?:bearer|token|basic)\s+)"
        rf"{_REAL}[^\s,;\"']+"
    ),
    re.compile(
        rf"(?P<keep>\b[a-zA-Z][\w+.-]{{1,20}}://[^\s:/@\"']{{0,100}}:){_REAL}[^\s/@\"']+(?=@)"
    ),
    # password = "value", "apiKey": "value", config["SECRET_KEY"] = "value", password: str = "value"
    re.compile(
        rf"(?i)(?P<keep>{_NAME}[\"']?\]?\s*(?::\s*[a-z_][\w.\[\]| ]{{0,40}}(?==))?"
        rf"(?::=|=>|[:=])\s*[rbuf]?[\"']){_REAL}[^\"'\s]{{8,}}(?=[\"'])"
    ),
    # DB_PASSWORD=value in environment and properties files, but not an indented argument such as
    # password=password or password=user.password,
    re.compile(
        r"(?im)^(?![ \t]+(?:\w+=[A-Za-z_]\w*(?:(?:\.\w+)+,?|,)|(?-i:[a-z_]\w*)=[A-Za-z_]+)"
        r"[ \t]*\r?$)"
        rf"(?P<keep>[ \t]*(?:-[ \t]+|export[ \t]+|ENV[ \t]+)?[\w.-]*{_NAME}=)"
        rf"{_REAL}[^\s\"'(\[]{{4,}}{_END}"
    ),
    # password: value1 in YAML, but not a type in a program, such as token: sha256Hash;
    re.compile(
        rf"(?im)(?P<keep>^[ \t]*(?:-[ \t]+)?[\w.-]*{_NAME}:[ \t]+)"
        rf"{_REAL}(?=\S*\d)(?![a-z_$][\w.$]*[,;][ \t]*\r?$)[^\s\"'(\[]{{8,}}{_END}"
    ),
)


def _replace(match: re.Match[str]) -> str:
    kept = match.groupdict().get("keep") or ""
    # Line numbers must not move: evidence points at them.
    return f"{kept}[REDACTED]" + "\n" * match.group(0).count("\n", len(kept))


def redact_text(value: str) -> str:
    """Redact credentials without changing the number of lines."""
    for pattern in SECRET_PATTERNS:
        value = pattern.sub(_replace, value)
    return value


def redact_secrets(value: str, *, limit: int = 2_000) -> str:
    return redact_text(value)[:limit]
