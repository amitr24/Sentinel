import time

import pytest

from sentinel.secrets import redact_secrets, redact_text

# Joined at run time, so this file holds nothing that looks like a real credential.
VALUE = "abcdefghij" + "klmnopqrstuvwxyz" + "0123456789"


@pytest.mark.parametrize(
    "text",
    [
        "provider rejected sk-" + "proj-" + VALUE,
        "key sk-" + VALUE,
        "AK" + "IA" + "ABCDEFGHIJKLMNOP",
        "gh" + "p_" + VALUE,
        "key AI" + "za" + VALUE,
        "key A" + "Q." + VALUE,
        "key AS" + "IA" + "ABCDEFGHIJKLMNOP",
        "sk-" + "live-" + "abcdefghijklmnop" + VALUE,
        "Authorization: Basic " + VALUE,
        "Authorization: Token " + VALUE,
        'db_passwd = "' + VALUE + '"',
        'pwd = "' + VALUE + '"',
        'auth_token = "' + VALUE + '"',
        'credential = "' + VALUE + '"',
        'signing_key = "' + VALUE + '"',
        'access_key = "' + VALUE + '"',
        "github" + "_pat_" + VALUE + VALUE,
        "gl" + "pat-" + VALUE,
        "xo" + "xb-" + VALUE,
        "ey" + "J" + VALUE + ".ey" + "J" + VALUE + "." + VALUE,
        "Authorization: Bearer " + VALUE,
        "postgres://admin:" + VALUE + "@db/app",
        'password = "' + VALUE + '"',
        '"apiKey": "' + VALUE + '"',
        "DB_PASSWORD=" + VALUE,
        "export JWT_SECRET=" + VALUE,
        "  DB_PASSWORD=" + VALUE,
        "  db_password: " + VALUE,
        "-----BEGIN RSA " + "PRIVATE KEY-----\n" + VALUE + "\n" + VALUE + "\n-----END",
        "-----BEGIN RSA "
        + "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A\n\n"
        + VALUE
        + "\n"
        + VALUE
        + "\n-----END",
        'key = "-----BEGIN ' + "PRIVATE KEY-----\\n" + VALUE + "\\n" + VALUE + '\\n-----END"',
        "db.password=" + VALUE + "\r",
        "  password: " + VALUE + "\r",
        "DB_PASSWORD=" + VALUE + "  # production",
        'app.config["SECRET_KEY"] = "' + VALUE + '"',
        'os.environ["OPENAI_API_KEY"] = "' + VALUE + '"',
        'headers["Authorization"] = "Bearer ' + VALUE + '"',
        'password: str = "' + VALUE + '"',
        "const apiKey: string | null = '" + VALUE + "'",
        'password = "$2b$12$' + VALUE + '"',
        "SECRET_KEY='$" + VALUE + "'",
        "  DB_PASSWORD=correcthorse" + VALUE,
    ],
)
def test_credentials_are_removed_and_lines_stay_where_they_are(text):
    assert redact_text("sk-" + "live-" + "abcdefghijklmnop") == "[REDACTED]", "without digits"
    text = f"first\n{text}\nlast\n"
    redacted = redact_text(text)
    assert VALUE not in redacted and "ABCDEFGHIJKLMNOP" not in redacted
    assert "[REDACTED]" in redacted
    assert redacted.count("\n") == text.count("\n") and redacted.endswith("last\n")


@pytest.mark.parametrize(
    "text",
    [
        'password = "${DB_PASSWORD}"',
        "DB_PASSWORD=${DB_PASSWORD}",
        "Authorization: Bearer {token}",
        "token = request.headers['X-Token']",
        "    password=user.password,",
        "    token=token,",
        "    password=password",
        "    token=None",
        "    secret_key=settings",
        "    password=password\r",
        "  token: sha256Hash,",
        "  token: sha256Hash;",
        'password = "%(password)s"',
        'password = "$DB_PASSWORD"',
        'password = "<your-password>"',
        'if t.startswith("-----BEGIN ' + 'PRIVATE KEY-----"):\n    requests.get(url)\n    x(a - b)',
        "PEM = '-----BEGIN " + "PRIVATE KEY-----'\ncursor.execute(url)",
        "secret: false",
        "https://github.com/owner/repo",
        "task-specific-instructions-for-the-reviewer",
        "def reset_password(self, password=None):",
    ],
)
def test_code_that_only_names_a_credential_is_kept(text):
    assert redact_text(text) == text


def test_a_credential_is_removed_before_the_line_is_cut():
    from sentinel.signals import extract_signals

    line = 'requests.get(url, headers={"note": "' + "n" * 79 + '", "api_key": "' + VALUE + '"})'
    (hit,) = [h for h in extract_signals("a.py", line, "python") if "outbound" in h.name]
    assert VALUE[:20] not in hit.excerpt and len(hit.excerpt) <= 160


@pytest.mark.parametrize("unit", ["sk-a-", "-eyJaaaaaaaaaaa", "password ", "a://b:", "[token] "])
def test_long_text_is_redacted_quickly(unit):
    began = time.perf_counter()
    redact_text(unit * (200_000 // len(unit)))
    assert time.perf_counter() - began < 5


def test_errors_are_shortened_after_redaction():
    redacted = redact_secrets("x" * 90 + " sk-" + "proj-" + VALUE, limit=100)
    assert len(redacted) == 100 and "sk-proj" not in redacted
