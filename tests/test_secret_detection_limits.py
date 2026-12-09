"""Unquoted YAML/INI secret values (closure-review limitation).

On f548db7 `password: changeme` (a plain word, no digit or symbol) was never redacted, because
the rule could not tell it from a type annotation such as `password: str`.
"""

import pytest

from patchpr.redaction import collect_secret_values, redact_text


@pytest.mark.parametrize(
    "text",
    [
        "database:\n  host: db.internal\n  password: changeme\n",
        "db_password: hunter\n",
        "auth:\n  token: abcdefgh  # production\n",
        "[client]\nsecret: correcthorsebattery\n",
    ],
)
def test_plain_word_yaml_values_are_redacted(text: str):
    secret = text.split(":")[-1].split("#")[0].strip()
    redacted, kinds = redact_text(text)
    assert secret not in redacted
    assert kinds
    assert redacted.count("[REDACTED]") == 1


@pytest.mark.parametrize(
    "code",
    [
        "class Settings(BaseModel):\n    password: str\n    api_key: SecretStr\n",
        "interface Creds {\n  token: string\n  password: string\n}\n",
        "@dataclass\nclass Login:\n    password: Password\n    auth_token: models.Token\n",
        "token: optional\n",
        "password: none\n",
    ],
)
def test_type_annotations_are_not_redacted(code: str):
    assert redact_text(code)[0] == code


def test_only_credential_like_yaml_values_are_learned_for_echo_scrubbing():
    """Long values are scrubbed everywhere; short dictionary-like words only where they are
    assigned, so a value such as `changeme` cannot clobber ordinary code elsewhere."""
    values = collect_secret_values("production:\n  password: correcthorsebatterystaple\n  token: changeme\n")
    assert "correcthorsebatterystaple" in values
    assert "changeme" not in values
