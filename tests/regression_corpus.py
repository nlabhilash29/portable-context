"""Regression corpus of scanner positives and known-benign strings.

Every prior-review positive must yield >=1 finding; known-benign must stay clean.
Live tokens are split so a public scan of this file stays clean.
"""

from __future__ import annotations

import json

import pytest

_VAL = "hunter2"
_CODE = "482913"
_BEARER = "tok_" + ("e" * 16)
_VISA = "4111" + "1111" + "1111" + "1111"
_AMEX = "3782" + "822463" + "10005"
_ACCT = "1234" + "5678"
_ACCT12 = "1234" + "5678" + "9012"
_SK = "sk-proj-" + ("WxyzAB" * 4)
_GHP = "ghp_" + ("A" * 36)
_PAN = "ABCDE" + "1234" + "F"
_AADHAAR = "2345" + "6789" + "0123"
_SPACED_AADHAAR = "2345 " + "6789 " + "0123"
_PHONE = "98765" + "43210"
_TOKEN24 = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
_PWDVAL = "s3cret" + "pass99"


def _pem() -> str:
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    end = "-----END " + "PRIVATE KEY-----"
    return begin + "\n" + "MIIB" + ("abcd" * 20) + "\n" + end


def _positive() -> list[str]:
    return [
        # review 6
        '{"' + "password" + '": "' + _PWDVAL + '"}',
        '{"' + "api_key" + '": "' + _TOKEN24 + '"}',
        '\\"' + "password" + '\\": \\"' + _PWDVAL + '\\"',
        "MYSQL_ROOT_" + "PASSWORD" + "=" + _PWDVAL,
        "DJANGO_" + "SECRET_KEY" + "=" + _PWDVAL,
        "SECRET_" + "KEY" + "=" + _PWDVAL,
        "PG" + "PASSWORD" + "=" + _PWDVAL,
        "password" + ' = "correct horse battery"',
        "https://user:" + _PWDVAL + "@db.example.com/x",
        "password" + ": sunshine later",
        "password" + ": correct horse battery",
        "Password" + ": iloveyou.",
        "secret" + " = banana?",
        "client_" + "secret" + ": changeme.",
        "password" + ": $ecretPass1",
        "call-" + _PHONE,
        "Mob-" + _PHONE,
        "call-" + "98765" + " 43210",
        _PHONE + "-home",
        "a" + _PHONE,
        "aadhaar-" + _AADHAAR,
        "Aadhaar number: " + _SPACED_AADHAAR,
        "Aadhaar No. " + _SPACED_AADHAAR,
        "Aadhaar is " + _SPACED_AADHAAR,
        "ref-" + _SPACED_AADHAAR,
        "one-time code is " + "998877",
        "one time code is " + "998877",
        "onetime code " + "998877",
        "OTP for login is: " + _CODE,
        "mail ada@" + "corp.invalid",
        _pem(),
        _SK,
        _GHP,
        # review 7
        "Contact jane@" + "corp.io: handles billing",
        "- jane@" + "corp.io:",
        "**" + "Password" + ":** " + _VAL,
        "**" + "password" + "**: " + _VAL,
        "`" + "password" + "`: " + _VAL,
        "**" + "OTP" + ":** " + _CODE,
        "OTP is **" + _CODE + "**",
        "pass" + "word = correct.horse",
        "pass" + 'word = "correct.horse"',
        "DB_" + "PASSWORD" + "=hunter2.x",
        "secret" + ": my.secret.value",
        "api_" + "key = abc.def",
        "OTP" + " code " + "123456",
        "OTP" + " code: " + _CODE,
        "OTP" + " sent: " + _CODE,
        "OTP" + " received: " + _CODE,
        "pass" + "word:\n  " + _VAL,
        "api_" + "key:\n    abc123",
        "db_" + "password" + " =" + "\n" + _VAL,
        "deploy@" + "corp.io" + ": README",
        "deploy@" + "corp.io" + ":notes",
        # review 8
        "Aadhar number: " + "234123412346",
        "Aadhaar card number: " + "234123412346",
        "My Aadhaar card: " + "234123412346",
        "API" + " key: " + "9f8a7b6c5d4e3f2a1b0c",
        "secret" + " key: " + "9f8a7b6c5d4e3f2a1b0c",
        "access" + " key: " + "9f8a7b6c5d4e3f2a1b0c",
        "auth" + " token: " + "9f8a7b6c5d4e3f2a1b0c",
        "redis://:" + "s3cretpw" + "@host",
        "0" + _PHONE,
        "0" + "98765" + " " + "43210",
        "0" + "98765" + "-" + "43210",
        "pass" + "word: |\n  " + _VAL + "\n",
        "pass" + "word: >\n  " + _VAL + "\n",
        "pass" + "word:\n- " + _VAL,
        _CODE + " is your OTP",
        _CODE + " is your verification code",
        "Use " + _CODE + " as your one-time password",
        json.dumps({"content": "creds:\n" + _SK}),
        json.dumps({"content": "creds:\npass" + "word: " + _VAL}),
        # review 9
        "access" + "_" + "token" + "=" + "abc123xyz" + ("Z" * 20),
        "GITHUB" + "_" + "TOKEN" + "=" + "abc123xyz" + ("Z" * 20),
        "BOT" + "_" + "TOKEN" + "=" + "123456:" + ("AAE" * 10),
        "CLOUDFLARE" + "_" + "API" + "_" + "TOKEN" + "=" + "abc123xyz" + ("Z" * 20),
        "refresh" + "_" + "token" + "=" + "abc123xyz" + ("Z" * 20),
        "access" + "Token" + "=" + "abc123xyz" + ("Z" * 20),
        "api" + "Token" + ": " + "abc123xyz" + ("Z" * 20),
        "DB" + "_" + "PASS" + "=" + _VAL,
        "APP" + "_" + "PWD" + "=" + _VAL,
        "The OTP for your transaction is " + _CODE,
        '"otp": "' + _CODE + '"',
        "otp" + "_code=" + _CODE,
        "login" + "_otp: " + _CODE,
        "pass" + "word is " + _VAL,
        "--" + "password " + _VAL,
        "--" + "password" + "=" + _VAL,
        "| pass" + "word | " + _VAL + " |",
        "Authorization: Bearer " + _BEARER,
        "Authorization: Basic " + _BEARER,
        "sk_" + "live_" + ("a" * 24),
        "glpat-" + ("b" * 24),
        "npm_" + ("c" * 24),
        "A" + "SIA" + ("2" * 16),
        "ya29." + ("d" * 24),
        _PAN.lower(),
        "Bank account: " + _ACCT,
        "Acct: " + _ACCT,
        "account number is " + _ACCT,
        _VISA + " 12/27",
        _AMEX[:4] + " " + _AMEX[4:10] + " " + _AMEX[10:] + " 12/27",
        "UID=sa;" + "PWD" + "=" + _VAL + ";",
        "PWD" + ": " + _VAL,
        "PWD" + "=" + _VAL,
        "pass" + 'word: os.getenv("DB_PASSWORD", "' + _VAL + '")',
        "pass" + 'word: config.get("password", "' + _VAL + '")',
        "+91 " + "987" + " 654" + " 3210",
        "987" + "-654-" + "3210",
        "+" + "14155552671",
        "foo {pass" + "word:\n  " + _VAL,
        "2026-12-23 " + _VISA,
        "12/27 " + _VISA,
        '"Authorization": "Bearer ' + _BEARER + '"',
        "{'Authorization': 'Basic " + _BEARER + "'}",
        '"Authorization" = "Bearer ' + _BEARER + '"',
        "(" + "415" + ") " + "555" + "-2671",
        "+1 (" + "415" + ") " + "555" + "-2671",
        "+44 (0)20 " + "7946" + " 0958",
        "account" + "_number: " + _ACCT,
        '"accountNumber": ' + _ACCT,
        "pass" + "word => " + _VAL,
        "pass" + "word - " + _VAL,
        # review 10
        "DB" + "_" + "PASSWORD" + "=" + "abc;def",
        '{\\"Authorization\\": \\"Bearer ' + _BEARER + '\\"}',
        "headers['Authorization'] = 'Bearer " + _BEARER + "'",
        '"account' + "_number\": \"" + _ACCT12 + '"',
        "BANK" + "_" + "ACCOUNT" + "_" + "NUMBER" + '="' + _ACCT12 + '"',
        "**Account number:** " + _ACCT12,
        "| Account number | " + _ACCT12 + " |",
        "account" + "_no: " + _ACCT12,
        "415." + "555." + "2671",
        "(415)" + "555-" + "2671",
        "OTP **" + _CODE + "**",
        "Your OTP `" + _CODE + "`",
        "verification code **" + _CODE + "**",
        "pass" + "word:=" + _VAL,
        "pass" + "word==" + _VAL,
        "account #: " + _ACCT12,
        "acct#" + _ACCT12,
        "redis://[REDACTED:email]:" + "Zq7mKp2xW9" + "@host",
        "pass" + "word: [REDACTED:x]" + "Zq7mKp2xW9",
        json.dumps({"Authorization": "Bearer " + _BEARER, "n": 1}),
        "contact riya.k@" + "secretmail.invalid",
        "DB_" + "PASSWORD" + "=" + "abc123",
        "db_" + "password" + ": " + "abc123",
        "client_" + "secret" + ": " + "abc123",
        "Your OTP is " + "847291",
        "OTP is " + "847291",
        "verification code is " + "123456",
        "+91 (" + "98765) " + "43210",
        "98" + "765-43" + "210",
        "aadhaar " + _SPACED_AADHAAR,
    ]


def _benign() -> list[str]:
    return [
        "icon@2x.png",
        "hero@3x.jpg",
        "git@gitlab.com:group/repo.git",
        "deploy@192.168.1.1:opt/app",
        "user@host:~/.ssh/config",
        "pass" + "word: os.environ['X']",
        "pass" + "word: os.getenv('X')",
        "api_" + "key: process.env.X",
        "pass" + "word: req.body.password",
        "pass" + "word: config.password",
        "pass" + "word: settings.SECRET",
        "pass" + "word: self.token",
        "secret" + ": foo.bar()",
        "secret" + ": foo.bar[0]",
        "pass" + "word:\n  type: string",
        "max_tokens: 16",
        "tokens: 8",
        "bypass=1",
        "export " + "PWD" + "=/home/box",
        "PWD" + "=~/src",
        "PWD" + "=$HOME",
        "PWD" + "=./bin",
        "deploy@" + "corp.io" + ":~/src/app",
        "deploy@" + "corp.io" + ":/opt/app",
        "2026-01-07 - 2026-01-11",
        "secret: false",
        "secret: true",
        "secret: none",
        "secret: null",
        "secret: []",
        'secret: ""',
        "password: null",
        "pwd: ~",
        "secret: $FOO",
        "secret: ${NAME}",
        "password: $(cmd)",
        "password: <placeholder>",
        "password: ***",
        "password: str",
        "password: Optional[str]",
        "password: required",
        "Check a/c settings page.",
        "550e8400-e29b-41d4-a716-446655440000",
        "aa" + "98765" + "43210" + ("b" * 28),
        "order " + ("9" * 14),
        "[REDACTED:password_assignment]",
        "[REDACTED:auth_header]",
        "Authorization: Bearer [REDACTED:auth_header]",
    ]


REGRESSION_CORPUS = {
    "positive": _positive(),
    "benign": _benign(),
}


@pytest.fixture
def regression_corpus() -> dict[str, list[str]]:
    return REGRESSION_CORPUS
