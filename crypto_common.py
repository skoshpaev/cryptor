"""Shared cryptographic and package-format helpers."""

from __future__ import annotations

import base64
import json
import unicodedata
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from questions import QUESTIONS


PACKAGE_VERSION = 1
ALGORITHM = "AES-256-GCM"
KDF_NAME = "PBKDF2-HMAC-SHA256"
KDF_ITERATIONS = 600_000
SALT_SIZE = 16
NONCE_SIZE = 12
ANSWER_FORMAT_DESCRIPTION = (
    "одно слово только из строчных латинских букв a-z "
    "(без пробелов, цифр и спецсимволов)"
)

_PACKAGE_FIELDS = {
    "version",
    "algorithm",
    "kdf",
    "iterations",
    "question_ids",
    "salt",
    "nonce",
    "ciphertext",
}


class PackageError(ValueError):
    """Raised when an encrypted package is malformed or unsupported."""


def normalize_answer(answer: str) -> str:
    """Normalize harmless Unicode, case, and surrounding-space differences."""

    normalized = unicodedata.normalize("NFKC", answer).strip().casefold()
    if not normalized:
        raise ValueError("Ответ не может быть пустым.")
    return normalized


def validate_answer_format(answer: str) -> None:
    """Reject answers that do not follow the documented input convention."""

    if (
        not answer
        or not answer.isascii()
        or not answer.isalpha()
        or not answer.islower()
    ):
        raise ValueError(f"Ответ должен содержать {ANSWER_FORMAT_DESCRIPTION}.")


def derive_key(
    question_id_1: int,
    answer_1: str,
    question_id_2: int,
    answer_2: str,
    salt: bytes,
) -> bytes:
    """Derive a 256-bit key from the ordered question-and-answer pairs."""

    key_material = json.dumps(
        [
            [question_id_1, normalize_answer(answer_1)],
            [question_id_2, normalize_answer(answer_2)],
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(key_material)


def build_aad(question_ids: list[int]) -> bytes:
    """Build authenticated metadata bound to the ciphertext."""

    metadata = {
        "algorithm": ALGORITHM,
        "iterations": KDF_ITERATIONS,
        "kdf": KDF_NAME,
        "question_ids": question_ids,
        "version": PACKAGE_VERSION,
    }
    return json.dumps(
        metadata,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def encode_package(
    question_ids: list[int],
    salt: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> str:
    """Serialize an encrypted package as one URL-safe base64 string."""

    package = {
        "version": PACKAGE_VERSION,
        "algorithm": ALGORITHM,
        "kdf": KDF_NAME,
        "iterations": KDF_ITERATIONS,
        "question_ids": question_ids,
        "salt": _encode_bytes(salt),
        "nonce": _encode_bytes(nonce),
        "ciphertext": _encode_bytes(ciphertext),
    }
    raw_json = json.dumps(
        package,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw_json).decode("ascii")


def decode_package(encoded: str) -> dict[str, Any]:
    """Decode and strictly validate an encrypted package."""

    if not encoded:
        raise PackageError("Зашифрованная строка пуста.")

    try:
        raw_json = base64.b64decode(
            encoded.encode("ascii"), altchars=b"-_", validate=True
        )
        package = json.loads(raw_json.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise PackageError(
            "Зашифрованная строка имеет неверный формат."
        ) from exc

    if not isinstance(package, dict) or set(package) != _PACKAGE_FIELDS:
        raise PackageError(
            "Зашифрованная посылка повреждена или имеет неверную структуру."
        )
    if (
        type(package["version"]) is not int
        or package["version"] != PACKAGE_VERSION
    ):
        raise PackageError(
            "Версия зашифрованной посылки не поддерживается."
        )
    if package["algorithm"] != ALGORITHM:
        raise PackageError(
            "Алгоритм шифрования в посылке не поддерживается."
        )
    if (
        package["kdf"] != KDF_NAME
        or type(package["iterations"]) is not int
        or package["iterations"] != KDF_ITERATIONS
    ):
        raise PackageError(
            "Параметры получения ключа в посылке не поддерживаются."
        )

    question_ids = package["question_ids"]
    if (
        not isinstance(question_ids, list)
        or len(question_ids) != 2
        or any(type(question_id) is not int for question_id in question_ids)
        or any(
            not 0 <= question_id < len(QUESTIONS)
            for question_id in question_ids
        )
        or question_ids[0] == question_ids[1]
    ):
        raise PackageError("Номера вопросов в посылке некорректны.")

    package["salt"] = _decode_bytes(package["salt"], "соль", exact_size=SALT_SIZE)
    package["nonce"] = _decode_bytes(
        package["nonce"], "nonce", exact_size=NONCE_SIZE
    )
    package["ciphertext"] = _decode_bytes(
        package["ciphertext"], "шифротекст", minimum_size=16
    )
    return package


def _encode_bytes(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def _decode_bytes(
    value: Any,
    field_name: str,
    *,
    exact_size: int | None = None,
    minimum_size: int | None = None,
) -> bytes:
    if not isinstance(value, str):
        raise PackageError(
            f"Поле «{field_name}» имеет неверный тип."
        )
    try:
        decoded = base64.b64decode(
            value.encode("ascii"), altchars=b"-_", validate=True
        )
    except (UnicodeEncodeError, ValueError) as exc:
        raise PackageError(f"Поле «{field_name}» повреждено.") from exc

    if exact_size is not None and len(decoded) != exact_size:
        raise PackageError(
            f"Поле «{field_name}» имеет неверную длину."
        )
    if minimum_size is not None and len(decoded) < minimum_size:
        raise PackageError(
            f"Поле «{field_name}» имеет неверную длину."
        )
    return decoded
