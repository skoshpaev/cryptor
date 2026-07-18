"""Decrypt a package using answers to its two embedded question IDs.

Example:
    python3 decrypt.py
    # Paste the encoded string or enter a path to encrypted_*.txt.
    # Answer the two displayed questions to reveal the original text.

Dependency:
    python3 -m pip install cryptography
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_common import (
    ANSWER_FORMAT_DESCRIPTION,
    PackageError,
    build_aad,
    decode_package,
    derive_key,
    validate_answer_format,
)
from questions import QUESTIONS


def print_input_disclaimer() -> None:
    """Explain the expected format of every interactive value."""

    print("ВАЖНО — правила ввода:")
    print("  • Источник: зашифрованная строка или путь к TXT-файлу.")
    print(f"  • Ответы: {ANSWER_FORMAT_DESCRIPTION}.\n")


def read_package_input() -> str:
    """Read a package directly or from an existing UTF-8 text file."""

    raw_input = input(
        "Вставьте зашифрованную строку или укажите путь к файлу: "
    ).strip()
    if not raw_input:
        raise PackageError(
            "Зашифрованная строка или путь не указаны."
        )

    unquoted_input = raw_input
    if (
        len(raw_input) >= 2
        and raw_input[0] == raw_input[-1]
        and raw_input[0] in {'"', "'"}
    ):
        unquoted_input = raw_input[1:-1]

    # An encoded package is short enough for a path check in normal use.
    if len(unquoted_input) < 4096 and "\n" not in unquoted_input:
        try:
            candidate = Path(unquoted_input).expanduser()
            if candidate.is_file():
                file_content = candidate.read_text(encoding="utf-8").strip()
                if not file_content:
                    raise PackageError("Указанный файл пуст.")
                return file_content
            looks_like_path = (
                "/" in unquoted_input
                or "\\" in unquoted_input
                or unquoted_input.lower().endswith(".txt")
            )
            if looks_like_path:
                if candidate.exists():
                    raise PackageError(
                        "Указанный путь не является файлом."
                    )
                raise PackageError("Указанный файл не найден.")
        except (OSError, UnicodeError) as exc:
            raise PackageError(
                f"Не удалось прочитать файл: {exc}"
            ) from exc

    return unquoted_input


def read_answer(question_id: int) -> str:
    """Read a non-empty answer without echoing it in the terminal."""

    while True:
        answer = getpass.getpass(
            f"Ответ на вопрос «{QUESTIONS[question_id]}»: "
        )
        try:
            validate_answer_format(answer)
        except ValueError as exc:
            print(f"Ошибка: {exc}")
            continue
        return answer


def decrypt_package(encoded_package: str, answer_1: str, answer_2: str) -> str:
    """Validate and decrypt an encoded package with two supplied answers."""

    package = decode_package(encoded_package)
    first_id, second_id = package["question_ids"]
    key = derive_key(
        first_id,
        answer_1,
        second_id,
        answer_2,
        package["salt"],
    )
    plaintext = AESGCM(key).decrypt(
        package["nonce"],
        package["ciphertext"],
        build_aad(package["question_ids"]),
    )
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PackageError(
            "Расшифрованные данные не являются текстом UTF-8."
        ) from exc


def main() -> int:
    print_input_disclaimer()
    try:
        encoded_package = read_package_input()
        package = decode_package(encoded_package)
        first_id, second_id = package["question_ids"]

        print("Для расшифрования ответьте на два вопроса:")
        print(f"  {first_id}. {QUESTIONS[first_id]}")
        print(f"  {second_id}. {QUESTIONS[second_id]}", flush=True)

        first_answer = read_answer(first_id)
        second_answer = read_answer(second_id)
        plaintext = decrypt_package(encoded_package, first_answer, second_answer)

        # Remove direct references as soon as they are no longer needed.
        del first_answer, second_answer
    except InvalidTag:
        print(
            "Не удалось расшифровать — проверьте ответы.",
            file=sys.stderr,
        )
        return 1
    except PackageError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nОперация отменена.", file=sys.stderr)
        return 1

    print(f"Расшифрованный текст:\n{plaintext}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
