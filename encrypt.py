"""Encrypt one line of text using answers to two security questions.

Example:
    python3 encrypt.py
    # Select two different questions, enter both answers, then enter the text.
    # Copy the resulting string or use the generated encrypted_*.txt file.

Dependency:
    python3 -m pip install cryptography
"""

from __future__ import annotations

import getpass
import os
import sys
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_common import (
    ANSWER_FORMAT_DESCRIPTION,
    NONCE_SIZE,
    SALT_SIZE,
    build_aad,
    derive_key,
    encode_package,
    validate_answer_format,
)
from questions import QUESTIONS


def print_questions() -> None:
    """Print every available security question with its stable ID."""

    print("Доступные секретные вопросы:")
    for question_id, question in enumerate(QUESTIONS):
        print(f"  {question_id}. {question}")


def print_input_disclaimer() -> None:
    """Explain the expected format of every interactive value."""

    print("ВАЖНО — правила ввода:")
    print("  • Номера вопросов: целые числа от 0 до 9.")
    print(f"  • Ответы: {ANSWER_FORMAT_DESCRIPTION}.")
    print("  • Шифруемый текст: любые символы, но только одна строка.\n")


def read_question_id(prompt: str, excluded: set[int] | None = None) -> int:
    """Read a valid question ID, retrying after invalid input."""

    excluded = excluded or set()
    while True:
        raw_value = input(prompt).strip()
        try:
            question_id = int(raw_value)
        except ValueError:
            print("Ошибка: введите целое число от 0 до 9.")
            continue

        if not 0 <= question_id < len(QUESTIONS):
            print(
                f"Ошибка: номер должен быть от 0 до {len(QUESTIONS) - 1}."
            )
            continue
        if question_id in excluded:
            print("Ошибка: выберите другой вопрос.")
            continue
        return question_id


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


def encrypt_text(
    plaintext: str,
    question_id_1: int,
    answer_1: str,
    question_id_2: int,
    answer_2: str,
) -> str:
    """Encrypt text and return a self-contained encoded package."""

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    question_ids = [question_id_1, question_id_2]
    key = derive_key(question_id_1, answer_1, question_id_2, answer_2, salt)
    ciphertext = AESGCM(key).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        build_aad(question_ids),
    )
    return encode_package(question_ids, salt, nonce, ciphertext)


def save_package(encoded_package: str) -> Path:
    """Save the exact package string next to this script."""

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    output_path = Path(__file__).resolve().parent / f"encrypted_{timestamp}.txt"
    output_path.write_text(encoded_package, encoding="utf-8")
    return output_path


def main() -> int:
    print_input_disclaimer()
    print_questions()
    try:
        first_id = read_question_id("Номер первого вопроса: ")
        second_id = read_question_id(
            "Номер второго вопроса: ", excluded={first_id}
        )
        first_answer = read_answer(first_id)
        second_answer = read_answer(second_id)
        plaintext = input("Строка для шифрования (любые символы): ")

        encoded_package = encrypt_text(
            plaintext,
            first_id,
            first_answer,
            second_id,
            second_answer,
        )

        # Remove direct references as soon as they are no longer needed.
        del first_answer, second_answer

        output_path = save_package(encoded_package)
    except (EOFError, KeyboardInterrupt):
        print("\nОперация отменена.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Ошибка сохранения файла: {exc}", file=sys.stderr)
        return 1

    print(f"\nЗашифрованная строка:\n{encoded_package}")
    print(f"\nСохранено в файл: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
