"""Pseudonimiza identificadores em logs sintéticos antes da modelagem."""

import argparse
import csv
import hmac
import os
from pathlib import Path
from typing import Literal, Mapping

PseudonymField = Literal["user_id", "ip_address"]
MIN_SALT_BYTES = 16


def _validate_salt(salt: bytes) -> None:
    """Rejeita chaves vazias ou curtas demais para uso como segredo."""
    if len(salt) < MIN_SALT_BYTES:
        raise ValueError(f"O segredo deve ter pelo menos {MIN_SALT_BYTES} bytes.")


def pseudonymize_identifier(
    value: str,
    salt: bytes,
    *,
    namespace: PseudonymField,
) -> str:
    """Gera um pseudônimo HMAC estável, separado por tipo de identificador."""
    _validate_salt(salt)
    if not value.strip():
        raise ValueError("O identificador não pode ser vazio.")

    message = f"{namespace}:{value}".encode("utf-8")
    return hmac.new(salt, message, digestmod="sha256").hexdigest()


def pseudonymize_event(event: Mapping[str, str], salt: bytes) -> dict[str, str]:
    """Copia um evento e substitui usuário e IP por pseudônimos."""
    _validate_salt(salt)
    missing_fields = {"user_id", "ip_address"} - event.keys()
    if missing_fields:
        raise ValueError(f"Campos obrigatórios ausentes: {', '.join(sorted(missing_fields))}.")

    pseudonymized = dict(event)
    pseudonymized["user_id"] = pseudonymize_identifier(
        event["user_id"],
        salt,
        namespace="user_id",
    )
    pseudonymized["ip_address"] = pseudonymize_identifier(
        event["ip_address"],
        salt,
        namespace="ip_address",
    )
    return pseudonymized


def pseudonymize_csv(input_path: Path, output_path: Path, salt: bytes) -> int:
    """Lê um CSV e grava uma cópia com usuário e IP pseudonimizados."""
    _validate_salt(salt)
    if input_path.resolve() == output_path.resolve():
        raise ValueError("A saída deve ser diferente do arquivo de entrada.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with input_path.open("r", newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames is None:
            raise ValueError("O CSV de entrada não possui cabeçalho.")
        missing_fields = {"user_id", "ip_address"} - set(reader.fieldnames)
        if missing_fields:
            raise ValueError(
                f"Colunas obrigatórias ausentes: {', '.join(sorted(missing_fields))}."
            )

        with output_path.open("w", newline="", encoding="utf-8") as destination:
            writer = csv.DictWriter(destination, fieldnames=reader.fieldnames)
            writer.writeheader()
            row_count = 0
            for row in reader:
                if row.get("user_id") is None or row.get("ip_address") is None:
                    raise ValueError(f"Linha {reader.line_num} sem identificadores obrigatórios.")
                writer.writerow(pseudonymize_event(row, salt))
                row_count += 1

    return row_count


def _salt_from_environment() -> bytes:
    """Carrega o segredo obrigatório da variável de ambiente."""
    value = os.environ.get("DATA_GUARDIAN_SALT", "")
    if not value:
        raise ValueError("Defina a variável de ambiente DATA_GUARDIAN_SALT.")

    salt = value.encode("utf-8")
    _validate_salt(salt)
    return salt


def main() -> None:
    """Executa a pseudonimização de CSV pela linha de comando."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("data") / "synthetic_access_logs.csv",
        help="CSV sintético de entrada.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data") / "pseudonymized_access_logs.csv",
        help="CSV pseudonimizado de saída.",
    )
    args = parser.parse_args()

    try:
        salt = _salt_from_environment()
        row_count = pseudonymize_csv(args.input, args.output, salt)
    except ValueError as error:
        parser.error(str(error))

    print(f"Pseudonimizadas {row_count} linhas em: {args.output}")


if __name__ == "__main__":
    main()
