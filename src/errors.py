"""Hierarquia de exceções e códigos de saída padronizados da ferramenta CLI."""

from __future__ import annotations

EXIT_SUCCESS: int = 0
EXIT_VERIFICATION_FAILED: int = 1
EXIT_OPERATIONAL_ERROR: int = 2


class CryptoToolError(Exception):
    """Exceção base para todos os erros controlados da ferramenta criptográfica."""

    exit_code: int = EXIT_OPERATIONAL_ERROR

    def __init__(self, message: str, exit_code: int | None = None) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class FileOperationError(CryptoToolError):
    """Erro de leitura, escrita, permissão ou caminho inválido em arquivos."""

    exit_code = EXIT_OPERATIONAL_ERROR


class InvalidHashFormatError(CryptoToolError):
    """Erro quando o hash SHA-256 de referência informado não possui formato válido."""

    exit_code = EXIT_OPERATIONAL_ERROR


class KeyFormatError(CryptoToolError):
    """Erro quando um arquivo PEM é inválido, malformado, criptografado ou incompatível."""

    exit_code = EXIT_OPERATIONAL_ERROR


class HashMismatchError(CryptoToolError):
    """Erro levantado quando o hash calculado diverge do hash de referência."""

    exit_code = EXIT_VERIFICATION_FAILED

    def __init__(self, expected_hash: str, calculated_hash: str) -> None:
        self.expected_hash = expected_hash
        self.calculated_hash = calculated_hash
        message = (
            "DIVERGENTE: O hash SHA-256 do documento não corresponde à referência.\n"
            f"  Esperado:  {expected_hash}\n"
            f"  Calculado: {calculated_hash}"
        )
        super().__init__(message, exit_code=EXIT_VERIFICATION_FAILED)


class InvalidSignatureError(CryptoToolError):
    """Erro levantado quando a assinatura digital Ed25519 é inválida ou adulterada."""

    exit_code = EXIT_VERIFICATION_FAILED

    def __init__(self, message: str = "INVALIDA: A assinatura digital é inválida.") -> None:
        super().__init__(message, exit_code=EXIT_VERIFICATION_FAILED)
