"""Interface de Linha de Comando (CLI) da ferramenta criptográfica."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from src.crypto_ops import (
    calculate_sha256,
    check_sha256,
    generate_ed25519_keypair,
    sign_document,
    verify_signature,
)
from src.errors import (
    EXIT_OPERATIONAL_ERROR,
    EXIT_SUCCESS,
    CryptoToolError,
    HashMismatchError,
    InvalidSignatureError,
)


class _CLIArgumentError(CryptoToolError):
    """Exceção interna para capturar erros de sintaxe/argumentos do argparse."""

    exit_code = EXIT_OPERATIONAL_ERROR


class PortugueseArgumentParser(argparse.ArgumentParser):
    """ArgumentParser customizado com mensagens de erro claras em português."""

    def error(self, message: str) -> NoReturn:
        translated = self._translate_argparse_message(message)
        usage_text = self.format_usage().replace("usage:", "Uso:")
        raise _CLIArgumentError(f"{translated}\n{usage_text.strip()}")

    @staticmethod
    def _translate_argparse_message(message: str) -> str:
        msg = message
        msg = msg.replace(
            "the following arguments are required:",
            "os seguintes argumentos obrigatórios não foram informados:",
        )
        msg = msg.replace("unrecognized arguments:", "argumentos não reconhecidos:")
        if "invalid choice:" in msg and "choose from" in msg:
            msg = msg.replace("argument comando: invalid choice:", "subcomando inválido:")
            msg = msg.replace("choose from", "opções válidas:")
        return f"Argumentos inválidos — {msg}"


def build_parser() -> PortugueseArgumentParser:
    """Constrói o parser principal e todos os subcomandos obrigatórios da CLI."""
    parser = PortugueseArgumentParser(
        prog="seguranca.py",
        description=(
            "Ferramenta Criptográfica de Integridade (SHA-256) e "
            "Assinatura Digital (PureEd25519 / RFC 8032)."
        ),
    )

    subparsers = parser.add_subparsers(
        dest="comando",
        metavar="<subcomando>",
        required=True,
        help="Subcomando a executar: keygen, hash, check, sign ou verify.",
    )

    # 1. keygen <chave_privada.pem> <chave_publica.pem>
    keygen_parser = subparsers.add_parser(
        "keygen",
        help="Gera um par de chaves Ed25519 em formato PEM (PKCS#8 e SubjectPublicKeyInfo).",
        description="Gera um par de chaves Ed25519 nos formatos PEM PKCS#8 (privada) e SubjectPublicKeyInfo (pública).",
    )
    keygen_parser.add_argument(
        "chave_privada",
        metavar="<chave_privada.pem>",
        help="Caminho de saída para o arquivo PEM da chave privada (PKCS#8 sem criptografia).",
    )
    keygen_parser.add_argument(
        "chave_publica",
        metavar="<chave_publica.pem>",
        help="Caminho de saída para o arquivo PEM da chave pública (SubjectPublicKeyInfo).",
    )

    # 2. hash <documento>
    hash_parser = subparsers.add_parser(
        "hash",
        help="Calcula o hash SHA-256 (64 hex minúsculos) de um documento.",
        description="Calcula o resumo criptográfico SHA-256 em modo binário e imprime 64 hexadecimais minúsculos.",
    )
    hash_parser.add_argument(
        "documento",
        metavar="<documento>",
        help="Caminho do arquivo cujo hash SHA-256 será calculado.",
    )

    # 3. check <documento> <HASH_REFERENCIA>
    check_parser = subparsers.add_parser(
        "check",
        help="Verifica a integridade de um documento comparando com um hash SHA-256 de referência.",
        description="Compara em tempo constante o hash SHA-256 do documento com o hash de referência informado.",
    )
    check_parser.add_argument(
        "documento",
        metavar="<documento>",
        help="Caminho do documento a ser verificado.",
    )
    check_parser.add_argument(
        "hash_referencia",
        metavar="<HASH_REFERENCIA>",
        help="Hash SHA-256 de referência (64 caracteres hexadecimais).",
    )

    # 4. sign <documento> <chave_privada.pem> <assinatura.sig>
    sign_parser = subparsers.add_parser(
        "sign",
        help="Assina digitalmente um documento usando chave privada Ed25519.",
        description="Gera assinatura digital PureEd25519 de 64 bytes brutos sobre os bytes originais do documento.",
    )
    sign_parser.add_argument(
        "documento",
        metavar="<documento>",
        help="Caminho do documento a ser assinado.",
    )
    sign_parser.add_argument(
        "chave_privada",
        metavar="<chave_privada.pem>",
        help="Caminho da chave privada Ed25519 em formato PEM (PKCS#8).",
    )
    sign_parser.add_argument(
        "assinatura",
        metavar="<assinatura.sig>",
        help="Caminho de saída para o arquivo binário de assinatura (64 bytes).",
    )

    # 5. verify <documento> <chave_publica.pem> <assinatura.sig>
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verifica a assinatura digital Ed25519 de um documento.",
        description="Valida a autenticidade e integridade de um documento usando a chave pública Ed25519 e a assinatura de 64 bytes.",
    )
    verify_parser.add_argument(
        "documento",
        metavar="<documento>",
        help="Caminho do documento a ser verificado.",
    )
    verify_parser.add_argument(
        "chave_publica",
        metavar="<chave_publica.pem>",
        help="Caminho da chave pública Ed25519 em formato PEM (SubjectPublicKeyInfo).",
    )
    verify_parser.add_argument(
        "assinatura",
        metavar="<assinatura.sig>",
        help="Caminho do arquivo binário de assinatura (exatamente 64 bytes).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Executa a CLI e retorna o código de saída apropriado."""
    parser = build_parser()

    try:
        args = parser.parse_args(argv)

        if args.comando == "keygen":
            priv_path = Path(args.chave_privada)
            pub_path = Path(args.chave_publica)
            generate_ed25519_keypair(priv_path, pub_path)
            print(
                f"OK: Par de chaves Ed25519 gerado com sucesso.\n"
                f"  Chave privada (PKCS#8): {priv_path}\n"
                f"  Chave pública (SPKI):   {pub_path}"
            )
            return EXIT_SUCCESS

        if args.comando == "hash":
            digest = calculate_sha256(Path(args.documento))
            print(digest)
            return EXIT_SUCCESS

        if args.comando == "check":
            check_sha256(Path(args.documento), args.hash_referencia)
            print("OK: O hash SHA-256 corresponde à referência.")
            return EXIT_SUCCESS

        if args.comando == "sign":
            doc_path = Path(args.documento)
            priv_path = Path(args.chave_privada)
            sig_path = Path(args.assinatura)
            signature = sign_document(doc_path, priv_path, sig_path)
            print(
                f"OK: Documento assinado com sucesso ({len(signature)} bytes gravados em '{sig_path}')."
            )
            return EXIT_SUCCESS

        if args.comando == "verify":
            verify_signature(
                Path(args.documento),
                Path(args.chave_publica),
                Path(args.assinatura),
            )
            print("VALIDA: A assinatura digital é válida.")
            return EXIT_SUCCESS

        raise _CLIArgumentError(f"Subcomando desconhecido: '{args.comando}'.")

    except (HashMismatchError, InvalidSignatureError) as exc:
        print(str(exc), file=sys.stderr)
        return exc.exit_code
    except CryptoToolError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("\nERRO: Operação interrompida pelo usuário.", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"ERRO inesperado: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
