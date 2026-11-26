"""Operações criptográficas de hash SHA-256 e assinatura digital Ed25519.

Implementa rigorosamente o contrato de interoperabilidade:
- SHA-256 em hexadecimal minúsculo (64 caracteres), leitura binária em blocos.
- PureEd25519 (RFC 8032) diretamente sobre os bytes originais (sem pré-hash).
- Chaves privadas Ed25519 em PEM PKCS#8 sem criptografia.
- Chaves públicas Ed25519 em PEM SubjectPublicKeyInfo (SPKI).
- Assinaturas em binário bruto de exatamente 64 bytes.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from src.errors import (
    FileOperationError,
    HashMismatchError,
    InvalidHashFormatError,
    InvalidSignatureError,
    KeyFormatError,
)

HASH_CHUNK_SIZE: int = 65536
SHA256_HEX_LENGTH: int = 64
ED25519_SIGNATURE_LENGTH: int = 64

PKCS8_PEM_HEADER: bytes = b"-----BEGIN PRIVATE KEY-----"
PKCS8_PEM_FOOTER: bytes = b"-----END PRIVATE KEY-----"
SPKI_PEM_HEADER: bytes = b"-----BEGIN PUBLIC KEY-----"
SPKI_PEM_FOOTER: bytes = b"-----END PUBLIC KEY-----"

_SHA256_HEX_PATTERN: re.Pattern[str] = re.compile(r"[0-9a-fA-F]{64}", flags=re.ASCII)
_PEM_BEGIN_PATTERN: re.Pattern[bytes] = re.compile(
    rb"^-----BEGIN ([A-Z0-9 ]+)-----\r?$",
    flags=re.MULTILINE,
)


def _safe_resolve(path: Path, description: str = "arquivo") -> Path:
    """Resolve um caminho convertendo falhas de sistema operacional em FileOperationError."""
    try:
        return path.resolve(strict=False)
    except OSError as exc:
        raise FileOperationError(
            f"Caminho inválido para {description} ('{path}'): {exc}"
        ) from exc


def _ensure_writable_target(path: Path, description: str = "arquivo") -> None:
    """Garante que o caminho de destino não é vazio nem aponta para um diretório existente."""
    raw_str = str(path)
    if not raw_str or not raw_str.strip():
        raise FileOperationError(f"Caminho vazio ou inválido para {description}.")

    try:
        if path.exists() and path.is_dir():
            raise FileOperationError(
                f"O caminho de destino para {description} aponta para um diretório: '{path}'."
            )
    except PermissionError as exc:
        raise FileOperationError(
            f"Permissão negada ao verificar o destino de {description} em '{path}'."
        ) from exc
    except OSError as exc:
        if isinstance(exc, FileOperationError):
            raise
        raise FileOperationError(
            f"Caminho inválido para {description} em '{path}': {exc}"
        ) from exc


def _validate_readable_file(path: Path, description: str = "arquivo") -> None:
    """Valida que o caminho existe, não é um diretório e aponta para um arquivo regular."""
    try:
        exists = path.exists()
    except PermissionError as exc:
        raise FileOperationError(
            f"Permissão negada ao verificar {description} em '{path}'."
        ) from exc
    except OSError as exc:
        raise FileOperationError(
            f"Caminho inválido ao acessar {description} em '{path}': {exc}"
        ) from exc

    if not exists:
        raise FileOperationError(
            f"O {description} especificado não foi encontrado: '{path}'."
        )
    if path.is_dir():
        raise FileOperationError(
            f"O caminho informado para {description} é um diretório, não um arquivo: '{path}'."
        )
    if not path.is_file():
        raise FileOperationError(
            f"O caminho informado para {description} não é um arquivo regular válido: '{path}'."
        )


def read_binary_file(file_path: Path | str, description: str = "arquivo") -> bytes:
    """Lê integralmente um arquivo em modo estritamente binário ('rb')."""
    path = Path(file_path)
    _validate_readable_file(path, description=description)

    try:
        with path.open("rb") as handle:
            return handle.read()
    except PermissionError as exc:
        raise FileOperationError(
            f"Permissão negada ao ler {description} em '{path}'."
        ) from exc
    except OSError as exc:
        raise FileOperationError(
            f"Falha de E/S ao ler {description} em '{path}': {exc}"
        ) from exc


def write_binary_file(
    file_path: Path | str,
    data: bytes,
    description: str = "arquivo",
    restrict_permissions: bool = False,
) -> None:
    """Escreve bytes em um arquivo em modo estritamente binário ('wb'), criando diretórios pais."""
    if not str(file_path).strip():
        raise FileOperationError(f"Caminho vazio ou inválido para {description}.")

    path = Path(file_path)
    _ensure_writable_target(path, description=description)

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as handle:
            handle.write(data)
    except PermissionError as exc:
        raise FileOperationError(
            f"Permissão negada ao gravar {description} em '{path}'."
        ) from exc
    except (IsADirectoryError, NotADirectoryError, FileExistsError) as exc:
        raise FileOperationError(
            f"Caminho de diretório inválido ao gravar {description} em '{path}': {exc}"
        ) from exc
    except OSError as exc:
        raise FileOperationError(
            f"Falha de E/S ao gravar {description} em '{path}': {exc}"
        ) from exc

    if restrict_permissions and os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def calculate_sha256(
    file_path: Path | str,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> str:
    """Calcula o resumo criptográfico SHA-256 em hexadecimal minúsculo (64 caracteres).

    Realiza leitura binária ('rb') em blocos para suportar arquivos grandes
    preservando integralmente cada byte original.
    """
    if chunk_size <= 0:
        raise ValueError("O tamanho do bloco (chunk_size) deve ser positivo.")

    path = Path(file_path)
    _validate_readable_file(path, description="documento")

    hasher = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                hasher.update(chunk)
    except PermissionError as exc:
        raise FileOperationError(
            f"Permissão negada ao ler o documento '{path}'."
        ) from exc
    except OSError as exc:
        raise FileOperationError(
            f"Falha de E/S ao calcular o hash do documento '{path}': {exc}"
        ) from exc

    return hasher.hexdigest().lower()


def normalize_sha256_reference(reference_hash: str) -> str:
    """Valida se o hash de referência possui 64 hexadecimais válidos e normaliza para minúsculas."""
    if not isinstance(reference_hash, str) or not _SHA256_HEX_PATTERN.fullmatch(reference_hash):
        raise InvalidHashFormatError(
            f"Hash SHA-256 de referência inválido ('{reference_hash}'). "
            f"Informe exatamente {SHA256_HEX_LENGTH} caracteres hexadecimais (0-9, a-f)."
        )
    return reference_hash.lower()


def check_sha256(file_path: Path | str, reference_hash: str) -> str:
    """Verifica o hash SHA-256 de um documento contra uma referência em tempo constante.

    Retorna o hash calculado em caso de correspondência ou levanta HashMismatchError.
    """
    expected = normalize_sha256_reference(reference_hash)
    calculated = calculate_sha256(file_path)

    if not hmac.compare_digest(calculated.encode("ascii"), expected.encode("ascii")):
        raise HashMismatchError(expected_hash=expected, calculated_hash=calculated)

    return calculated


def generate_ed25519_keypair(
    private_key_path: Path | str,
    public_key_path: Path | str,
) -> None:
    """Gera e salva um par de chaves Ed25519 em PEM (PKCS#8 sem senha e SubjectPublicKeyInfo)."""
    if not str(private_key_path).strip() or not str(public_key_path).strip():
        raise FileOperationError(
            "Os caminhos da chave privada e da chave pública não podem ser vazios."
        )

    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)

    _ensure_writable_target(priv_path, description="chave privada")
    _ensure_writable_target(pub_path, description="chave pública")

    if _safe_resolve(priv_path, "chave privada") == _safe_resolve(pub_path, "chave pública"):
        raise FileOperationError(
            "Os caminhos da chave privada e da chave pública devem ser arquivos distintos."
        )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    write_binary_file(
        priv_path,
        private_pem,
        description="chave privada",
        restrict_permissions=True,
    )
    write_binary_file(
        pub_path,
        public_pem,
        description="chave pública",
    )


def load_ed25519_private_key(private_key_path: Path | str) -> Ed25519PrivateKey:
    """Carrega e valida uma chave privada Ed25519 no formato PEM PKCS#8 sem criptografia."""
    path = Path(private_key_path)
    pem_bytes = read_binary_file(path, description="chave privada")

    if pem_bytes.lstrip().startswith(b"ssh-"):
        raise KeyFormatError(
            f"Chave incompatível em '{path}': foi fornecida uma chave pública OpenSSH, "
            "mas a assinatura exige uma chave privada Ed25519 (PEM PKCS#8)."
        )

    headers = _PEM_BEGIN_PATTERN.findall(pem_bytes)
    if not headers:
        raise KeyFormatError(
            f"Arquivo PEM de chave privada inválido ou malformado em '{path}': "
            "cabeçalho '-----BEGIN PRIVATE KEY-----' não encontrado."
        )
    if len(headers) > 1:
        raise KeyFormatError(
            f"Arquivo PEM em '{path}' contém múltiplos blocos PEM; forneça exatamente uma chave privada."
        )

    label = headers[0]
    if label.endswith(b"PUBLIC KEY"):
        raise KeyFormatError(
            f"Chave incompatível em '{path}': foi fornecida uma chave pública, "
            "mas a assinatura exige uma chave privada Ed25519 (PEM PKCS#8)."
        )

    if label == b"ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in pem_bytes:
        raise KeyFormatError(
            f"Chave privada criptografada em '{path}': o contrato de interoperabilidade "
            "exige formato PEM PKCS#8 sem criptografia ('-----BEGIN PRIVATE KEY-----')."
        )

    if label != b"PRIVATE KEY" or PKCS8_PEM_FOOTER not in pem_bytes:
        raise KeyFormatError(
            f"Formato de chave privada incompatível em '{path}': "
            "esperado PEM PKCS#8 ('-----BEGIN PRIVATE KEY-----')."
        )

    try:
        loaded_key = serialization.load_pem_private_key(pem_bytes, password=None)
    except TypeError as exc:
        raise KeyFormatError(
            f"A chave privada em '{path}' está protegida por senha (criptografada) e não é suportada."
        ) from exc
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise KeyFormatError(
            f"Não foi possível decodificar a chave privada PEM em '{path}': arquivo malformado ou algoritmo não suportado."
        ) from exc

    if not isinstance(loaded_key, Ed25519PrivateKey):
        raise KeyFormatError(
            f"Algoritmo de chave privada incompatível em '{path}': "
            f"esperado Ed25519PrivateKey, recebido {type(loaded_key).__name__}."
        )

    return loaded_key


def load_ed25519_public_key(public_key_path: Path | str) -> Ed25519PublicKey:
    """Carrega e valida uma chave pública Ed25519 no formato PEM SubjectPublicKeyInfo."""
    path = Path(public_key_path)
    pem_bytes = read_binary_file(path, description="chave pública")

    headers = _PEM_BEGIN_PATTERN.findall(pem_bytes)
    if not headers:
        raise KeyFormatError(
            f"Arquivo PEM de chave pública inválido ou malformado em '{path}': "
            "cabeçalho '-----BEGIN PUBLIC KEY-----' não encontrado."
        )
    if len(headers) > 1:
        raise KeyFormatError(
            f"Arquivo PEM em '{path}' contém múltiplos blocos PEM; forneça exatamente uma chave pública."
        )

    label = headers[0]
    if label.endswith(b"PRIVATE KEY"):
        raise KeyFormatError(
            f"Chave incompatível em '{path}': foi fornecida uma chave privada, "
            "mas a verificação exige uma chave pública Ed25519 (PEM SubjectPublicKeyInfo)."
        )

    if label != b"PUBLIC KEY" or SPKI_PEM_FOOTER not in pem_bytes:
        raise KeyFormatError(
            f"Formato de chave pública incompatível em '{path}': "
            "esperado PEM SubjectPublicKeyInfo ('-----BEGIN PUBLIC KEY-----')."
        )

    try:
        loaded_key = serialization.load_pem_public_key(pem_bytes)
    except (ValueError, UnsupportedAlgorithm, TypeError) as exc:
        raise KeyFormatError(
            f"Não foi possível decodificar a chave pública PEM em '{path}': arquivo malformado ou algoritmo não suportado."
        ) from exc

    if not isinstance(loaded_key, Ed25519PublicKey):
        raise KeyFormatError(
            f"Algoritmo de chave pública incompatível em '{path}': "
            f"esperado Ed25519PublicKey, recebido {type(loaded_key).__name__}."
        )

    return loaded_key


def sign_document(
    document_path: Path | str,
    private_key_path: Path | str,
    signature_path: Path | str,
) -> bytes:
    """Assina os bytes originais do documento usando PureEd25519 (RFC 8032) e salva 64 bytes brutos."""
    if not str(signature_path).strip():
        raise FileOperationError("O caminho de destino para o arquivo de assinatura é inválido.")

    doc_path = Path(document_path)
    priv_path = Path(private_key_path)
    sig_path = Path(signature_path)

    _ensure_writable_target(sig_path, description="arquivo de assinatura")

    sig_resolved = _safe_resolve(sig_path, "arquivo de assinatura")
    if sig_resolved == _safe_resolve(doc_path, "documento"):
        raise FileOperationError(
            "O arquivo de assinatura de destino não pode ser o mesmo arquivo do documento."
        )
    if sig_resolved == _safe_resolve(priv_path, "chave privada"):
        raise FileOperationError(
            "O arquivo de assinatura de destino não pode sobrescrever a chave privada."
        )

    private_key = load_ed25519_private_key(priv_path)
    document_bytes = read_binary_file(doc_path, description="documento")

    # PureEd25519 (RFC 8032): aplicado diretamente sobre os bytes originais, sem pré-hash externo
    signature = private_key.sign(document_bytes)
    if len(signature) != ED25519_SIGNATURE_LENGTH:
        raise KeyFormatError(
            f"Erro interno: assinatura gerada possui {len(signature)} bytes em vez de {ED25519_SIGNATURE_LENGTH}."
        )

    write_binary_file(sig_path, signature, description="arquivo de assinatura")
    return signature


def verify_signature(
    document_path: Path | str,
    public_key_path: Path | str,
    signature_path: Path | str,
) -> None:
    """Verifica a assinatura digital Ed25519 (64 bytes brutos) de um documento.

    Levanta InvalidSignatureError se o tamanho da assinatura diferir de 64 bytes
    ou se a verificação criptográfica falhar.
    """
    public_key = load_ed25519_public_key(public_key_path)
    document_bytes = read_binary_file(document_path, description="documento")
    signature_bytes = read_binary_file(signature_path, description="arquivo de assinatura")

    if len(signature_bytes) != ED25519_SIGNATURE_LENGTH:
        raise InvalidSignatureError(
            f"INVALIDA: A assinatura digital é inválida "
            f"(tamanho esperado: {ED25519_SIGNATURE_LENGTH} bytes; tamanho recebido: {len(signature_bytes)} bytes)."
        )

    try:
        public_key.verify(signature_bytes, document_bytes)
    except InvalidSignature as exc:
        raise InvalidSignatureError(
            "INVALIDA: A assinatura digital é inválida para o documento ou chave pública informados."
        ) from exc
