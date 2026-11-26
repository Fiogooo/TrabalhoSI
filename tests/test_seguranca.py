"""Suíte completa de testes automatizados (T101 a T106 e complementares).

Valida tanto as funções internas de `src.crypto_ops` quanto a execução real
da interface de linha de comando (`seguranca.py`) via `subprocess.run`,
verificando códigos de saída, `stdout`, `stderr` e artefatos gerados em `tmp_path`.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from src.crypto_ops import (
    calculate_sha256,
    check_sha256,
    generate_ed25519_keypair,
    sign_document,
    verify_signature,
)
from src.errors import (
    FileOperationError,
    HashMismatchError,
    InvalidHashFormatError,
    InvalidSignatureError,
    KeyFormatError,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SEGURANCA_SCRIPT = PROJECT_ROOT / "seguranca.py"
EXEMPLO_DECLARACAO = PROJECT_ROOT / "exemplos" / "declaracao_ficticia.txt"
EXEMPLO_CERTIFICADO = PROJECT_ROOT / "exemplos" / "certificado_ficticio.txt"


def run_cli(*args: str | Path) -> subprocess.CompletedProcess[str]:
    """Executa `python seguranca.py <args>` capturando stdout, stderr e returncode."""
    cmd = [sys.executable, str(SEGURANCA_SCRIPT), *(str(a) for a in args)]
    return subprocess.run(
        cmd,
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


# ============================================================================
# Testes Obrigatórios do Roteiro (T101 a T106)
# ============================================================================


def test_t101_calcular_sha256(tmp_path: Path) -> None:
    """T101: Calcula SHA-256 de arquivo fictício e valida 64 hex minúsculos e exit code 0."""
    doc = tmp_path / "documento_t101.txt"
    conteudo = (
        b"Declaracao academica ficticia - Matricula 20260001\n"
        b"Disciplina: Seguranca da Informacao\n"
    )
    doc.write_bytes(conteudo)
    esperado = hashlib.sha256(conteudo).hexdigest().lower()

    # Validação da API interna
    calculado_interno = calculate_sha256(doc)
    assert calculado_interno == esperado
    assert re.fullmatch(r"[0-9a-f]{64}", calculado_interno) is not None

    # Validação da CLI real via subprocess
    res = run_cli("hash", doc)
    assert res.returncode == 0
    assert res.stderr == ""
    saida = res.stdout.rstrip("\r\n")
    assert re.fullmatch(r"[0-9a-f]{64}", saida) is not None
    assert saida == esperado


def test_t102_modificar_arquivo_comparar_hash(tmp_path: Path) -> None:
    """T102: Valida `check` com hash original (0) e após modificação do arquivo (!= 0)."""
    doc = tmp_path / "documento_t102.txt"
    doc.write_bytes(b"Conteudo original integro do documento academico ficticio.\n")

    hash_original = run_cli("hash", doc).stdout.strip()
    assert len(hash_original) == 64

    # 1. Comparação com o arquivo íntegro (minúsculas e maiúsculas aceitas na referência)
    res_ok = run_cli("check", doc, hash_original)
    assert res_ok.returncode == 0
    assert res_ok.stderr == ""
    assert "OK" in res_ok.stdout

    res_ok_upper = run_cli("check", doc, hash_original.upper())
    assert res_ok_upper.returncode == 0
    assert check_sha256(doc, hash_original) == hash_original

    # 2. Modificação de 1 byte no arquivo deve acusar divergência e retornar código != 0
    doc.write_bytes(b"Conteudo original integro do documento academico ficticio!\n")
    novo_hash = hashlib.sha256(doc.read_bytes()).hexdigest()

    with pytest.raises(HashMismatchError):
        check_sha256(doc, hash_original)

    res_div = run_cli("check", doc, hash_original)
    assert res_div.returncode == 1
    assert res_div.stdout == ""
    assert hash_original in res_div.stderr
    assert novo_hash in res_div.stderr
    assert "Traceback" not in res_div.stderr


def test_t103_gerar_par_de_chaves(tmp_path: Path) -> None:
    """T103: Executa `keygen` e valida PEM PKCS#8, SubjectPublicKeyInfo e correspondência Ed25519."""
    priv_pem = tmp_path / "chaves" / "privada_t103.pem"
    pub_pem = tmp_path / "chaves" / "publica_t103.pem"

    res = run_cli("keygen", priv_pem, pub_pem)
    assert res.returncode == 0
    assert res.stderr == ""
    assert "OK" in res.stdout
    assert priv_pem.is_file()
    assert pub_pem.is_file()

    priv_bytes = priv_pem.read_bytes()
    pub_bytes = pub_pem.read_bytes()

    # Verifica cabeçalhos obrigatórios do contrato de interoperabilidade
    assert priv_bytes.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert b"-----END PRIVATE KEY-----" in priv_bytes
    assert pub_bytes.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert b"-----END PUBLIC KEY-----" in pub_bytes

    # Carrega diretamente pela biblioteca cryptography sem senha
    loaded_priv = serialization.load_pem_private_key(priv_bytes, password=None)
    loaded_pub = serialization.load_pem_public_key(pub_bytes)
    assert isinstance(loaded_priv, Ed25519PrivateKey)
    assert isinstance(loaded_pub, Ed25519PublicKey)

    # Verifica correspondência matemática entre chave privada e chave pública
    derivada_pub_bytes = loaded_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert derivada_pub_bytes == pub_bytes


def test_t104_assinar_e_verificar_original(tmp_path: Path) -> None:
    """T104: Assina documento, verifica assinatura bruta de 64 bytes e `verify` positivo (0)."""
    doc = tmp_path / "certificado_t104.txt"
    doc.write_bytes(EXEMPLO_CERTIFICADO.read_bytes())
    priv_pem = tmp_path / "privada.pem"
    pub_pem = tmp_path / "publica.pem"
    sig_file = tmp_path / "certificado_t104.sig"

    assert run_cli("keygen", priv_pem, pub_pem).returncode == 0

    res_sign = run_cli("sign", doc, priv_pem, sig_file)
    assert res_sign.returncode == 0
    assert res_sign.stderr == ""
    assert sig_file.is_file()

    sig_bytes = sig_file.read_bytes()
    assert len(sig_bytes) == 64

    res_verify = run_cli("verify", doc, pub_pem, sig_file)
    assert res_verify.returncode == 0
    assert res_verify.stderr == ""
    assert "VALIDA" in res_verify.stdout

    # Também valida via API interna
    verify_signature(doc, pub_pem, sig_file)


def test_t105_alterar_arquivo_apos_assinatura(tmp_path: Path) -> None:
    """T105: Altera 1 byte do arquivo assinado e valida rejeição no `verify` (!= 0)."""
    doc = tmp_path / "declaracao_t105.txt"
    conteudo_original = bytearray(EXEMPLO_DECLARACAO.read_bytes())
    doc.write_bytes(bytes(conteudo_original))

    priv_pem = tmp_path / "privada.pem"
    pub_pem = tmp_path / "publica.pem"
    sig_file = tmp_path / "declaracao_t105.sig"

    assert run_cli("keygen", priv_pem, pub_pem).returncode == 0
    assert run_cli("sign", doc, priv_pem, sig_file).returncode == 0

    # Adultera exatamente 1 byte do documento após a assinatura
    conteudo_adulterado = bytearray(conteudo_original)
    conteudo_adulterado[10] ^= 0x01
    doc.write_bytes(bytes(conteudo_adulterado))

    with pytest.raises(InvalidSignatureError):
        verify_signature(doc, pub_pem, sig_file)

    res_verify = run_cli("verify", doc, pub_pem, sig_file)
    assert res_verify.returncode == 1
    assert res_verify.stdout == ""
    assert "INVALIDA" in res_verify.stderr
    assert "Traceback" not in res_verify.stderr


def test_t106_verificar_com_outra_chave_publica(tmp_path: Path) -> None:
    """T106: Gera segundo par Ed25519 e valida que `verify` com outra chave pública rejeita (!= 0)."""
    doc = tmp_path / "documento_t106.txt"
    doc.write_bytes(b"Documento assinado pela Equipe A - Teste T106.\n")

    priv_a = tmp_path / "priv_a.pem"
    pub_a = tmp_path / "pub_a.pem"
    priv_b = tmp_path / "priv_b.pem"
    pub_b = tmp_path / "pub_b.pem"
    sig_a = tmp_path / "documento_t106.sig"

    assert run_cli("keygen", priv_a, pub_a).returncode == 0
    assert run_cli("keygen", priv_b, pub_b).returncode == 0
    assert run_cli("sign", doc, priv_a, sig_a).returncode == 0

    # Com a chave pública correta (A) é válida
    assert run_cli("verify", doc, pub_a, sig_a).returncode == 0

    # Com outra chave pública (B) deve falhar obrigatoriamente
    with pytest.raises(InvalidSignatureError):
        verify_signature(doc, pub_b, sig_a)

    res_wrong_key = run_cli("verify", doc, pub_b, sig_a)
    assert res_wrong_key.returncode == 1
    assert res_wrong_key.stdout == ""
    assert "INVALIDA" in res_wrong_key.stderr
    assert "Traceback" not in res_wrong_key.stderr


# ============================================================================
# Testes Complementares: Preservação Binária, Streaming e Interoperabilidade
# ============================================================================


def test_preservacao_binaria_bytes_arbitrarios(tmp_path: Path) -> None:
    """Garante preservação exata de bytes arbitrários (nulos, CRLF, LF, não-UTF8) em hash/sign/verify."""
    bin_file = tmp_path / "payload_binario.bin"
    # Inclui bytes nulos, 0xFF, quebras mistas \r\n e \n e sequências inválidas em UTF-8
    raw_bytes = b"\x00\xff\r\n\x0a\x0d\x80\xfe\xc3\x28\xde\xad\xbe\xef" * 512
    bin_file.write_bytes(raw_bytes)

    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    res_hash = run_cli("hash", bin_file)
    assert res_hash.returncode == 0
    assert res_hash.stdout.strip() == expected_sha256

    res_check = run_cli("check", bin_file, expected_sha256)
    assert res_check.returncode == 0

    priv_pem = tmp_path / "bin_priv.pem"
    pub_pem = tmp_path / "bin_pub.pem"
    sig_file = tmp_path / "payload_binario.sig"

    assert run_cli("keygen", priv_pem, pub_pem).returncode == 0
    assert run_cli("sign", bin_file, priv_pem, sig_file).returncode == 0
    assert len(sig_file.read_bytes()) == 64

    res_verify = run_cli("verify", bin_file, pub_pem, sig_file)
    assert res_verify.returncode == 0
    assert "VALIDA" in res_verify.stdout


def test_sha256_streaming_multiplos_chunks_e_arquivo_vazio(tmp_path: Path) -> None:
    """Valida cálculo de SHA-256 em múltiplos blocos (> 64 KiB) e em arquivo vazio (0 bytes)."""
    # Arquivo com ~210 KiB (mais de 3 blocos de 65536 bytes)
    large_file = tmp_path / "grande.bin"
    large_data = os.urandom(215_000)
    large_file.write_bytes(large_data)

    assert calculate_sha256(large_file, chunk_size=4096) == hashlib.sha256(large_data).hexdigest()
    res_large = run_cli("hash", large_file)
    assert res_large.returncode == 0
    assert res_large.stdout.strip() == hashlib.sha256(large_data).hexdigest()

    # Arquivo vazio (0 bytes)
    empty_file = tmp_path / "vazio.bin"
    empty_file.write_bytes(b"")
    res_empty = run_cli("hash", empty_file)
    assert res_empty.returncode == 0
    assert (
        res_empty.stdout.strip()
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_interoperabilidade_bidirecional_cryptography(tmp_path: Path) -> None:
    """Valida interoperabilidade estrita PureEd25519 (RFC 8032) entre `cryptography` e CLI."""
    doc = tmp_path / "interop.bin"
    payload = b"Mensagem de teste de interoperabilidade entre equipes\r\n\x00\x01\x02"
    doc.write_bytes(payload)

    # Direção 1: Chaves e assinatura geradas diretamente pela API da cryptography -> CLI valida
    ext_priv = Ed25519PrivateKey.generate()
    ext_pub = ext_priv.public_key()

    ext_priv_path = tmp_path / "ext_priv.pem"
    ext_pub_path = tmp_path / "ext_pub.pem"
    ext_sig_path = tmp_path / "ext.sig"

    ext_priv_path.write_bytes(
        ext_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    ext_pub_path.write_bytes(
        ext_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    ext_sig_path.write_bytes(ext_priv.sign(payload))

    res_verify_ext = run_cli("verify", doc, ext_pub_path, ext_sig_path)
    assert res_verify_ext.returncode == 0
    assert "VALIDA" in res_verify_ext.stdout

    # Direção 2: Chaves e assinatura geradas pela CLI -> API da cryptography valida diretamente
    cli_priv_path = tmp_path / "cli_priv.pem"
    cli_pub_path = tmp_path / "cli_pub.pem"
    cli_sig_path = tmp_path / "cli.sig"

    assert run_cli("keygen", cli_priv_path, cli_pub_path).returncode == 0
    assert run_cli("sign", doc, cli_priv_path, cli_sig_path).returncode == 0

    loaded_pub = serialization.load_pem_public_key(cli_pub_path.read_bytes())
    assert isinstance(loaded_pub, Ed25519PublicKey)
    # Se a CLI tivesse feito pré-hash por engano, verify(sig, payload) falharia aqui!
    loaded_pub.verify(cli_sig_path.read_bytes(), payload)


# ============================================================================
# Testes Complementares: Tratamento de Erros e Entradas Malformadas
# ============================================================================


def test_erros_arquivo_inexistente_e_diretorio(tmp_path: Path) -> None:
    """Rejeita arquivos inexistentes e diretórios com mensagens em português e sem traceback."""
    inexistente = tmp_path / "nao_existe.txt"
    priv_pem = tmp_path / "priv.pem"
    pub_pem = tmp_path / "pub.pem"
    generate_ed25519_keypair(priv_pem, pub_pem)

    for args in [
        ("hash", inexistente),
        ("check", inexistente, "a" * 64),
        ("sign", inexistente, priv_pem, tmp_path / "out.sig"),
        ("verify", inexistente, pub_pem, tmp_path / "out.sig"),
        ("hash", tmp_path),
        ("keygen", tmp_path, pub_pem),
    ]:
        res = run_cli(*args)
        assert res.returncode == 2
        assert res.stdout == ""
        assert "ERRO:" in res.stderr
        assert "Traceback" not in res.stderr


@pytest.mark.parametrize("sig_size", [0, 1, 32, 63, 65, 88, 128])
def test_erro_assinatura_tamanho_invalido(tmp_path: Path, sig_size: int) -> None:
    """Rejeita imediatamente assinaturas com tamanho diferente de 64 bytes (ex.: 63 ou 65 bytes)."""
    doc = tmp_path / "doc.txt"
    doc.write_bytes(b"Conteudo para teste de tamanho de assinatura.")
    priv_pem = tmp_path / "priv.pem"
    pub_pem = tmp_path / "pub.pem"
    sig_ok = tmp_path / "ok.sig"
    sig_bad = tmp_path / f"bad_{sig_size}.sig"

    generate_ed25519_keypair(priv_pem, pub_pem)
    raw_sig = sign_document(doc, priv_pem, sig_ok)

    if sig_size <= 64:
        sig_bad.write_bytes(raw_sig[:sig_size])
    else:
        sig_bad.write_bytes(raw_sig + b"\x00" * (sig_size - 64))

    res = run_cli("verify", doc, pub_pem, sig_bad)
    assert res.returncode == 1
    assert res.stdout == ""
    assert "INVALIDA" in res.stderr
    assert "64 bytes" in res.stderr
    assert "Traceback" not in res.stderr


def test_erro_assinatura_64_bytes_corrompida(tmp_path: Path) -> None:
    """Rejeita assinatura de exatos 64 bytes que tenha sofrido corrupção de bits."""
    doc = tmp_path / "doc.txt"
    doc.write_bytes(b"Documento assinado.")
    priv_pem = tmp_path / "priv.pem"
    pub_pem = tmp_path / "pub.pem"
    sig_path = tmp_path / "corrompida.sig"

    generate_ed25519_keypair(priv_pem, pub_pem)
    sig = bytearray(sign_document(doc, priv_pem, sig_path))
    sig[63] ^= 0xFF
    sig_path.write_bytes(bytes(sig))

    res = run_cli("verify", doc, pub_pem, sig_path)
    assert res.returncode == 1
    assert res.stdout == ""
    assert "INVALIDA" in res.stderr


def test_erro_chaves_trocadas_malformadas_criptografadas_e_outros_algoritmos(
    tmp_path: Path,
) -> None:
    """Valida rejeição de PEM inválido, chave trocada (priv/pub), criptografada e RSA/ECDSA."""
    doc = tmp_path / "doc.txt"
    doc.write_bytes(b"Teste de validacao estrita de chaves PEM.")
    priv_pem = tmp_path / "ed_priv.pem"
    pub_pem = tmp_path / "ed_pub.pem"
    sig_path = tmp_path / "doc.sig"

    generate_ed25519_keypair(priv_pem, pub_pem)
    sign_document(doc, priv_pem, sig_path)

    # 1. Chave pública passada para `sign`
    res_pub_in_sign = run_cli("sign", doc, pub_pem, tmp_path / "falha.sig")
    assert res_pub_in_sign.returncode == 2
    assert "chave pública" in res_pub_in_sign.stderr
    assert "Traceback" not in res_pub_in_sign.stderr

    # 2. Chave privada passada para `verify`
    res_priv_in_verify = run_cli("verify", doc, priv_pem, sig_path)
    assert res_priv_in_verify.returncode == 2
    assert "chave privada" in res_priv_in_verify.stderr
    assert "Traceback" not in res_priv_in_verify.stderr

    # 3. Arquivo PEM inválido / corrompido
    bad_pem = tmp_path / "invalido.pem"
    bad_pem.write_bytes(b"-----BEGIN PRIVATE KEY-----\nDADOS_CORROMPIDOS_NAO_BASE64\n-----END PRIVATE KEY-----\n")
    res_bad_priv = run_cli("sign", doc, bad_pem, tmp_path / "falha2.sig")
    assert res_bad_priv.returncode == 2
    assert "ERRO:" in res_bad_priv.stderr

    bad_pub = tmp_path / "invalido_pub.pem"
    bad_pub.write_bytes(b"conteudo texto comum sem cabecalho pem")
    res_bad_pub = run_cli("verify", doc, bad_pub, sig_path)
    assert res_bad_pub.returncode == 2
    assert "ERRO:" in res_bad_pub.stderr

    # 4. Chave privada Ed25519 criptografada com senha (deve ser rejeitada pelo contrato)
    enc_priv_path = tmp_path / "encrypted_priv.pem"
    enc_priv = Ed25519PrivateKey.generate()
    enc_priv_path.write_bytes(
        enc_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(b"senha-forte"),
        )
    )
    res_enc = run_cli("sign", doc, enc_priv_path, tmp_path / "falha3.sig")
    assert res_enc.returncode == 2
    assert "criptografada" in res_enc.stderr.lower()

    # 5. Chaves de algoritmos incompatíveis (RSA e ECDSA em PKCS#8 / SPKI)
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_priv_pem = tmp_path / "rsa_priv.pem"
    rsa_pub_pem = tmp_path / "rsa_pub.pem"
    rsa_priv_pem.write_bytes(
        rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    rsa_pub_pem.write_bytes(
        rsa_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_priv_pem = tmp_path / "ec_priv.pem"
    ec_priv_pem.write_bytes(
        ec_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    with pytest.raises(KeyFormatError):
        sign_document(doc, rsa_priv_pem, tmp_path / "rsa.sig")
    with pytest.raises(KeyFormatError):
        sign_document(doc, ec_priv_pem, tmp_path / "ec.sig")
    with pytest.raises(KeyFormatError):
        verify_signature(doc, rsa_pub_pem, sig_path)

    assert run_cli("sign", doc, rsa_priv_pem, tmp_path / "rsa.sig").returncode == 2
    assert run_cli("verify", doc, rsa_pub_pem, sig_path).returncode == 2


@pytest.mark.parametrize(
    "bad_hash",
    [
        "",
        "123456",
        "a" * 63,
        "a" * 65,
        "g" * 64,  # fora do alfabeto hexadecimal
        ("a" * 63) + " ",
    ],
)
def test_erro_hash_referencia_malformado(tmp_path: Path, bad_hash: str) -> None:
    """Rejeita hashes de referência malformados no comando `check` com exit code != 0."""
    doc = tmp_path / "doc.txt"
    doc.write_bytes(b"Conteudo valido.")

    with pytest.raises(InvalidHashFormatError):
        check_sha256(doc, bad_hash)

    res = run_cli("check", doc, bad_hash)
    assert res.returncode == 2
    assert res.stdout == ""
    assert "ERRO:" in res.stderr
    assert "Traceback" not in res.stderr


def test_erro_argumentos_cli_ausentes_ou_invalidos(tmp_path: Path) -> None:
    """Garante exit code 2 e mensagem em português quando argumentos da CLI estão incorretos."""
    for bad_args in [
        (),
        ("comando_inexistente",),
        ("keygen", str(tmp_path / "apenas_uma_chave.pem")),
        ("hash",),
        ("check", str(EXEMPLO_DECLARACAO)),
        ("sign", str(EXEMPLO_DECLARACAO), str(tmp_path / "priv.pem")),
        ("verify", str(EXEMPLO_DECLARACAO), str(tmp_path / "pub.pem")),
    ]:
        res = run_cli(*bad_args)
        assert res.returncode == 2
        assert res.stdout == ""
        assert "ERRO:" in res.stderr
        assert "Traceback" not in res.stderr


@pytest.mark.skipif(
    os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="Teste de permissão POSIX requer usuário não-root em sistema Unix.",
)
def test_erro_permissao_negada_leitura(tmp_path: Path) -> None:
    """Trata falta de permissão de leitura em arquivo sem expor traceback."""
    bloqueado = tmp_path / "sem_permissao.txt"
    bloqueado.write_bytes(b"Segredo")
    bloqueado.chmod(0o000)

    try:
        with pytest.raises(FileOperationError):
            calculate_sha256(bloqueado)

        res = run_cli("hash", bloqueado)
        assert res.returncode == 2
        assert "Permissão negada" in res.stderr
        assert "Traceback" not in res.stderr
    finally:
        bloqueado.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_interoperabilidade_vetor_oficial_rfc8032_e_pem_crlf(tmp_path: Path) -> None:
    """Valida determinismo exato contra o vetor TEST 2 da RFC 8032 e suporte a PEM com CRLF."""
    # RFC 8032 Section 7.1 - TEST 2 (mensagem de 1 byte: 0x72)
    secret_seed = bytes.fromhex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    )
    expected_pub_raw = bytes.fromhex(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    )
    expected_sig = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )

    priv_key = Ed25519PrivateKey.from_private_bytes(secret_seed)
    pub_key = Ed25519PublicKey.from_public_bytes(expected_pub_raw)

    # Salva os PEMs convertendo quebras de linha para CRLF (\r\n) como no Windows
    priv_pem = tmp_path / "rfc8032_priv_crlf.pem"
    pub_pem = tmp_path / "rfc8032_pub_crlf.pem"
    doc = tmp_path / "rfc8032_msg.bin"
    sig_out = tmp_path / "rfc8032.sig"

    priv_pem.write_bytes(
        priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).replace(b"\n", b"\r\n")
    )
    pub_pem.write_bytes(
        pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).replace(b"\n", b"\r\n")
    )
    doc.write_bytes(b"\x72")

    res_sign = run_cli("sign", doc, priv_pem, sig_out)
    assert res_sign.returncode == 0
    assert sig_out.read_bytes() == expected_sig

    res_verify = run_cli("verify", doc, pub_pem, sig_out)
    assert res_verify.returncode == 0
    assert "VALIDA" in res_verify.stdout

