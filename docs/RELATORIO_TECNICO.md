# Relatório Técnico — Etapa 1: Integridade e Assinatura Digital

## 7.1 Identificação

- **Integrantes:** Diogo Aires | `[PREENCHER: Integrante 2]` | `[PREENCHER: Integrante 3]`
- **Turma:** `[PREENCHER: Turma]`
- **Linguagem:** Python 3.x (Python 3.10+)
- **Repositório:** https://github.com/Fiogooo/TrabalhoSI

---

## 7.2 Descrição da Solução

Aplicação de linha de comando (CLI) em Python para cálculo e verificação de integridade via **SHA-256** e assinatura digital assimétrica via **Ed25519**, em estrita conformidade com o contrato de interoperabilidade entre equipes.

**Bibliotecas utilizadas:**
- Biblioteca padrão: `hashlib` (SHA-256), `hmac` (`compare_digest` em tempo constante), `argparse` (subcomandos da CLI), `pathlib`, `os` e `sys`.
- `cryptography`: geração de chaves Edwards25519, serialização PEM e assinatura/verificação PureEd25519 (RFC 8032).
- `pytest`: suíte automatizada validando API interna e CLI via `subprocess.run`.

**Arquitetura modular:**
`seguranca.py` atua como *entrypoint* fino; `src/cli.py` trata subcomandos, fluxos `stdout`/`stderr` e códigos de retorno; `src/crypto_ops.py` implementa primitivas criptográficas e leitura/escrita binária; `src/errors.py` centraliza exceções de domínio; `tests/` contém os testes automatizados; `exemplos/` reúne documentos acadêmicos fictícios; e `docs/` armazena documentação e evidências.

**Principais decisões técnicas:**
1. **Leitura e escrita estritamente binárias (`"rb"` / `"wb"`):** evita conversões de *encoding* ou normalização de quebras de linha (`CRLF`/`LF`), preservando cada byte entre sistemas operacionais distintos.
2. **Streaming por blocos no SHA-256:** leitura em blocos de 64 KiB (`65536` bytes), suportando arquivos grandes com uso constante de memória e saída exata de 64 hexadecimais minúsculos.
3. **PureEd25519 sem pré-hash externo:** `sign(data)` e `verify(signature, data)` operam diretamente sobre os bytes originais (o SHA-512 em duas passagens faz parte interna da RFC 8032), gerando assinaturas binárias brutas de exatos 64 bytes.
4. **Formatos PEM e códigos de saída padronizados:** chaves privadas em **PKCS#8** sem senha (`BEGIN PRIVATE KEY`, permissão `0600` em POSIX) e públicas em **SubjectPublicKeyInfo** (`BEGIN PUBLIC KEY`). Códigos de saída: `0` (sucesso), `1` (divergência de hash ou assinatura inválida) e `2` (erro de uso, E/S ou formato de chave), sem expor *tracebacks*.

---

## 7.3 Funcionalidades Implementadas

| Req. | Comando CLI | Implementação |
| :--- | :--- | :--- |
| **R01** | `keygen <priv.pem> <pub.pem>` | Gera par Ed25519 em PEM PKCS#8 (`NoEncryption`) e SubjectPublicKeyInfo (`generate_ed25519_keypair`). |
| **R02** | `hash <documento>` | Calcula SHA-256 em blocos binários de 64 KiB e imprime 64 hexadecimais minúsculos (`calculate_sha256`). |
| **R03** | `check <documento> <HASH>` | Valida 64 hexadecimais, normaliza caixa e compara em tempo constante com `hmac.compare_digest` (`check_sha256`). |
| **R04** | `sign <doc> <priv.pem> <sig>` | Valida chave privada Ed25519 PKCS#8, aplica PureEd25519 aos bytes brutos e grava 64 bytes (`sign_document`). |
| **R05** | `verify <doc> <pub.pem> <sig>` | Valida chave pública Ed25519 SPKI, exige `.sig` de 64 bytes e verifica assinatura (`verify_signature`). |
| **R06** | `check` / `verify` | Detecta adulteração de bytes, assinatura corrompida/truncada ou chave incorreta, retornando código `1`. |

---

## 7.4 Testes Realizados

Os testes obrigatórios (T101–T106) e complementares (bytes arbitrários, vetor RFC 8032, interoperabilidade e erros) encontram-se em `tests/test_seguranca.py`, com registros de execução em `docs/evidencias_testes.txt`.

| ID | Cenário | Resultado Esperado | Resultado Obtido |
| :--- | :--- | :--- | :--- |
| **T101** | Calcular SHA-256 de arquivo fictício (`hash`) | 64 hex minúsculos iguais ao SHA-256 padrão; código `0` | **Aprovado** (`PASSED`, `0`) |
| **T102** | Verificar hash antes e após modificar arquivo (`check`) | Original retorna `0`; modificado acusa divergência e retorna `1` | **Aprovado** (`PASSED`, `0` e `1`) |
| **T103** | Gerar par de chaves Ed25519 (`keygen`) | PEM PKCS#8 e SPKI válidos e correspondentes; código `0` | **Aprovado** (`PASSED`, `0`) |
| **T104** | Assinar e verificar documento original (`sign`/`verify`) | `.sig` com 64 bytes brutos e saída `VALIDA`; código `0` | **Aprovado** (`PASSED`, `0`) |
| **T105** | Alterar 1 byte do arquivo assinado (`verify`) | Rejeição com `INVALIDA` em `stderr` e código `1` | **Aprovado** (`PASSED`, `1`) |
| **T106** | Verificar com outra chave pública Ed25519 (`verify`) | Rejeição com `INVALIDA` em `stderr` e código `1` | **Aprovado** (`PASSED`, `1`) |

---

## 7.5 Análise Técnica e Conclusão

**Limitações da ferramenta:**
Pelo escopo acadêmico e contrato de interoperabilidade, as chaves privadas são gravadas sem senha (`NoEncryption`) e fora de HSM/TPM; não há certificados digitais X.509 nem PKI para atestar a identidade do titular da chave pública; inexiste carimbo do tempo confiável (TSA/RFC 3161); e a API PureEd25519 carrega o arquivo completo em memória para realizar as duas passagens internas da RFC 8032, restringindo arquivos de vários gigabytes.

**Respostas às perguntas técnicas:**

1. **Por que um hash SHA-256 isolado não comprova a autoria de um documento?**
   Porque o SHA-256 é uma função pública sem chave secreta: qualquer agente pode calcular o resumo de qualquer arquivo. Um atacante que altere o documento pode simplesmente recalcular e substituir também o hash divulgado, inexistindo vínculo criptográfico exclusivo com um autor.

2. **Qual é a função das chaves pública e privada na assinatura digital?**
   A **chave privada** (exclusiva e secreta do emissor) gera matematicamente a assinatura sobre os bytes do documento, estabelecendo autenticidade de origem. A **chave pública** (distribuída aos verificadores) valida se a assinatura foi criada pela chave privada correspondente sobre aquele exato conteúdo, assegurando integridade, autenticidade e, com PKI, não repúdio.

3. **Por que a alteração de um documento assinado invalida sua assinatura?**
   No Ed25519, o par $(R, S)$ da assinatura depende do hash SHA-512 calculado sobre $R$, a chave pública e a totalidade dos bytes da mensagem. Devido ao efeito avalanche do hash e à estrutura algébrica da curva Edwards25519, mudar um único bit altera o escalar de verificação, invalidando a equação da curva.

4. **Quais cuidados adicionais seriam necessários para utilizar a solução em produção?**
   Armazenar chaves privadas em HSM/token ou PKCS#8 cifrado (Argon2/PBKDF2 + AES-GCM); integrar PKI com certificados X.509 e checagem de revogação (OCSP/CRL); adicionar carimbo do tempo (TSA); usar manifestos assinados ou Ed25519ph para arquivos gigantes; e instituir políticas de rotação e auditoria de chaves.
