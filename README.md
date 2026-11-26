# Ferramenta Criptográfica de Integridade e Assinatura Digital (Etapa 1)

Ferramenta de linha de comando (CLI) desenvolvida em **Python 3.10+** para a disciplina de **Segurança da Informação** (Trabalho Prático — Etapa 1). Implementa geração de chaves assimétricas **Ed25519**, cálculo e verificação de integridade com **SHA-256** e assinatura/verificação digital **PureEd25519 (RFC 8032)** seguindo um contrato estrito de interoperabilidade entre equipes.

---

## Sumário

1. [Objetivo do Projeto](#1-objetivo-do-projeto)
2. [Pré-requisitos e Estrutura](#2-pré-requisitos-e-estrutura)
3. [Instalação e Configuração do Ambiente](#3-instalação-e-configuração-do-ambiente)
4. [Uso da Interface CLI (5 Subcomandos)](#4-uso-da-interface-cli-5-subcomandos)
5. [Códigos de Saída Padronizados](#5-códigos-de-saída-padronizados)
6. [Contrato de Interoperabilidade](#6-contrato-de-interoperabilidade)
7. [Execução dos Testes Automatizados](#7-execução-dos-testes-automatizados)
8. [Documentação Técnica e Evidências](#8-documentação-técnica-e-evidências)

---

## 1. Objetivo do Projeto

Garantir a **integridade** e a **autenticidade de origem** de documentos digitais em linha de comando por meio de:
- **Resumos criptográficos SHA-256** calculados em modo binário por blocos (suportando arquivos de grande porte sem alteração de codificação ou quebras de linha) e verificados em tempo constante (`hmac.compare_digest`).
- **Assinaturas digitais Ed25519 (RFC 8032)** aplicadas diretamente sobre os bytes brutos originais do arquivo, utilizando chaves padronizadas em PEM (**PKCS#8** para chaves privadas e **SubjectPublicKeyInfo** para chaves públicas) e assinaturas binárias brutas de **64 bytes**.

---

## 2. Pré-requisitos e Estrutura

- **Python 3.10 ou superior**
- Dependências gerenciadas via `pip` (`cryptography` e `pytest`, fixadas em `requirements.txt`)

```text
.
├── README.md
├── requirements.txt
├── seguranca.py
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── cli.py
│   ├── crypto_ops.py
│   └── errors.py
├── tests/
│   ├── __init__.py
│   └── test_seguranca.py
├── exemplos/
│   ├── declaracao_ficticia.txt
│   └── certificado_ficticio.txt
└── docs/
    ├── RELATORIO_TECNICO.md
    └── evidencias_testes.txt
```

---

## 3. Instalação e Configuração do Ambiente

### Linux e macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Windows (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Windows (Prompt de Comando — CMD)

```cmd
py -3 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
```

> **Nota de segurança:** Os arquivos `*.pem` e `*.sig` estão configurados no `.gitignore` para evitar o versionamento acidental de chaves privadas no repositório.

---

## 4. Uso da Interface CLI (5 Subcomandos)

Abaixo estão a sintaxe obrigatória e exemplos reais utilizando os documentos fictícios em `exemplos/`.

### 4.1 Gerar par de chaves Ed25519 (`keygen`)

Sintaxe:
```bash
python seguranca.py keygen <chave_privada.pem> <chave_publica.pem>
```

Exemplo prático:
```bash
python seguranca.py keygen chaves_temp/privada.pem chaves_temp/publica.pem
```

### 4.2 Calcular hash SHA-256 (`hash`)

Sintaxe:
```bash
python seguranca.py hash <documento>
```

Exemplos práticos (imprime apenas os 64 caracteres hexadecimais minúsculos no `stdout`):
```bash
python seguranca.py hash exemplos/declaracao_ficticia.txt
# Saída: fc9d8f7a75476ea69dd74e475597569c5b02fbeadfa40b33ff63d8ee35f5110a

python seguranca.py hash exemplos/certificado_ficticio.txt
# Saída: 896261a1b3c66c09c676d77c2d73de5389228f23dd8b7fe3137c091646b469ee
```

### 4.3 Verificar integridade por hash de referência (`check`)

Sintaxe:
```bash
python seguranca.py check <documento> <HASH_REFERENCIA>
```

Exemplo prático:
```bash
python seguranca.py check exemplos/declaracao_ficticia.txt fc9d8f7a75476ea69dd74e475597569c5b02fbeadfa40b33ff63d8ee35f5110a
# Saída (stdout, exit code 0): OK: O hash SHA-256 corresponde à referência.
```

### 4.4 Assinar digitalmente um documento (`sign`)

Sintaxe:
```bash
python seguranca.py sign <documento> <chave_privada.pem> <assinatura.sig>
```

Exemplo prático:
```bash
python seguranca.py sign exemplos/declaracao_ficticia.txt chaves_temp/privada.pem chaves_temp/declaracao.sig
# Saída (stdout, exit code 0): OK: Documento assinado com sucesso (64 bytes gravados em 'chaves_temp/declaracao.sig').
```

### 4.5 Verificar assinatura digital (`verify`)

Sintaxe:
```bash
python seguranca.py verify <documento> <chave_publica.pem> <assinatura.sig>
```

Exemplo prático:
```bash
python seguranca.py verify exemplos/declaracao_ficticia.txt chaves_temp/publica.pem chaves_temp/declaracao.sig
# Saída (stdout, exit code 0): VALIDA: A assinatura digital é válida.
```

---

## 5. Códigos de Saída Padronizados

| Exit Code | Fluxo de Saída | Significado |
| :---: | :---: | :--- |
| `0` | `stdout` | Operação concluída com sucesso (`keygen`, `hash`, `sign`, `check` íntegro ou `verify` válido). |
| `1` | `stderr` | Falha de verificação criptográfica: divergência de hash no `check` ou assinatura inválida/tamanho `!= 64` bytes no `verify`. |
| `2` | `stderr` | Erro operacional ou de uso: argumentos inválidos, arquivo inexistente/diretório, permissão negada, hash de referência malformado ou chave PEM inválida/incompatível/criptografada. |

---

## 6. Contrato de Interoperabilidade

| Artefato / Operação | Especificação Técnica Adotada |
| :--- | :--- |
| **Resumo Criptográfico** | `SHA-256` em **64 caracteres hexadecimais minúsculos** (`[0-9a-f]{64}`), lido em `"rb"` em blocos de 64 KiB. |
| **Algoritmo de Assinatura** | **PureEd25519 (RFC 8032)** diretamente sobre os bytes originais do documento (**sem pré-hash** realizado pela aplicação). |
| **Chave Privada** | Arquivo PEM **PKCS#8** sem criptografia (`NoEncryption`), cabeçalho `-----BEGIN PRIVATE KEY-----`. |
| **Chave Pública** | Arquivo PEM **SubjectPublicKeyInfo (SPKI)**, cabeçalho `-----BEGIN PUBLIC KEY-----`. |
| **Arquivo de Assinatura** | Binário bruto (`.sig`) contendo **exatamente 64 bytes** (sem Base64, sem hex e sem quebras de linha). |
| **Leitura e Escrita** | Estritamente binárias (`"rb"` e `"wb"`), preservando integralmente codificações e sequências de bytes. |

---

## 7. Execução dos Testes Automatizados

Com o ambiente virtual ativado, execute a suíte completa de testes (`T101` a `T106` e testes complementares de preservação binária, vetores RFC 8032, interoperabilidade e tratamento de erros):

```bash
pytest -v
```

Todos os testes utilizam diretórios temporários isolados (`tmp_path`), mantendo a árvore do repositório limpa.

---

## 8. Documentação Técnica e Evidências

- **Relatório Técnico (Seções 7.1 a 7.5):** [`docs/RELATORIO_TECNICO.md`](docs/RELATORIO_TECNICO.md)
- **Evidências Reais de Testes e Validação CLI:** [`docs/evidencias_testes.txt`](docs/evidencias_testes.txt)
