# Relatório de Testes — Validação Cruzada (Etapa 2)

## 6.1 Identificação

- **Grupo avaliador:** Grupo 5 — Diogo Aires de Souza Filho, Keylla Cileny Gomes da Paixão e Maximus Saulo Guerreiro Ferreira
- **Grupo avaliado:** Sabrina Frazão e Marielle Mar
- **Repositório avaliado:** `https://github.com/sabrinafrazao/trabalho-seguranca`
- **Tag e commit avaliados:** `v1.0-entrega` / `387d67e0b2cd9b53b15548bb89f759da0aebcfaa`
- **Repositório do grupo avaliador (usado no T08):** `https://github.com/Fiogooo/TrabalhoSI` (tag `v1.0-entrega`, commit `38863c5bb37a1ad76c1a89d5dae9ba3ac8907dde`, branch `main`)
- **Data da execução:** `2026-12-03` (início registrado às `2026-12-03 20:06:11 -04:00` em [`00_ambiente.txt`](evidencias_validacao/00_ambiente.txt))

---

## 6.2 Ambiente de testes

| Componente | Especificação verificada |
| :--- | :--- |
| **Sistema operacional** | Microsoft Windows NT `10.0.26200.0` (64 bits; registro `Windows 10 Pro`, `DisplayVersion 25H2`, `CurrentBuild 26200.9974`) |
| **Shell** | Windows PowerShell `5.1.26100.9818` (`Desktop`) |
| **Interpretador Python** | CPython `3.14.5` (`cpython-3.14-windows-x86_64-none`, gerenciado via `uv 0.11.16`) |
| **Git** | `git version 2.54.0.windows.1` |
| **Dependências (`.venv` avaliado)** | `cryptography 51.0.0`, `pytest 9.2.0` |
| **Dependências (`TrabalhoSI`, T08)** | `cryptography 50.0.2`, `pytest 9.2.0` (venv isolado em diretório externo) |
| **OpenSSL (conferência independente)** | `OpenSSL 3.5.6 7 Apr 2026` (`C:\Program Files\Git\mingw64\bin\openssl.exe`, binário nativo MinGW64) |

**Procedimento adotado:** ambos os repositórios foram clonados em diretórios separados e fixados exatamente na tag `v1.0-entrega`. Cada ferramenta foi instalada em ambiente virtual próprio conforme seu `README.md`, mantendo o repositório avaliado em modo somente leitura. Todos os documentos copiados, chaves `.pem` e assinaturas `.sig` gerados durante a validação foram mantidos em diretório isolado externo aos repositórios. A conferência independente de integridade foi feita com `Get-FileHash -Algorithm SHA256` (PowerShell nativo) e `openssl dgst -sha256`; as adulterações controladas de 1 bit utilizaram `[IO.File]::ReadAllBytes` e `[IO.File]::WriteAllBytes`; a inspeção de chaves e a validação independente de assinatura Ed25519 utilizaram `openssl asn1parse`, `openssl pkey` e `openssl pkeyutl -verify -pubin -rawin`. Nenhuma chave privada teve seu material secreto exibido em terminal, gravado em evidências ou inserido nos repositórios (verificando-se apenas os delimitadores PEM). Ao término da bateria, a integridade da árvore de trabalho do repositório avaliado foi comprovada por `git status` ([`99_git_status_avaliado.txt`](evidencias_validacao/99_git_status_avaliado.txt)).

---

## 6.3 Resultados

### Matriz obrigatória de testes (T01–T08)

| Teste | Estado (AP/RE/BL) | Resultado observado | Evidência |
| :--- | :---: | :--- | :--- |
| **T01 — Instalação, ambiente e execução inicial** | **AP** | `.venv` criado com CPython `3.14.5` e `pip install -r requirements.txt` concluído sem erros (`cryptography 51.0.0`, `pytest 9.2.0`, saída `0`). CLI `--help` e os 5 subcomandos (`keygen`, `hash`, `check`, `sign`, `verify`) responderam com código `0`. Suíte automatizada `pytest -q` aprovou **34/34** testes (`37.05s`, código `0`) com `Git\mingw64\bin` no `PATH`. | [`T01_instalacao.txt`](evidencias_validacao/T01_instalacao.txt) |
| **T02 — Cálculo de hash SHA-256** | **AP** | Vetor FIPS 180-2 `abc` (3 bytes `61-62-63`): `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` (64 hex minúsculos, saída `0`), idêntico ao padrão, `Get-FileHash` e `openssl dgst -sha256`. Documento `certificado_ficticio.txt` (352 bytes): `a100c4f56d1d51e67578a010cd0146785bb167dbbc7546190875a9ad99166518` (saída `0`), confirmado pelas duas ferramentas independentes. | [`T02_sha256.txt`](evidencias_validacao/T02_sha256.txt) |
| **T03 — Verificação de integridade (`check`)** | **AP** | Documento original com hash do T02 retornou `RESULTADO: OK` (código `0`). Cópia com 1 bit alterado (`byte[0]`: `0x49` → `0x48`; hash `e75422ae0aec15660ec803f7d0acf4b2534c5507d7d20bf37319352504bbb74a`) retornou `RESULTADO: FALHA` (código `1`). | [`T03_check_integridade.txt`](evidencias_validacao/T03_check_integridade.txt) |
| **T04 — Geração de chaves Ed25519 (`keygen`)** | **AP** | Execução com código `0`. Privada em PEM PKCS#8 sem senha (`-----BEGIN PRIVATE KEY-----` / `-----END PRIVATE KEY-----`, 119 bytes, validada como `Ed25519PrivateKey` via `cryptography` e `openssl pkey -pubout`, sem exposição do conteúdo secreto). Pública em PEM SPKI (`-----BEGIN PUBLIC KEY-----`, 113 bytes), confirmada por `openssl asn1parse` (`OBJECT :ED25519`) e `openssl pkey -pubin -text -noout`, idêntica à derivada da privada. | [`T04_keygen.txt`](evidencias_validacao/T04_keygen.txt) |
| **T05 — Assinatura e verificação (`sign` + `verify`)** | **AP** | `sign` (código `0`) gerou assinatura binária com exatos **64 bytes** (`certificado_t05.sig`). `verify` retornou `RESULTADO: ASSINATURA VÁLIDA` (código `0`). Conferência independente via `openssl pkeyutl -verify -pubin -rawin` retornou `Signature Verified Successfully` (código `0`). | [`T05_sign_verify.txt`](evidencias_validacao/T05_sign_verify.txt) |
| **T06 — Documento adulterado (`verify`)** | **AP** | Cópia do documento adulterada em 1 bit (`byte[350]`: `0x2E` → `0x2F`) verificada com a chave pública T04 e a assinatura original T05 retornou `RESULTADO: ASSINATURA INVÁLIDA` (código `1`). | [`T06_documento_adulterado.txt`](evidencias_validacao/T06_documento_adulterado.txt) |
| **T07 — Chave pública incorreta (`verify`)** | **AP** | Segundo par Ed25519 gerado (`keygen`, código `0`, chaves públicas confirmadas distintas). `verify` do documento original e assinatura T05 com a nova chave pública retornou `RESULTADO: ASSINATURA INVÁLIDA` (código `1`). | [`T07_chave_incorreta.txt`](evidencias_validacao/T07_chave_incorreta.txt) |
| **T08 — Interoperabilidade bidirecional** | **AP** | **Sentido principal (`TrabalhoSI` → avaliada):** `TrabalhoSI` gerou chaves e assinatura de 64 bytes (`0`); avaliada validou o original (`RESULTADO: ASSINATURA VÁLIDA`, `0`) e rejeitou cópia com 1 bit alterado (`byte[0]`: `0x49` → `0x48`, `RESULTADO: ASSINATURA INVÁLIDA`, `1`). **Sentido inverso (avaliada → `TrabalhoSI`):** avaliada gerou chaves e assinatura de 64 bytes (`0`); `TrabalhoSI` validou o original (`VALIDA`, `0`) e rejeitou a cópia adulterada (`INVALIDA`, `1`). | [`T08_interoperabilidade.txt`](evidencias_validacao/T08_interoperabilidade.txt) |

### Testes complementares de robustez (fora da matriz obrigatória)

Além da matriz T01–T08, foram executados 8 cenários complementares de tratamento de erros e casos de borda (38 execuções no total, incluindo preparação), confrontando o comportamento observado com os códigos de saída e regras documentados em `avaliado/README.md` (Seções 3, 4 e 8). Todas as 38 execuções corresponderam integralmente à documentação, com mensagens claras em `stderr` e sem exceções não tratadas.

| # | Cenário testado | Subcasos executados | Código no README | Código observado | Evidência |
| :-: | :--- | :--- | :---: | :---: | :--- |
| **1** | **Arquivo inexistente** | `hash` (doc), `check` (doc), `sign` (doc; chave), `verify` (doc; chave; sig) — 7 casos | `2` | `2` (7/7) | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **2** | **Diretório no lugar de arquivo** | `hash`, `check`, `sign` (doc; chave; saída com `--force`), `verify` (doc; chave; sig) — 8 casos | `2` | `2` (8/8) | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **3** | **Hash malformado / maiúsculas** | `check` com hash curto (`abc123`), 64 não-hex (`z*64`), 64 hex maiúsculas válido e 64 hex maiúsculas divergente | `2` / `2` / `0` / `1` | `2` / `2` / `0` / `1` | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **4** | **Assinatura 63 bytes e 0 bytes** | `verify` com assinatura truncada (63 bytes) e vazia (0 bytes) | `2` / `2` | `2` / `2` | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **5** | **Chaves pública e privada trocadas** | `sign` recebendo chave pública; `verify` recebendo chave privada | `2` / `2` | `2` / `2` | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **6** | **Chave RSA (2048 bits)** | `sign` com `rsa_priv.pem` e `verify` com `rsa_pub.pem` (geradas via OpenSSL MinGW64) | `2` / `2` | `2` / `2` | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **7** | **Pasta de destino inexistente** | `keygen` e `sign` apontando para subdiretório inexistente (confirmado não criado) | `2` / `2` | `2` / `2` | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |
| **8** | **Sobrescrita sem/com `--force`** | `keygen` e `sign` sem `--force` (hashes preservados) e com `--force` (sobrescritos + `verify` válido) | `2` / `0` | `2` / `0` (`verify` `0`) | [`testes_complementares_robustez.txt`](evidencias_validacao/testes_complementares_robustez.txt) |

**Evidências complementares e reprodutibilidade:**
- Registro completo do ambiente: [`evidencias_validacao/00_ambiente.txt`](evidencias_validacao/00_ambiente.txt)
- Comprovação de integridade do repositório avaliado (`git status` limpo): [`evidencias_validacao/99_git_status_avaliado.txt`](evidencias_validacao/99_git_status_avaliado.txt)
- Script automatizado de reprodução de ponta a ponta (T01–T08 + 8 cenários complementares + `git status`): [`evidencias_validacao/reproduzir_testes.ps1`](evidencias_validacao/reproduzir_testes.ps1)

---

## 6.4 Não conformidades

Não foram observadas não conformidades nos testes executados.

### Observações (fora da matriz / ambiente)

Os pontos abaixo são registros exclusivamente de ambiente e verificação complementar, **não constituindo não conformidades da ferramenta avaliada**:

1. **Stub `WindowsApps\python.exe` no Windows:** o comando genérico `python` no `PATH` apontava para o *App Execution Alias* do Windows (`AppData\Local\Microsoft\WindowsApps\python.exe`). Utilizou-se diretamente o interpretador CPython `3.14.5` instalado na máquina para criar `.venv`, sem qualquer alteração no repositório avaliado.
2. **Binário OpenSSL MSYS2 vs MinGW64 no sandbox (T01):** na primeira execução de `pytest -q`, `shutil.which("openssl")` resolveu `C:\Program Files\Git\usr\bin\openssl.exe` (MSYS2), que falhou por restrição do ambiente isolado (`0xC0000022` em `NtCreateDirectoryObject`), fazendo falhar apenas `test_interoperabilidade_openssl` (33/34 aprovados). Ao preceder o `PATH` com `C:\Program Files\Git\mingw64\bin` (binário nativo Windows `OpenSSL 3.5.6`), toda a suíte passou integralmente (**34/34**).
3. **Robustez complementar:** os 8 cenários fora da matriz (38 comandos) confirmaram aderência integral aos códigos de saída (`0`, `1` e `2`) e mensagens de erro descritos em `avaliado/README.md`.

---

## 6.5 Conclusão técnica

- **Grau de atendimento:** a ferramenta avaliada (`sabrinafrazao/trabalho-seguranca`, tag `v1.0-entrega`) atingiu **100% de aprovação** na matriz obrigatória (**8/8 testes em estado AP**), aprovou **34/34 testes unitários** de sua própria suíte e apresentou **100% de aderência nos 8 cenários complementares de robustez** (38/38 execuções em conformidade com o `README.md`), sem nenhuma modificação no repositório avaliado.
- **Resultado do T08 (Interoperabilidade):** comprovada interoperabilidade **bidirecional plena** com a implementação do Grupo 5 (`TrabalhoSI`, tag `v1.0-entrega`) e com o OpenSSL 3.5.6, incluindo controles negativos positivos e inversos (detecção de adulteração de 1 bit), validando conformidade estrita com o contrato técnico (SHA-256 em 64 hex minúsculos, PureEd25519 RFC 8032 sem pré-hash, chaves PKCS#8/SPKI em PEM e assinaturas binárias de exatos 64 bytes).
- **Principais problemas e limitações:** não foi identificado nenhum defeito funcional, de interface CLI, de código de saída ou de contrato criptográfico. As únicas nuances observadas decorrem do ambiente Windows/sandbox (alias `WindowsApps\python.exe` e precedência do OpenSSL MSYS2 sobre MinGW64), devidamente documentadas e automatizadas no script de reprodução.
- **Classificação final:** **Conforme** — todos os requisitos funcionais, criptográficos, de interoperabilidade e de tratamento de erros avaliados foram plenamente satisfeitos.

---

**Issue de validação cruzada:** _[A inserir após abertura em https://github.com/sabrinafrazao/trabalho-seguranca/issues]_
