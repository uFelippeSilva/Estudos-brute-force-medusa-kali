# Auditoria de Força Bruta, Password Spraying e Defesas com Kali Linux e Medusa

Projeto prático desenvolvido para o desafio da **DIO (Digital Innovation One)** com foco em compreender, em ambiente controlado e educacional, como ataques de força bruta e *password spraying* operam em diferentes serviços (**FTP**, **formulário Web/DVWA** e **SMB**), além de aplicar medidas práticas de **detecção** e **mitigação**.

> **Aviso Ético e Legal:** Todo o conteúdo deste repositório tem finalidade estritamente **educacional e defensiva**. Os procedimentos descritos destinam-se exclusivamente a laboratórios isolados (VirtualBox em rede *Host-Only*) com máquinas virtuais próprias (como Kali Linux e Metasploitable 2). Testar sistemas ou redes sem autorização prévia e explícita é ilegal.

---

## Sumário

- [Objetivos de Aprendizagem](#objetivos-de-aprendizagem)
- [Arquitetura do Laboratório](#arquitetura-do-laboratório)
- [Estrutura do Repositório](#estrutura-do-repositório)
- [Fase 0 — Configuração do Ambiente (VirtualBox Host-Only)](#fase-0--configuração-do-ambiente-virtualbox-host-only)
- [Fase 1 — Reconhecimento de Serviços](#fase-1--reconhecimento-de-serviços)
- [Cenário 1 — Força Bruta em FTP (Medusa)](#cenário-1--força-bruta-em-ftp-medusa)
- [Cenário 2 — Automação em Formulário Web (DVWA)](#cenário-2--automação-em-formulário-web-dvwa)
- [Cenário 3 — Enumeração e Password Spraying em SMB](#cenário-3--enumeração-e-password-spraying-em-smb)
- [Detecção Defensiva (Script Python Testado)](#detecção-defensiva-script-python-testado)
- [Mitigações e Hardening](#mitigações-e-hardening)
- [Evidências e Próximos Passos](#evidências-e-próximos-passos)
- [Reflexões e Lições Aprendidas](#reflexões-e-lições-aprendidas)
- [Referências Oficiais](#referências-oficiais)

---

## Objetivos de Aprendizagem

- Compreender a mecânica de ataques de força bruta e *password spraying* em **FTP**, **HTTP (formulários web)** e **SMB**.
- Utilizar **Kali Linux**, **Nmap** e **Medusa** em um laboratório isolado e documentar comandos, flags e validações com clareza.
- Reconhecer vulnerabilidades de autenticação (senhas fracas, falta de *rate limiting*, enumeração de usuários e protocolos legados).
- Implementar **detecção via logs** e propor medidas de **mitigação e hardening** baseadas em defesa em profundidade.
- Organizar documentação técnica em um portfólio público no GitHub.

---

## Arquitetura do Laboratório

As duas máquinas virtuais são conectadas exclusivamente por uma rede **Host-Only** (`vboxnet0`, faixa `192.168.56.0/24`), garantindo isolamento em relação à rede externa e à Internet.

```mermaid
flowchart LR
    subgraph Host["Host (VirtualBox - Rede Host-Only 192.168.56.0/24)"]
        Kali["Kali Linux (Auditor)<br/>IP exemplo: 192.168.56.101<br/>Ferramentas: Nmap, Medusa, Navegador"]
        Meta["Metasploitable 2 + DVWA (Alvo)<br/>IP exemplo: 192.168.56.102<br/>Servicos: FTP 21, HTTP 80, SMB 139/445"]
        Kali -- "Tráfego isolado de laboratório" --> Meta
    end
```

| VM | Papel | Rede | IP de Exemplo |
| --- | --- | --- | --- |
| Kali Linux | Estação de auditoria | Host-Only | `192.168.56.101` |
| Metasploitable 2 | Alvo vulnerável (inclui DVWA) | Host-Only | `192.168.56.102` |

> **Nota:** Ajuste os IPs acima conforme os endereços atribuídos no seu VirtualBox (`ip a` / `ifconfig`).

---

## Estrutura do Repositório

```text
.
├── configs/
│   ├── fail2ban_jail.local       # Exemplo de mitigação contra rajadas de tentativas
│   ├── smb_hardened.conf         # Exemplo de hardening para Samba/SMB
│   └── vsftpd_hardened.conf      # Exemplo de hardening para vsftpd (ou migrar p/ SFTP)
├── docs/
│   ├── checklist_evidencias.md   # Lista de capturas recomendadas para /images
│   ├── descricao_entrega_dio.md  # Texto sugerido e comandos Git para envio na DIO
│   └── mitigacoes.md             # Guia completo de mitigação e defesa em profundidade
├── images/
│   └── README.md                 # Local para salvar suas capturas de tela reais
├── scripts/
│   ├── analisar_logs_defesa.py   # Detector Python de força bruta e password spraying
│   └── sample_logs/
│       └── auth_lab_sample.log   # Log sintético de laboratório para validação local
├── wordlists/
│   ├── README.md                 # Notas sobre criação e uso ético de wordlists
│   ├── users_ftp.txt             # Usuários de exemplo para FTP
│   ├── users_smb.txt             # Usuários de exemplo para SMB
│   ├── passwords_common.txt      # Senhas fracas de exemplo para laboratório
│   └── passwords_spray.txt       # Lista mínima para demonstrar password spraying
├── .gitignore
├── LICENSE
└── README.md
```

---

## Fase 0 — Configuração do Ambiente (VirtualBox Host-Only)

1. No VirtualBox, acesse **Arquivo → Ferramentas → Gerenciador de Redes** (ou *Host Network Manager*) e crie/verifique uma rede **Host-Only** (`192.168.56.0/24`).
2. Configure o adaptador de rede das duas VMs (**Kali Linux** e **Metasploitable 2**) como **Placa em Modo Exclusivo de Hospedeiro (Host-Only)**.
3. Inicie ambas as VMs e confirme os IPs com `ip a` (no Kali) e `ifconfig` (no Metasploitable 2).
4. Valide a conectividade básica apenas dentro da rede isolada:

```bash
ping -c 4 192.168.56.102
```

5. *(Opcional)* Salve a captura da configuração de rede em `images/01-rede-virtualbox.png`.

---

## Fase 1 — Reconhecimento de Serviços

Antes de qualquer teste de autenticação, identifica-se quais serviços e versões estão ativos no alvo de laboratório usando **Nmap**:

```bash
nmap -sV -p 21,80,139,445 192.168.56.102
```

| Flag | Finalidade |
| --- | --- |
| `-sV` | Detecta versões dos serviços em execução |
| `-p 21,80,139,445` | Restringe a verificação às portas foco do desafio (FTP, HTTP, NetBIOS/SMB) |

**O que observar na saída:**
- Porta `21/tcp` (FTP): confirma presença do serviço de transferência de arquivos (no Metasploitable 2, tipicamente `vsftpd`).
- Porta `80/tcp` (HTTP): servidor web que hospeda o **DVWA** (`http://192.168.56.102/dvwa/`).
- Portas `139/tcp` e `445/tcp` (SMB/Samba): compartilhamento de arquivos e autenticação de usuários.

---

## Cenário 1 — Força Bruta em FTP (Medusa)

### Conceito
O protocolo FTP trafega credenciais em **texto claro** e, sem controles como *rate limiting* ou Fail2Ban, aceita múltiplas tentativas consecutivas de autenticação.

### Comando de referência (executar apenas no Kali → Metasploitable 2)

```bash
medusa -h 192.168.56.102 -U wordlists/users_ftp.txt -P wordlists/passwords_common.txt -M ftp -t 4 -f
```

| Flag | Significado |
| --- | --- |
| `-h` | IP do host alvo no laboratório |
| `-U` | Arquivo com lista de usuários |
| `-P` | Arquivo com lista de senhas |
| `-M ftp` | Módulo de protocolo FTP do Medusa |
| `-t 4` | Número de conexões/threads paralelas |
| `-f` | Interrompe ao encontrar a primeira credencial válida |

### Validação controlada de acesso
Após identificar um par válido em ambiente de laboratório, a validação confirma que a autenticação funciona e permite inspecionar o comportamento nos logs do servidor (`/var/log/vsftpd.log` no alvo):

```bash
ftp 192.168.56.102
# Testar login com a credencial identificada no lab e listar diretório com 'ls', depois sair com 'quit'.
```

### Por que isso funciona e como prevenir
- **Causa:** senhas previsíveis + ausência de bloqueio temporário por IP + protocolo sem criptografia.
- **Mitigação:** migrar para **SFTP** ou **FTPS** e aplicar `configs/vsftpd_hardened.conf` + `configs/fail2ban_jail.local`.

---

## Cenário 2 — Automação em Formulário Web (DVWA)

### Conceito
Aplicações web com formulários de login sem *rate limiting*, CAPTCHA ou validação anti-CSRF permitem automação de tentativas por requisições HTTP. No **DVWA** (*Damn Vulnerable Web Application*), o módulo **Brute Force** permite comparar diferentes níveis de segurança:

- **Low:** sem token anti-CSRF e sem atraso/bloqueio — alvo direto para entender a falha.
- **Medium:** introduz pequeno atraso (`sleep`) após falha.
- **High:** exige token anti-CSRF aleatório a cada requisição, demonstrando uma camada importante de proteção.

### Passos de preparação no laboratório
1. Acesse `http://192.168.56.102/dvwa/` pelo navegador no Kali e faça login com as credenciais padrão do ambiente de estudo.
2. Em **DVWA Security**, ajuste o nível para **Low** para observar o cenário vulnerável (depois compare com **Medium** e **High**).
3. Navegue até **Brute Force** e inspecione a requisição (DevTools ou proxy local) para identificar:
   - O caminho da URL (ex.: `/dvwa/vulnerabilities/brute/index.php`)
   - Os parâmetros do formulário (`username`, `password`, `Login=Login`)
   - O cookie de sessão atual (`PHPSESSID`)
   - A string retornada em caso de falha (`Username and/or password incorrect.`)

### Comando de referência (Medusa módulo `web-form`)

```bash
medusa -h 192.168.56.102 \
  -U wordlists/users_ftp.txt \
  -P wordlists/passwords_common.txt \
  -M web-form \
  -m FORM:"/dvwa/vulnerabilities/brute/" \
  -m FORM-DATA:"get?username=&password=&Login=Login" \
  -m DENY-SIGNAL:"Username and/or password incorrect." \
  -m CUSTOM-HEADER:"Cookie: PHPSESSID=SEU_SESSION_ID; security=low" \
  -t 2
```

> **Dica de estudo:** Substitua `SEU_SESSION_ID` pelo valor real da sua sessão autenticada no DVWA (e confirme com `medusa -M web-form -q` todas as opções da versão instalada no seu Kali). No `FORM-DATA`, o campo de usuário deve vir antes do campo de senha; a opção `DENY-SIGNAL` indica o texto presente em respostas de falha.

---

## Cenário 3 — Enumeração e Password Spraying em SMB

### Diferença entre Força Bruta e Password Spraying
- **Força bruta tradicional:** testa muitas senhas em **um mesmo usuário** (mais fácil de acionar políticas de bloqueio de conta).
- **Password spraying:** testa **poucas senhas comuns** contra **muitos usuários** (tenta evitar o bloqueio individual de contas, mas deixa rastro quando se analisam múltiplos usuários distintos a partir do mesmo IP).

### Etapa A — Enumeração de usuários no laboratório
Antes do spraying, em ambientes SMB mal configurados (que aceitam *null sessions* / listagem anônima), é possível enumerar contas existentes:

```bash
enum4linux -U 192.168.56.102
```

### Etapa B — Simulação de Password Spraying com Medusa (`smbnt`)

```bash
medusa -h 192.168.56.102 \
  -U wordlists/users_smb.txt \
  -P wordlists/passwords_spray.txt \
  -M smbnt \
  -t 1
```

> **Nota defensiva:** Observe como o uso de `-t 1` e apenas 1–3 senhas (em `wordlists/passwords_spray.txt`) reduz a chance de bloqueio por usuário, exigindo monitoramento correlacionado **por IP de origem e contagem de usuários distintos** — exatamente o que o script defensivo abaixo demonstra.

---

## Detecção Defensiva (Script Python Testado)

Além da documentação dos cenários de laboratório, este repositório inclui um script defensivo funcional em [`scripts/analisar_logs_defesa.py`](scripts/analisar_logs_defesa.py), validado localmente contra o log sintético [`scripts/sample_logs/auth_lab_sample.log`](scripts/sample_logs/auth_lab_sample.log).

### Execução

```bash
python scripts/analisar_logs_defesa.py
```

### Saída real obtida na validação local

```text
====================================================================
RELATÓRIO DEFENSIVO DE ANÁLISE DE LOGS (LABORATÓRIO)
====================================================================
Arquivo analisado : scripts/sample_logs/auth_lab_sample.log
Eventos válidos   : 20
--------------------------------------------------------------------

1) Possível Força Bruta (limiar >= 4 falhas no mesmo usuário):
   - [FTP] IP 192.168.56.101 -> usuário 'admin': 6 falhas consecutivas/acumuladas.
   - [HTTP_DVWA] IP 192.168.56.101 -> usuário 'admin': 5 falhas consecutivas/acumuladas.

2) Possível Password Spraying (limiar >= 4 usuários distintos):
   - [SMB] IP 192.168.56.101 -> 5 usuários distintos (admin, backup, guest, test, user), 5 falhas.

3) Indicadores de Comprometimento Pós-Falha:
   - [FTP] ALERTA CRÍTICO: IP 192.168.56.101 obteve SUCCESS para 'admin' após 6 falhas.

4) Recomendações Imediatas:
   - Aplicar rate limiting / Fail2Ban nos serviços expostos.
   - Desabilitar protocolos legados (FTP em texto claro, SMBv1).
   - Exigir senhas fortes e autenticação multifator (MFA).
   - Redefinir credenciais de contas com indicador de comprometimento.
====================================================================
```

O log sintético também inclui tráfego normal de outro host (`192.168.56.105`) com uma falha isolada seguida de sucesso, comprovando que o analisador evita falsos positivos simples.

---

## Mitigações e Hardening

Um resumo rápido das medidas por serviço (veja os detalhes completos em [`docs/mitigacoes.md`](docs/mitigacoes.md)):

| Serviço | Risco Principal | Mitigação Recomendada | Arquivo de Referência |
| --- | --- | --- | --- |
| **FTP (21)** | Texto claro, sem bloqueio | Migrar para SFTP/FTPS, desabilitar anônimo, aplicar Fail2Ban | [`configs/vsftpd_hardened.conf`](configs/vsftpd_hardened.conf) |
| **HTTP / DVWA (80)** | Automação sem rate limit/CSRF | Rate limiting, token anti-CSRF, MFA, mensagens genéricas, Argon2id/bcrypt | [`docs/mitigacoes.md`](docs/mitigacoes.md) |
| **SMB (139/445)** | Enumeração anônima, SMBv1, spraying | Desabilitar SMBv1, `restrict anonymous = 2`, assinatura obrigatória, SIEM | [`configs/smb_hardened.conf`](configs/smb_hardened.conf) |
| **Geral** | Senhas fracas / falta de visibilidade | *Passphrases* fortes, MFA, menor privilégio, segmentação e Fail2Ban | [`configs/fail2ban_jail.local`](configs/fail2ban_jail.local) |

---

## Evidências e Próximos Passos

Como este repositório foi preparado com estrutura pronta para publicação, siga o checklist em [`docs/checklist_evidencias.md`](docs/checklist_evidencias.md) ao executar as VMs no seu VirtualBox e salve suas capturas reais na pasta [`images/`](images/).

Para publicar no GitHub e entregar na plataforma DIO, consulte o passo a passo e o texto pronto em [`docs/descricao_entrega_dio.md`](docs/descricao_entrega_dio.md).

---

## Reflexões e Lições Aprendidas

1. **A força de um ataque não vem só da ferramenta, mas da configuração fraca do alvo:** credenciais padrão e ausência de *rate limiting* tornam serviços triviais de auditar e comprometer.
2. **Defesa eficaz combina prevenção + detecção:** apenas bloquear uma conta após N tentativas não resolve *password spraying*; correlacionar falhas por IP e por múltiplos usuários é essencial.
3. **Protocolos legados ampliam o risco:** substituir FTP por SFTP e desabilitar SMBv1 elimina classes inteiras de exposição.
4. **Documentar é parte do trabalho de segurança:** transformar um laboratório em documentação clara, reproduzível e orientada à mitigação demonstra visão completa de *Red Team* + *Blue Team*.

---

## Referências Oficiais

- [Slide do desafio DIO — Criando um Ataque Brute Force de senhas com Medusa e Kali Linux](https://hermes.dio.me/files/assets/2dd3d3ad-b7e5-4325-8d1d-ddd8e7205fea.pdf)
- [Kali Linux — Site Oficial](https://www.kali.org/)
- [DVWA — Damn Vulnerable Web Application](http://www.dvwa.co.uk/)
- [Medusa — Documentação Oficial](http://www.foofus.net/jmk/medusa/medusa.html)
- [Nmap — Manual Oficial](https://nmap.org/book/)
- [GitHub Quick Start (DIO)](https://github.com/digitalinnovationone/github-quickstart)
- [Formação GitHub Certification (GitBook)](https://aline-antunes.gitbook.io/formacao-fundamentos-github)
- [Documentação do GitHub](https://docs.github.com/)
- [Sintaxe básica de escrita e formatação Markdown (GitHub Docs)](https://docs.github.com/pt/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)
