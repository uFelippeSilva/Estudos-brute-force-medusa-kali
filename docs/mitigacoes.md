# Guia de Mitigações e Defesa em Profundidade

Este documento detalha as medidas de prevenção e endurecimento (*hardening*) recomendadas para cada serviço estudado no laboratório (FTP, Aplicação Web / DVWA e SMB), além de controles transversais.

## 1. Serviço FTP (Porta 21)

**Principais riscos identificados:**
- Credenciais trafegadas em **texto claro**, vulneráveis à interceptação (*sniffing*).
- Ausência de bloqueio temporário (*rate limiting*), viabilizando tentativas automatizadas.
- Possibilidade de login anônimo ou contas padrão ativas.

**Medidas recomendadas:**
- **Substituir FTP por SFTP (SSH File Transfer Protocol) ou FTPS (FTP sobre TLS)** sempre que possível.
- Desabilitar acesso anônimo (`anonymous_enable=NO`).
- Aplicar *chroot* para isolar usuários nos próprios diretórios.
- Limitar conexões por IP e habilitar logs detalhados (veja exemplo em [`configs/vsftpd_hardened.conf`](../configs/vsftpd_hardened.conf)).
- Integrar os logs ao **Fail2Ban** (veja [`configs/fail2ban_jail.local`](../configs/fail2ban_jail.local)) para bloquear IPs após falhas repetidas.

## 2. Aplicações Web / Formulários de Login (DVWA)

**Principais riscos identificados:**
- Falta de *rate limiting* e atraso progressivo (*backoff*) após erros de autenticação.
- Ausência de tokens anti-CSRF em níveis baixos de segurança.
- Mensagens de erro verbosas que permitem enumeração de usuários (ex.: distinguir "usuário inexistente" de "senha incorreta").
- Falta de autenticação multifator (MFA).

**Medidas recomendadas:**
- Implementar **limitação de taxa por IP e por conta** (ex.: WAF, reverse proxy ou middleware da aplicação).
- Exigir **tokens anti-CSRF** validados no servidor em formulários críticos (como demonstrado no nível *High* do DVWA).
- Padronizar mensagens de falha: *"Credenciais inválidas"*.
- Adotar **MFA** (TOTP, FIDO2/WebAuthn) e CAPTCHA adaptativo após múltiplas falhas.
- Armazenar senhas com algoritmos modernos de *hashing* lento e *salt* único (Argon2id, bcrypt ou scrypt).
- Configurar cookies de sessão com `HttpOnly`, `Secure` e `SameSite`.

## 3. Serviço SMB / Samba (Portas 139 e 445)

**Principais riscos identificados:**
- Sessões nulas (*null sessions*) e listagem anônima permitindo enumeração de usuários e compartilhamentos.
- Suporte a protocolos legados (**SMBv1** / **NTLMv1**), vulneráveis a ataques de relay e exploração conhecida.
- Vulnerabilidade ao **password spraying** (uma mesma senha fraca testada em vários usuários para evitar bloqueio de conta).

**Medidas recomendadas:**
- Desabilitar **SMBv1** e exigir **SMB2/SMB3** com criptografia e assinatura obrigatória (`server signing = mandatory`).
- Restringir acesso anônimo (`restrict anonymous = 2`, `map to guest = Never`).
- Restringir portas 139/445 à rede interna autorizada via firewall (nunca expor diretamente à Internet).
- Monitorar eventos de falha de autenticação distribuídos por múltiplos usuários no mesmo IP (ex.: uso de SIEM e regras de correlação — veja [`scripts/analisar_logs_defesa.py`](../scripts/analisar_logs_defesa.py)).
- Veja configuração de referência em [`configs/smb_hardened.conf`](../configs/smb_hardened.conf).

## 4. Controles Gerais (Defesa em Profundidade)

| Controle | Objetivo |
| --- | --- |
| Política de senhas / *passphrases* | Aumentar a entropia e eliminar senhas padrão e previsíveis |
| MFA (Multifator) | Impedir acesso mesmo se a senha for comprometida |
| Menor privilégio | Reduzir o impacto caso uma conta seja acessada indevidamente |
| Segmentação de rede | Limitar movimentação lateral e exposição de serviços internos |
| Monitoramento e SIEM | Detectar rajadas de falhas e *password spraying* em tempo quase real |
| Inventário e gestão de patches | Remover serviços desnecessários e corrigir falhas conhecidas |
