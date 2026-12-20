# Wordlists Educacionais de Laboratório

Este diretório contém listas **pequenas e didáticas** de exemplo para demonstrar o funcionamento de auditorias de credenciais em ambiente isolado (VirtualBox Host-Only com Metasploitable 2 e DVWA).

## Arquivos

| Arquivo | Finalidade |
| --- | --- |
| `users_ftp.txt` | Lista curta de usuários comuns de laboratório para teste em FTP |
| `users_smb.txt` | Lista curta de usuários para simular validação pós-enumeração em SMB |
| `passwords_common.txt` | Exemplos de senhas fracas/padrão comuns em ambientes desprotegidos |
| `passwords_spray.txt` | Lista mínima (3 opções) para ilustrar o conceito de *password spraying* |

## Boas Práticas e Criação de Wordlists Próprias

Em auditorias autorizadas (ou ao estudar no Kali Linux), costuma-se entender como listas são construídas e **por que senhas previsíveis são fáceis de adivinhar**:

- **Dicionários padrão do Kali:** `/usr/share/wordlists/` (ex.: listas compactadas que precisam ser extraídas apenas localmente).
- **Geração controlada por padrão (`crunch`):** útil para entender o impacto do tamanho e da complexidade da senha no espaço de busca.
- **Coleta contextual (`cewl`):** demonstra como palavras públicas de um site podem ser usadas por atacantes, reforçando a importância de não usar nomes de empresa, produto ou ano em senhas.

> **Aviso:** Utilize essas listas exclusivamente em VMs próprias ou ambientes com autorização explícita.
