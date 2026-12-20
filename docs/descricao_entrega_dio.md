# Guia de Entrega na Plataforma DIO e Publicação no GitHub

## 1. Texto pronto para o campo "Descrição" da entrega na DIO

> Neste projeto prático, documentei um laboratório controlado em ambiente isolado (VirtualBox em rede Host-Only) envolvendo Kali Linux, Metasploitable 2 e DVWA para estudar ataques de força bruta e *password spraying* nos serviços FTP, formulário Web (HTTP/DVWA) e SMB, utilizando Medusa e Nmap como referências técnicas. Além da documentação passo a passo e wordlists educacionais, incluí exemplos de *hardening* (vsftpd, Fail2Ban e Samba), um guia aprofundado de defesa em profundidade e um script Python defensivo (`scripts/analisar_logs_defesa.py`) testado localmente para detectar padrões de força bruta, *password spraying* e comprometimento pós-falha em logs de autenticação.

## 2. Comandos Git para publicar no seu GitHub

1. Crie um repositório público vazio no GitHub (ex.: `dio-brute-force-medusa-kali`).
2. Na pasta deste projeto, execute:

```bash
git init
git add .
git commit -m "docs: estrutura inicial do projeto de força bruta e defesas com Kali e Medusa"
git branch -M main
git remote add origin https://github.com/SEU-USUARIO/dio-brute-force-medusa-kali.git
git push -u origin main
```
