# Contribuição no Linux 🐧

Dois programas em Python para contribuir com o Linux do jeito certo:
pela porta da frente, com segurança.

## 1. Relatório para contribuir — `contribuicao_linux.py`

Relata seu sistema (sistema, kernel, máquina, Python) e prepara um
texto pronto para abrir issue/contribuição em projetos open source
(kernel, distros, programas).

```bash
python3 contribuicao_linux.py
python3 contribuicao_linux.py --teste   # prova 3/3
```

## 2. Auditoria de segurança do seu Linux — `auditoria_linux.py`

Segurança forte na raiz do sistema, de forma **defensiva e somente
leitura**: não invade, não altera nada e não precisa de root. Checa:

- permissões críticas (`/etc/shadow`, `/etc/sudoers`)
- contas com poder de root (UID 0) além do próprio root
- SSH: login direto como root e login por senha
- portas escutando no sistema
- arquivos em `/etc` graváveis por qualquer usuário

Devolve um **placar de 0 a 100** (FORTE / BOM / FRACO / CRÍTICO) com
o motivo de cada desconto.

```bash
python3 auditoria_linux.py
python3 auditoria_linux.py --teste      # prova 8/8
```

## 🎓 Aberto para estudantes e universidades

Use em aula, trabalhos e pesquisas — licença MIT, só manter o crédito.
Issues e pull requests são bem-vindos.
