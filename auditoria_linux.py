#!/usr/bin/env python3
"""Auditoria defensiva do SEU Linux (somente leitura).

Nao invade, nao altera nada e nao precisa de root: le permissoes,
contas, configuracao do SSH e portas escutando, e devolve um placar
de seguranca de 0 a 100 com o motivo de cada desconto.

Uso:
    python3 auditoria_linux.py           # relatorio do sistema
    python3 auditoria_linux.py --teste   # prova embutida
"""
import os
import platform
import sys


# ---------- parsers puros (testaveis sem tocar no sistema) ----------

def contas_uid_zero(texto_passwd):
    """Nomes com UID 0 (poder de root) a partir do conteudo de /etc/passwd."""
    nomes = []
    for linha in texto_passwd.splitlines():
        partes = linha.strip().split(":")
        if len(partes) >= 3 and partes[2] == "0":
            nomes.append(partes[0])
    return nomes


def opcao_sshd(texto_config, opcao):
    """Valor efetivo de uma opcao do sshd_config (ultima linha ativa vence
    na leitura simples; linhas comentadas sao ignoradas)."""
    valor = None
    for linha in texto_config.splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#"):
            continue
        partes = linha.split(None, 1)
        if len(partes) == 2 and partes[0].lower() == opcao.lower():
            valor = partes[1].strip().lower()
    return valor


def portas_escutando(texto_proc_net):
    """Portas em estado LISTEN (0A) a partir de /proc/net/tcp ou tcp6."""
    portas = set()
    for linha in texto_proc_net.splitlines()[1:]:
        campos = linha.split()
        if len(campos) >= 4 and campos[3] == "0A":
            try:
                portas.add(int(campos[1].rsplit(":", 1)[1], 16))
            except (ValueError, IndexError):
                pass
    return sorted(portas)


def avaliar(auditoria):
    """Placar 0-100 e alertas a partir dos dados coletados."""
    pontos = 100
    alertas = []

    def desconta(n, msg):
        nonlocal pontos
        pontos -= n
        alertas.append(msg)

    if auditoria.get("shadow_modo") not in (None, "600", "640", "000"):
        desconta(25, f"/etc/shadow com permissao {auditoria['shadow_modo']} "
                     "(o seguro e 600 ou 640)")
    extras = [n for n in auditoria.get("uid_zero", []) if n != "root"]
    if extras:
        desconta(30, "conta(s) com poder de root alem do root: "
                     + ", ".join(extras))
    if auditoria.get("permit_root_login") == "yes":
        desconta(20, "SSH aceita login direto como root "
                     "(PermitRootLogin yes)")
    if auditoria.get("password_authentication") == "yes":
        desconta(10, "SSH aceita senha (PasswordAuthentication yes); "
                     "chave e mais seguro")
    if auditoria.get("sudoers_modo") not in (None, "440", "400"):
        desconta(15, f"/etc/sudoers com permissao "
                     f"{auditoria['sudoers_modo']} (o seguro e 440)")
    if auditoria.get("etc_gravavel_todos", 0) > 0:
        desconta(15, f"{auditoria['etc_gravavel_todos']} arquivo(s) em /etc "
                     "gravavel(is) por qualquer usuario")
    return max(pontos, 0), alertas


def faixa(pontos):
    if pontos >= 90:
        return "FORTE"
    if pontos >= 70:
        return "BOM"
    if pontos >= 40:
        return "FRACO"
    return "CRITICO"


# ---------- coleta no sistema (somente leitura) ----------

def _modo(caminho):
    try:
        return oct(os.stat(caminho).st_mode)[-3:]
    except OSError:
        return None


def _ler(caminho):
    try:
        with open(caminho, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def coletar():
    sshd = _ler("/etc/ssh/sshd_config")
    portas = set()
    for proc in ("/proc/net/tcp", "/proc/net/tcp6"):
        portas.update(portas_escutando(_ler(proc)))
    gravavel = 0
    for raiz, _dirs, arquivos in os.walk("/etc"):
        for nome in arquivos:
            caminho = os.path.join(raiz, nome)
            if os.path.islink(caminho):
                continue  # link simbolico sempre parece 777; vale o alvo
            try:
                if os.stat(caminho).st_mode & 0o002:
                    gravavel += 1
            except OSError:
                pass
    return {
        "kernel": platform.release(),
        "sistema": platform.system(),
        "shadow_modo": _modo("/etc/shadow"),
        "sudoers_modo": _modo("/etc/sudoers"),
        "uid_zero": contas_uid_zero(_ler("/etc/passwd")),
        "permit_root_login": opcao_sshd(sshd, "PermitRootLogin"),
        "password_authentication": opcao_sshd(sshd, "PasswordAuthentication"),
        "portas": sorted(portas),
        "etc_gravavel_todos": gravavel,
    }


def relatorio(auditoria):
    pontos, alertas = avaliar(auditoria)
    linhas = [
        "Auditoria de seguranca do seu Linux (somente leitura)",
        f"- Sistema: {auditoria['sistema']} | kernel {auditoria['kernel']}",
        f"- Contas com poder de root: "
        f"{', '.join(auditoria['uid_zero']) or 'nenhuma detectada'}",
        f"- Portas escutando: "
        f"{', '.join(map(str, auditoria['portas'])) or 'nenhuma'}",
        f"- Placar: {pontos}/100 ({faixa(pontos)})",
    ]
    if alertas:
        linhas.append("Alertas:")
        linhas += [f"  ! {a}" for a in alertas]
    else:
        linhas.append("Nenhum alerta nas checagens feitas.")
    return "\n".join(linhas)


def teste():
    passwd = "root:x:0:0:root:/root:/bin/bash\nluciano:x:1000:1000::/home/l:/bin/bash\n"
    passwd_ruim = passwd + "invasor:x:0:0::/root:/bin/bash\n"
    sshd = "#PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication yes\n"
    proc = ("  sl  local_address rem_address   st\n"
            "   0: 0100007F:0016 00000000:0000 0A\n"
            "   1: 0100007F:1F90 00000000:0000 01\n")
    limpo = {"shadow_modo": "640", "sudoers_modo": "440",
             "uid_zero": ["root"], "permit_root_login": "no",
             "password_authentication": "no", "etc_gravavel_todos": 0}
    sujo = dict(limpo, shadow_modo="644", uid_zero=["root", "invasor"],
                permit_root_login="yes")
    checks = [
        ("so root tem UID 0 no passwd limpo",
         contas_uid_zero(passwd) == ["root"]),
        ("conta extra UID 0 detectada",
         contas_uid_zero(passwd_ruim) == ["root", "invasor"]),
        ("comentario do sshd ignorado, valor ativo lido",
         opcao_sshd(sshd, "PermitRootLogin") == "no"),
        ("PasswordAuthentication lido",
         opcao_sshd(sshd, "PasswordAuthentication") == "yes"),
        ("so porta em LISTEN entra (22 sim, 8080 nao)",
         portas_escutando(proc) == [22]),
        ("sistema limpo = 100/100 sem alertas",
         avaliar(limpo) == (100, [])),
        ("shadow aberto + UID0 extra + root no SSH derrubam o placar",
         avaliar(sujo)[0] == 25 and len(avaliar(sujo)[1]) == 3),
        ("faixas do placar",
         (faixa(95), faixa(75), faixa(50), faixa(10))
         == ("FORTE", "BOM", "FRACO", "CRITICO")),
    ]
    for nome, ok in checks:
        print(("ok - " if ok else "FALHOU - ") + nome)
    print(f"OK - {sum(ok for _, ok in checks)}/{len(checks)} "
          "verificacoes aprovadas")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    if "--teste" in sys.argv:
        sys.exit(teste())
    print(relatorio(coletar()))
