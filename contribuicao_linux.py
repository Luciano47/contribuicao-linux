#!/usr/bin/env python3
"""Ajuda a contribuir no Linux: relata o sistema e prepara um relatorio
para abrir issue em projetos open source (kernel, distros, programas)."""
import platform, sys
def relatorio():
    return {"sistema": platform.system(), "versao": platform.release(),
            "maquina": platform.machine(), "python": platform.python_version()}
def texto_issue(titulo, descricao):
    r=relatorio()
    return (f"# {titulo}\n\n{descricao}\n\n## Ambiente\n"
            f"- Sistema: {r['sistema']} {r['versao']}\n- Maquina: {r['maquina']}\n- Python: {r['python']}\n")
def teste():
    r=relatorio(); t=texto_issue("Titulo","Descricao")
    checks=[('relatorio completo',all(r.values())),('issue tem ambiente','Ambiente' in t),
            ('issue tem titulo','# Titulo' in t)]
    for n,ok in checks: print(('ok - ' if ok else 'FALHOU - ')+n)
    print(f"OK - {sum(o for _,o in checks)}/{len(checks)} verificacoes aprovadas")
    return 0 if all(o for _,o in checks) else 1
if __name__=='__main__':
    if '--teste' in sys.argv: sys.exit(teste())
    print(texto_issue("Exemplo de contribuicao","Descreva o problema ou a melhoria aqui."))
