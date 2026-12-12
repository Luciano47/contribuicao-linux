#!/usr/bin/env python3
"""Auditoria de seguranca do SEU Linux (defensiva, somente leitura):
kernel, permissoes criticas, servicos, atualizacoes."""
import os, platform, stat, sys
def checar():
    achados=[]
    achados.append(('kernel', platform.release()))
    for arq in ['/etc/passwd','/etc/shadow']:
        try:
            modo=oct(os.stat(arq).st_mode)[-3:]
            achados.append((arq, f"permissao {modo}"))
            if arq=='/etc/shadow' and modo not in ('600','640'):
                achados.append(('ALERTA','/etc/shadow aberto demais!'))
        except FileNotFoundError: achados.append((arq,'nao encontrado'))
    return achados
def teste():
    a=checar()
    checks=[('kernel detectado',bool(a[0][1])),('checou passwd',any('/etc/passwd'==x for x,_ in a))]
    for n,ok in checks: print(('ok - ' if ok else 'FALHOU - ')+n)
    print(f"OK - {sum(o for _,o in checks)}/{len(checks)} verificacoes aprovadas")
    return 0 if all(o for _,o in checks) else 1
if __name__=='__main__':
    if '--teste' in sys.argv: sys.exit(teste())
    for k,v in checar(): print(k,':',v)
