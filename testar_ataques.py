#!/usr/bin/env python3
"""Bateria de ataques SIMULADOS contra a auditoria (defensivo):
cenarios de invasao sao montados em memoria e a auditoria tem que detectar."""
import sys
sys.path.insert(0,'.')
from auditoria_linux import avaliar, contas_uid_zero, opcao_sshd, portas_escutando
def cenario(**kw):
    base=dict(shadow_modo="640",uid_zero=["root"],permit_root_login="no",
              password_authentication="no",sudoers_modo="440",etc_gravavel_todos=0)
    base.update(kw); return avaliar(base)
ataques=[
 ("shadow aberto pro mundo", cenario(shadow_modo="666")[0]<100),
 ("conta root escondida", cenario(uid_zero=["root","hacker"])[0]<=70),
 ("SSH root direto", cenario(permit_root_login="yes")[0]<100),
 ("SSH so senha", cenario(password_authentication="yes")[0]<100),
 ("sudoers gravavel", cenario(sudoers_modo="666")[0]<100),
 ("etc gravavel por todos", cenario(etc_gravavel_todos=3)[0]<100),
 ("ataque total combinado", cenario(shadow_modo="777",uid_zero=["root","x","y"],
   permit_root_login="yes",password_authentication="yes",sudoers_modo="777")[0]<=20),
 ("sistema limpo nao alarma", cenario()[0]==100),
]
for n,ok in ataques: print(("BLOQUEADO/DETECTADO - " if ok else "FALHOU - ")+n)
print(f"OK - {sum(o for _,o in ataques)}/{len(ataques)} ataques detectados")
sys.exit(0 if all(o for _,o in ataques) else 1)
