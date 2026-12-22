# Writeup: Home Lab SOC com Wazuh + Sysmon (detecção de brute force)

22/12/2026 · Andrey

## Resumo executivo

| Campo | Valor |
| --- | --- |
| Severidade | **Média** na Fase 1 (ataque resistiu), **Alta** na Fase 2 (conta comprometida) |
| Ativo monitorado | `Win11-Lab` (`192.168.56.101`), endpoint Windows 11 com agente Wazuh e Sysmon |
| SIEM | Servidor Wazuh 4.14.11 (`192.168.56.102`) |
| Origem do ataque | `127.0.0.1` (Fase 1, local) e `192.168.56.103` (Fase 2, VM Kali) |
| Impacto | Fase 1: nenhuma conta comprometida. Fase 2: logon de rede bem-sucedido na conta `teste` |

Montei um mini-SOC em casa para praticar o ciclo completo de um analista L1: do log gerado no endpoint até o alerta no SIEM e a conclusão da triagem. Gerei brute force de forma controlada de duas maneiras, local e de rede, e investiguei os alertas no Wazuh. Na Fase 1 o ataque falhou (só eventos 4625, nenhum 4624). Na Fase 2 o brute force de rede quebrou a senha e gerou um logon bem-sucedido (4624 + regra 92652). No fim, ainda triei 12 alertas de severidade máxima (regra 92213) e confirmei pelos campos do Sysmon que eram falso positivo.

## Objetivo

Provar, de ponta a ponta, que o lab detecta e deixa investigar um ataque, sem depender de um ataque real. O foco não é atacar, e sim mostrar o caminho da detecção:

```
Atividade suspeita -> Windows registra (Sysmon) -> agente Wazuh envia -> regra dispara -> alerta no painel -> investigação
```

Perguntas que o lab tinha que responder:

1. O brute force aparece no SIEM?
2. Dá para dizer quem, de onde, como e por quê a partir do alerta?
3. A conta foi comprometida?
4. Diante de milhares de alertas, qual é crítico de verdade?

## Contexto do lab e topologia

Três VMs numa rede host-only isolada (`192.168.56.0/24`), sem saída para a internet.

| Componente | Papel | Detalhe |
| --- | --- | --- |
| Servidor Wazuh | SIEM / central de alertas | v4.14.11 (OVA), `192.168.56.102` |
| VM Windows 11 | Endpoint monitorado (vítima) | `Win11-Lab`, `192.168.56.101` |
| Sysmon | Telemetria no Windows | config SwiftOnSecurity |
| Agente Wazuh | Coletor no endpoint | envia logs ao servidor |
| Kali Linux | Máquina do atacante | `192.168.56.103`, ligada só na hora do ataque |

Host: Ryzen 5 4600G, 16 GB RAM, Windows 10 Pro. Hypervisor: VirtualBox 7.2.8. Com 16 GB, rodar as 3 VMs juntas é apertado, então liguei o Kali só na Fase 2.

Figura 1: as 3 VMs do lab em execução no VirtualBox.

![As 3 VMs do lab no VirtualBox](images/fig01-topologia.jpg)

Antes de qualquer ataque, confirmei que a coleta funciona ponta a ponta: o agente `Win11-Lab` aparece como **Active** no painel. Validar a coleta primeiro evita confundir "o ataque não funcionou" com "o SIEM não coletou".

Figura 2: agente ativo no painel do Wazuh.

![Agente Win11-Lab Active](images/fig02-agente-active.png)

## Como o ataque funciona

Brute force de autenticação (MITRE **T1110**) é tentar logar várias vezes até acertar a senha. No Windows, cada tentativa falha gera o evento de segurança **4625 (Logon Failure)**, e um login que dá certo gera o **4624 (Logon Success)**. A pergunta que fecha qualquer caso de brute force é sempre a mesma: **depois da rajada de 4625, apareceu um 4624 da mesma conta e origem?** Se não, o ataque resistiu. Se sim, a conta caiu.

## Metodologia

Investiguei os alertas no **Threat Hunting** do Wazuh. Filtros que usei:

| Filtro | Para quê |
| --- | --- |
| `data.win.system.eventID:4625` | Falhas de login |
| `data.win.system.eventID:4624` | Logins bem-sucedidos |
| `data.win.eventdata.ipAddress:192.168.56.103` | Isolar a atividade pela origem (o atacante) |
| `rule.level >= 15` | Só os alertas de severidade máxima |
| `rule.id:92213` | A regra crítica que disparou em volume |

Campos do evento que dão o veredito: `targetUserName` (alvo), `ipAddress` (origem), `logonType` (como), `subStatus` (por que falhou), `image` e `targetFilename` (quem gravou o quê).

## Investigação da Fase 1: brute force local

Gerei 6 tentativas de logon com senha errada contra a conta inexistente `hacker`, pelo PowerShell da própria VM:

```powershell
1..6 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:hacker senhaerrada$_ }
```

### Q1: o brute force apareceu no SIEM?

**Resposta:** sim, 6 eventos 4625 (regra 60122, nível 5).

Com `data.win.system.eventID:4625` o Wazuh mostrou as 6 tentativas, todas classificadas como `Logon Failure - Unknown user or bad password`.

Figura 3: os 6 eventos 4625 no painel.

![Eventos 4625 locais](images/fig03-4625-local.png)

### Q2: quem, de onde, como e por quê?

Expandi um evento 4625 e li os campos:

| Campo | Valor | Leitura |
| --- | --- | --- |
| `targetUserName` | `hacker` | Quem foi o alvo |
| `ipAddress` | `127.0.0.1` | De onde veio (local) |
| `logonType` | `3` | Como: logon de rede |
| `subStatus` | `0xc0000064` | Por quê: a conta não existe |

Figura 4: evento 4625 expandido.

![Evento 4625 expandido](images/fig04-4625-expandido.jpg)

### Q3: a conta foi comprometida?

**Resposta:** não.

Busquei por `data.win.system.eventID:4624` (logon com sucesso) da mesma conta e origem após as falhas. Nenhum resultado, então o brute force não teve sucesso.

Figura 5: busca por 4624, sem resultados.

![Busca 4624 sem resultados](images/fig05-4624-sem-resultado.jpg)

> **Conclusão da Fase 1:** 6 tentativas de brute force contra `hacker`, todas falhas, sem comprometimento. Severidade baixa, ruído ou recon. Ticket encerrado sem ação de resposta.

## Investigação da Fase 2: brute force de rede (do Kali)

Diferente da Fase 1, aqui o ataque veio de outra máquina (`192.168.56.103`, o Kali), com autenticação de rede sobre SMB. Isso torna o cenário realista: o atacante é remoto.

### Lado do atacante

Liberei o SMB no firewall da vítima e criei a conta de teste `teste`. Do Kali, enumerei e ataquei:

```bash
nmap -sV -p 445,3389 192.168.56.101          # 445/tcp open (SMB)
nxc smb 192.168.56.101 -u teste -p /tmp/wl.txt   # wordlist com a senha correta incluída
```

Figura 6: nmap confirmando a porta 445 (SMB) aberta.

![nmap porta 445 aberta](images/fig06-kali-nmap.png)

A primeira tentativa foi com `hydra`, que falhou com `invalid reply from target`, porque o módulo SMB dele fala **SMBv1**, desativado por padrão no Windows 11 (o que, em si, é uma mitigação). Troquei pelo **NetExec (`nxc`)**, que fala SMBv2/3, e ele quebrou a senha:

```
SMB  192.168.56.101  445  ANDRIYEEE  [+] andriyeee\teste:Senha123!
```

Figura 7: hydra falhando no SMBv1 e a troca para o NetExec.

![hydra falha, nxc quebra](images/fig07-hydra-nxc.png)

### Q4: as falhas de rede chegaram ao SIEM?

**Resposta:** sim, 5 eventos 4625 (regra 60122), agora com o IP do atacante remoto.

Figura 8: falhas 4625 vindas de `192.168.56.103`.

![Falhas 4625 do Kali](images/fig08-4625-kali.jpg)

### Q5: houve logon bem-sucedido?

**Resposta:** sim. As falhas terminaram em um 4624, e o Wazuh disparou a regra **92652 "Successful Remote Logon Detected"** (nível 6).

Figura 9: o logon remoto bem-sucedido detectado.

![Logon remoto bem-sucedido](images/fig09-4624-92652.jpg)

### Q6: é pass-the-hash?

**Resposta:** não, é brute force de senha bem-sucedido.

A regra 92652 marca logons NTLM, que em outros contextos podem indicar pass-the-hash (autenticar com o hash, sem conhecer a senha). Não é o caso aqui: o `nxc` adivinhou a senha em texto claro (`Senha123!` estava na wordlist). No detalhe do evento, `authenticationPackageName: NTLM`, `ipAddress: 192.168.56.103`, conta `teste`. Confundir os dois numa entrevista seria um erro.

Figura 10: detalhe do 4624, com a origem e o pacote NTLM.

![Detalhe do 4624](images/fig10-4624-detalhe.jpg)

> **Conclusão da Fase 2:** brute force de rede contra `teste`, de `192.168.56.103`, com comprometimento confirmado (4625 seguidos de 4624 da mesma conta e origem). Incidente real: escalar para resposta, isolar o host, resetar a credencial e investigar ações pós-logon.

## Investigação da Fase 3: triagem dos alertas críticos (regra 92213)

O exercício mais parecido com o dia a dia de um SOC L1: diante de 2.368 alertas, qual é crítico de verdade?

| Etapa | Valor |
| --- | --- |
| Total sem filtro (7 dias) | 2.368 |
| Após `rule.level >= 15`, em 21/12 às 17h43 | 9 |
| `rule.id:92213`, em 22/12 às 15h31 | 12 (os 9 e mais 3 que chegaram depois) |

Os 12 eram da regra **92213** ("Executable file dropped in folder commonly used by malware", MITRE **T1105**), no host `Win11-Lab`. Essa regra usa o **Sysmon Event ID 11 (FileCreate)** e dispara quando um executável ou script é criado em `AppData\Local\Temp`. O alerta só diz que algo foi gravado. O veredito vem de olhar **quem gravou** (`image`) e **o quê** (`targetFilename`).

Na primeira vez fechei isso como falso positivo sem mostrar prova, culpando "instaladores e atualizadores". Na segunda, abri 2 eventos, vi `powershell.exe` nos dois e achei que todos eram iguais. Só ao extrair `image` e `targetFilename` dos **12** apareceu uma segunda origem. Todos os arquivos foram gravados em `C:\Users\soare\AppData\Local\Temp\` (horário UTC = Brasília +3h):

| # | utcTime | `image` | `targetFilename` | Veredito |
| --- | --- | --- | --- | --- |
| 1 | 12-22 16:28 | `powershell.exe` | `__PSScriptPolicyTest_ljfmx2d1.a3w.ps1` | Falso positivo: teste de política |
| 2 | 12-22 16:25 | `powershell.exe` | `__PSScriptPolicyTest_mwc4vhqd.wv1.ps1` | Falso positivo: teste de política |
| 3 | 12-21 21:30 | `powershell.exe` | `__PSScriptPolicyTest_pu24hj0d.ofi.ps1` | Falso positivo: teste de política |
| 4 | 12-17 23:24 | `powershell.exe` | `__PSScriptPolicyTest_3nzocmqb.11k.ps1` | Falso positivo: teste de política |
| 5 | 12-17 22:51 | `powershell.exe` | `__PSScriptPolicyTest_oxpemhaf.0nx.ps1` | Falso positivo: teste de política |
| 6 | 12-17 22:51 | `powershell.exe` | `__PSScriptPolicyTest_3s2nayis.p3u.ps1` | Falso positivo: teste de política |
| 7 | 12-17 21:57 | `msedge.exe` | `msedge_..._Unpacker\Microsoft.CognitiveServices.Speech.core.dll` | Provável FP: componente do Edge |
| 8 | 12-17 20:58 | `msedge.exe` | `msedge_..._Unpacker\well_known_domains.dll` | Provável FP: componente do Edge |
| 9 | 12-17 20:51 | `msedge.exe` | `msedge_..._Unpacker\domain_actions.dll` | Provável FP: componente do Edge |
| 10 | 12-17 20:33 | `powershell.exe` | `__PSScriptPolicyTest_jvasstgv.2bt.ps1` | Falso positivo: teste de política |
| 11 | 12-17 19:45 | `powershell.exe` | `__PSScriptPolicyTest_r2r05slt.2sp.ps1` | Falso positivo: teste de política |
| 12 | 12-16 21:21 | `powershell.exe` | `__PSScriptPolicyTest_ys1zzync.eqs.ps1` | Falso positivo: teste de política |

Figura 11: as 12 linhas da regra 92213 no Threat Hunting.

![As 12 linhas da 92213](images/fig11-92213-12.jpg)

Figura 12: um evento aberto, com os campos do Sysmon.

![Detalhe de um evento 92213](images/fig12-92213-detalhe.jpg)

As duas origens:

- **9 do `powershell.exe`:** o PowerShell cria o arquivo `__PSScriptPolicyTest_<aleatório>.ps1` para testar a política de execução de scripts. Combina com o uso que fiz do PowerShell no lab (o loop de brute force, `net user`, `New-NetFirewallRule`).
- **3 do `msedge.exe`:** DLLs gravadas numa pasta `msedge_..._Unpacker`, compatível com o Edge descompactando componentes próprios. Isso é hipótese pelo nome da pasta e dos arquivos. **A assinatura das DLLs não foi verificada.**

> **Conclusão da Fase 3:** 9 eventos são falso positivo (teste de política do PowerShell) e 3 são provável falso positivo (componentes do Edge), pendentes da checagem de assinatura. Nenhum indício de ataque, nenhuma ação de resposta.

## O que faltou: o alerta de correlação (60204)

Um ponto honesto do lab. Quem detectou o brute force foi a regra **60122**, que dispara **uma vez por falha** (nível 5). O alerta que um SOC espera para brute force é o de **correlação**, a regra **60204 "Multiple Windows Logon Failures"** (nível 10), que só dispara com **8 falhas do mesmo IP em 240 segundos**. Como gerei 6 (Fase 1) e 5 (Fase 2), fiquei abaixo do limite e a 60204 não disparou.

Próximo passo do lab: repetir o ataque com 10 ou mais falhas para ver a 60204 disparar, e escrever uma regra local que alerte no padrão "N falhas seguidas de um sucesso da mesma origem", que é o que diferencia um brute force que resistiu de um que comprometeu.

## Resultado e linha do tempo

```mermaid
flowchart LR
    A["Fase 1: brute force local<br/>6x 4625 contra hacker<br/>sem 4624 = resistiu"] --> B["Fase 2: brute force de rede<br/>Kali 192.168.56.103<br/>nmap + nxc quebra Senha123!"]
    B --> C["5x 4625 + 4624<br/>regra 92652 logon NTLM<br/>conta teste comprometida"]
    C --> D["Triagem 92213<br/>2.368 -> 9 -> 12 criticos<br/>falso positivo por image/targetFilename"]
```

## Indicadores e MITRE ATT&CK

| Tática | Técnica | Evidência no lab |
| --- | --- | --- |
| Credential Access | T1110 Brute Force | Rajadas de 4625 (regra 60122), local e de rede |
| Lateral Movement / Initial Access | T1021.002 SMB/Windows Admin Shares | Logon de rede sobre SMB, 4624 + regra 92652 |
| (falso positivo) | T1105 Ingress Tool Transfer | Regra 92213 disparada por PowerShell e Edge, não por atacante |

## Escalação para o N2

Ticket que eu abriria na Fase 2:

> **Severidade alta.** Logon de rede bem-sucedido na conta `teste` do host `Win11-Lab` (`192.168.56.101`), originado de `192.168.56.103`, precedido de 5 falhas (4625) da mesma origem. Padrão de brute force com comprometimento (4625 seguidos de 4624, regra 92652). **Não confirmado:** ações pós-logon. Recomendo isolar o host, resetar a credencial `teste` e revisar o que foi acessado após o logon.

## Lições aprendidas

| Erro | Correção |
| --- | --- |
| Fechei os 92213 como falso positivo sem prova | O veredito vem de `image` e `targetFilename`, não da severidade |
| Olhei 2 eventos e assumi que os 12 eram iguais | Extrair os 12 revelou 3 do Edge além dos 9 do PowerShell |
| Achei que a diferença 9 vs 12 era a janela (7 vs 30 dias) | Eram os mesmos 9, com 3 chegando depois da primeira contagem |
| Escrevi que a 92213 cobre Downloads e AppData | A regra cobre só `AppData\Local\Temp` |
| Esperava a 60122 como alerta de brute force | A 60122 é por evento; o alerta de brute force é a correlação 60204 |

Conceitos que fixei:

- **Log não é alerta, e alerta não é invasão.** A maioria é falso positivo. Triagem é o trabalho.
- **A pergunta que fecha o brute force:** houve 4624 após os 4625 da mesma origem?
- **A origem muda a história:** `127.0.0.1` (local) e `192.168.56.103` (remoto) contam coisas diferentes no mesmo evento 4625.
- **O campo dá o veredito:** severidade chama atenção, `image` e `targetFilename` decidem.
- **Olhe o conjunto, não a amostra.**

Frase de detecção, estilo entrevista de SOC:

> Detectei o brute force pela rajada de eventos 4625 da mesma origem. Na Fase 1 não houve 4624, então o ataque resistiu. Na Fase 2 apareceu um 4624 com a regra 92652, logon NTLM de rede, então a conta `teste` foi comprometida e o caso virou incidente.

## Mitigação

| Risco | Mitigação | Detecção |
| --- | --- | --- |
| Brute force de senha | Política de bloqueio de conta após N tentativas; senhas fortes; MFA | Regra de correlação para N falhas seguidas da mesma origem (60204) |
| Logon de rede via SMB | Não expor SMB/RDP sem necessidade; manter SMBv1 desativado | Alerta para 4624 NTLM de rede após falhas (92652) |
| Credencial fraca | Senha longa e aleatória, fora de wordlists como a rockyou | Alerta para sucesso logo após rajada de falhas |

## Notas finais

- **UTC x local:** o Sysmon grava em UTC, que está 3h à frente de Brasília (um evento `16:28` UTC é `13:28` em Brasília). Conferir o fuso antes de montar a linha do tempo.
- **Janela do painel:** os cartões contam só as últimas 24h por padrão e a janela anda com o relógio. Conferir o período antes de concluir.
- **Snapshot antes de atacar** permite voltar ao estado limpo, mas restaurar apaga os alertas gerados depois.

Pendências para a próxima rodada:

- Fazer a regra 60204 disparar com 10 ou mais falhas e escrever uma regra local para "falhas seguidas de sucesso".
- Verificar a assinatura das 3 DLLs do Edge com `Get-AuthenticodeSignature` para fechar os 3 alertas restantes da 92213.

Lab de estudo em ambiente isolado e autorizado (máquinas próprias). Nenhuma atividade fora da rede host-only.
