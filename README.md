# Blue Team Labs

![Foco](https://img.shields.io/badge/foco-SOC%20%7C%20DFIR-0a66c2?style=for-the-badge)
![Labs](https://img.shields.io/badge/labs-13-blue?style=for-the-badge)

Writeups de investigação defensiva: análise de PCAP, logs do Windows, Sysmon, Active Directory e regras de detecção. Cada writeup registra o raciocínio completo, incluindo as tentativas erradas e como foram corrigidas, e termina com a frase de detecção e as mitigações.

Todos os labs são de plataformas de treino (LetsDefend, CyberDefenders, Hack The Box Sherlocks) ou do meu home lab, sempre em ambiente autorizado.

---

## Home Lab (projeto próprio)

| Lab | Tema | Writeup |
|---|---|---|
| Wazuh_Brute_Force | SIEM / Wazuh + Sysmon / Triagem de alertas | [📄 Ver writeup](Home-Lab/1.Wazuh_Brute_Force.md) |
| Wazuh_Regra_60204 | SIEM / Correlação de falhas de logon | [📄 Ver writeup](Home-Lab/2.Wazuh_Regra_60204.md) |
| Wazuh_Regra_Falhas_e_Sucesso | SIEM / Regra de correlação própria | [📄 Ver writeup](Home-Lab/3.Wazuh_Regra_Falhas_e_Sucesso.md) |

## LetsDefend

| Alerta | Dificuldade | Tema | Writeup |
|---|---|---|---|
| SOC338_Lumma_ClickFix | Medium | Triagem de alerta / Phishing / ClickFix com mshta | [📄 Ver writeup](LetsDefend/1.SOC338_Lumma_ClickFix.md) |

## CyberDefenders

| Lab | Dificuldade | Tema | Writeup |
|---|---|---|---|
| Web_Investigation | Easy | Network Forensics / SQLi / web shell em PCAP | [📄 Ver writeup](CyberDefenders/1.Web_Investigation.md) |

## Hack The Box Sherlocks

| Sherlock | Tema | Writeup |
|---|---|---|
| Baggage | Shellbags / Registry Forensics | [📄 Ver writeup](HTB-Sherlocks/1.Baggage.md) |
| PCAP_Analysis | Network Forensics / Wireshark | [📄 Ver writeup](HTB-Sherlocks/2.PCAP_Analysis.md) |
| Remote_Access_Regret | Chrome History / AnyDesk Forensics | [📄 Ver writeup](HTB-Sherlocks/3.Remote_Access_Regret.md) |
| Shellshock_Attack | Network Forensics / CVE-2014-6271 | [📄 Ver writeup](HTB-Sherlocks/4.Shellshock_Attack.md) |
| Learn_Sigma | Detection Engineering / Sigma | [📄 Ver writeup](HTB-Sherlocks/5.Learn_Sigma.md) |
| Noxious | LLMNR Poisoning / NTLMv2 | [📄 Ver writeup](HTB-Sherlocks/6.Noxious.md) |
| Campfire-1 | Kerberoasting / AD | [📄 Ver writeup](HTB-Sherlocks/7.Campfire-1.md) |
| Unit42 | Sysmon / Malware DFIR | [📄 Ver writeup](HTB-Sherlocks/8.Unit42.md) |

---

## Organização

```
blue-team-labs/
├── Home-Lab/
│   ├── 1.Wazuh_Brute_Force.md
│   ├── 2.Wazuh_Regra_60204.md
│   ├── 3.Wazuh_Regra_Falhas_e_Sucesso.md
│   └── images/
├── LetsDefend/
│   ├── 1.SOC338_Lumma_ClickFix.md
│   └── images/
├── CyberDefenders/
│   ├── 1.Web_Investigation.md
│   └── images/
└── HTB-Sherlocks/
    ├── 1.Baggage.md
    ├── 2.PCAP_Analysis.md
    ├── 3.Remote_Access_Regret.md
    ├── 4.Shellshock_Attack.md
    ├── 5.Learn_Sigma.md
    ├── 6.Noxious.md
    ├── 7.Campfire-1.md
    ├── 8.Unit42.md
    └── images/
```

## Estrutura dos writeups

Sinopse → Como o ataque funciona → Investigação pergunta a pergunta → Respostas → IOCs e MITRE ATT&CK → Remediação → Lições aprendidas → Pergunta pra fixar

## Ferramentas

Wazuh • Wireshark • Sysmon • Event Viewer • Sigma • Registry Explorer • CyberChef • VirusTotal

---

GitHub: [@Andrey-Soares8](https://github.com/Andrey-Soares8) · LinkedIn: [andreysoares8](https://www.linkedin.com/in/andreysoares8/)
