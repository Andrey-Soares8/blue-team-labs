# Blue Team Labs

![Foco](https://img.shields.io/badge/foco-SOC%20%7C%20DFIR-0a66c2?style=for-the-badge)
![Labs](https://img.shields.io/badge/labs-9-blue?style=for-the-badge)

Writeups de investigação defensiva: análise de PCAP, logs do Windows, Sysmon, Active Directory e regras de detecção. Cada writeup registra o raciocínio completo, incluindo as tentativas erradas e como foram corrigidas, e termina com a frase de detecção e as mitigações.

Todos os labs são de plataformas de treino (CyberDefenders, Hack The Box Sherlocks), em ambiente autorizado.

---

## Home Lab (projeto próprio)

| Lab | Tema | Writeup |
|---|---|---|
| Wazuh + Sysmon: detecção de brute force | SIEM / Blue Team / Sysmon (EventID 4625, 4624, 92213) | [Ver writeup](home-lab/wazuh-bruteforce/README.md) |

## CyberDefenders

| Lab | Dificuldade | Tema | Writeup |
|---|---|---|---|
| Web Investigation | Easy | Network Forensics / SQLi / web shell em PCAP | [Ver writeup](cyberdefenders/web-investigation/README.md) |

## Hack The Box Sherlocks

Os writeups dos Sherlocks ficam no repositório [HackTheBox](https://github.com/Andrey-Soares8/HackTheBox/tree/main/Sherlocks).

| Sherlock | Tema | Writeup |
|---|---|---|
| Baggage | Shellbags / Registry Forensics | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/1.Baggage.md) |
| PCAP_Analysis | Network Forensics / Wireshark | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/2.PCAP_Analysis.md) |
| Remote_Access_Regret | Chrome History / AnyDesk Forensics | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/3.Remote_Access_Regret.md) |
| Shellshock_Attack | Network Forensics / CVE-2014-6271 | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/4.Shellshock_Attack.md) |
| Learn_Sigma | Detection Engineering / Sigma | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/5.Learn_Sigma.md) |
| Noxious | LLMNR Poisoning / NTLMv2 | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/6.Noxious.md) |
| Campfire-1 | Kerberoasting / AD | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/7.Campfire-1.md) |
| Unit42 | Sysmon / Malware DFIR | [Ver writeup](https://github.com/Andrey-Soares8/HackTheBox/blob/main/Sherlocks/8.Unit42.md) |

---

## Estrutura dos writeups

Resumo executivo → Triagem → Análise → Linha do tempo → IOCs → MITRE ATT&CK → Escalação e resposta → Lições aprendidas → Mitigação

## Ferramentas

Wireshark • Sysmon • Event Viewer • Sigma • Registry Explorer • CyberChef

---

GitHub: [@Andrey-Soares8](https://github.com/Andrey-Soares8) · LinkedIn: [andreysoares8](https://www.linkedin.com/in/andreysoares8/)
