# Cyberportofolio

Je m'appelle Thomas Floret et je cherche un premier poste d'analyste SOC à Lyon, après une reconversion. Ce dépôt réunit mes travaux pratiques : des scénarios d'incident joués dans mon homelab, des analyses de captures réseau et de malware, un playbook de réponse à incident et une étude de risque EBIOS RM.

À lire en premier : [la série Incident Windows](incidents/2026-12-07-chaine-intrusion-windows/), en trois parties : l'intrusion, l'ouverture du coffre de mots de passe, puis l'enquête à partir d'une alerte Wazuh.

## Scénarios d'incident en lab

| Date | Analyse | Outils | Thèmes |
| --- | --- | --- | --- |
| 2026-12-07 | [Incident Windows partie 1 : la chaîne d'intrusion complète, de l'hameçonnage à la persistance](incidents/2026-12-07-chaine-intrusion-windows/) | Kali, PowerShell, Sysmon, Wazuh, Defender | évasion Defender, AMSI, vol d'identifiants, persistance, MITRE ATT&CK |
| 2026-12-08 | [Incident Windows partie 2 : App-Bound Encryption de Brave, injection mémoire et coffre ouvert](incidents/2026-12-08-abe-brave-injection/) | Kali, PowerShell, Sysmon, Brave | injection mémoire, COM, Sysmon ID 10/8/7, App-Bound Encryption |
| 2026-12-11 | [Incident Windows partie 3 : création d'un compte admin et collecte des preuves](incidents/2026-12-11-creation-compte-admin-windows/) | Kali, FreeRDP, Sysmon, Wazuh | RDP, comptes valides, jetons UAC, LogonId, Event ID 4624, MITRE ATT&CK |
| 2026-11-29 | [Incident Linux : compromission SSH d'un poste de travail, de l'alerte à l'éradication](incidents/2026-11-26-compromission-ssh-linux/) | Kali, Wazuh, auditd, OPNsense | brute force SSH, sudo, persistance, confinement, RGPD |

## Analyse de captures et de malware

| Date | Analyse | Outils | Thèmes |
| --- | --- | --- | --- |
| 2026-10-11 | [FormBook / Xloader : identification d'un poste infecté](incidents/2026-08-09-formbook-xloader/) | Wireshark, CyberChef | pcap, Active Directory, C2 HTTP, domaines leurres |
| 2026-10-12 | [Kongtuke / ClickFix : analyse d'un poste infecté](malware/2026-09-11-kongtuke-clickfix/) | Terminal Linux, VirusTotal | ClickFix, persistance registre, DLL malveillante |
| 2026-11-03 | [Kongtuke / ClickFix : analyse dynamique en lab isolé](malware/2026-09-11-kongtuke-dynamique/) | FLARE-VM, REMnux, INetSim, Process Monitor | détonation, C2, proxy, Defender |

## Réponse à incident et GRC

| Date | Pièce | Méthode | Thèmes |
| --- | --- | --- | --- |
| 2026-10-13 | [Kongtuke / ClickFix : réponse à une infection (Playbook)](playbooks/clickfix/) | Fiches IRM | s'appuie sur l'analyse de Kongtuke |
| 2026-11-06 | [EBIOS RM : étude de risque d'une PME e-commerce (fictive)](grc/ebios-rm-ecommerce/) | EBIOS Risk Manager (ANSSI) | gravité, scénario ClickFix, MFA, risque résiduel |

## Homelab

| Date | Pièce | Outils | Thèmes |
| --- | --- | --- | --- |
| 2026-10-23 | [Homelab SOC : segmentation, détection et durcissement Samba](homelab/) | OPNsense, Suricata, Zeek, Proxmox, Kali, Metasploit | VLAN, IDS, CVE-2007-2447, moindre privilège |
| 2026-11-19 | [Homelab SOC : détecter un brute force NTLM avec Wazuh](homelab/wazuh/) | Wazuh, Zeek, Kali, Proxmox | SIEM, NTLM, règle de corrélation, MITRE ATT&CK |
| 2026-11-29 | [Homelab SOC : le lab et la méthode des incidents](homelab/lab-et-methode/) | OPNsense, Proxmox, Kali, Wazuh, auditd, Clonezilla | segmentation, victime physique, baseline, preuve d'éradication |
