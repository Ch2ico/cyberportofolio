# Homelab SOC : le lab et la méthode des incidents

**Outils :** OPNsense, Proxmox, Kali, Wazuh 4.14, auditd, Clonezilla

## Contexte

Cette page décrit le lab et la méthode communs à mes write-ups d'incident. Chaque write-up raconte une attaque, sa détection et la réponse. Ici, je décris une seule fois le terrain de jeu, et la façon dont je prouve qu'une machine est revenue à son état sain.

## Le lab

```mermaid
flowchart LR
  FW[["OPNsense (pare-feu)"]]
  subgraph KALI["KALI 10.0.20.0/24"]
    K[VM Kali : attaquant]
  end
  subgraph VICTIMES["VICTIMES 10.0.30.0/24"]
    V[Portable Ubuntu : victime 10.0.30.20]
  end
  subgraph MGMT["MGMT 10.0.10.0/24"]
    W[VM Wazuh : SIEM 10.0.10.20]
  end
  FW --- KALI
  FW --- VICTIMES
  FW --- MGMT
  K -->|autorisé| V
  V -->|TCP 1514-1515 seulement| W
```

Chaque segment est un VLAN séparé, et tout passage d'un segment à l'autre traverse le pare-feu OPNsense. Le pare-feu refuse tout par défaut. Trois règles comptent pour les incidents :

- Kali peut joindre le segment VICTIMES. C'est le chemin de l'attaque.
- La victime ne peut joindre que le serveur Wazuh, sur les deux ports de l'agent (1514 et 1515). C'est un risque accepté : une victime compromise peut atteindre ces deux ports, mais la règle est limitée à une seule adresse source et une seule destination.
- Le segment VICTIMES n'a pas accès à Internet. Pour installer un paquet, j'ouvre une règle temporaire, puis je la désactive.

## La victime

La victime Linux est un vieux portable physique sous Ubuntu 24.04, branché sur un port du switch réservé au VLAN VICTIMES. Ses radios sont coupées (pilote Wi-Fi retiré, Bluetooth désactivé), pour que le câble soit son seul chemin réseau.

J'ai choisi une victime physique plutôt qu'une VM pour deux raisons. La remise en état passe par d'autres mécanismes qu'un snapshot (une image disque Clonezilla), et je veux ensuite tester des attaques physiques sur cette machine, comme une clé BadUSB.

Les faiblesses volontaires de chaque scénario sont créées avant la baseline (voir plus bas). Elles font ainsi partie de l'état de départ et ne ressortent pas comme des traces de l'attaque.

## La détection

Un agent Wazuh tourne sur la victime et envoie ses journaux au serveur Wazuh :

```
journaux de la victime -> agent Wazuh -> manager Wazuh (décodeurs, puis règles) -> alerte dans le tableau de bord
```

- Les journaux système donnent les connexions SSH et l'usage de sudo.
- auditd, le système d'audit du noyau Linux, journalise ce que ses règles lui demandent de surveiller : une écriture dans un fichier sensible (comptes, sudoers, services), la lecture d'un fichier de données, le lancement d'un programme précis. Chaque règle porte une clé que Wazuh reconnaît pour lever une alerte. Le détail des règles est dans chaque write-up.
- L'agent ne lit pas le journal d'auditd par défaut. Je l'ai ajouté à sa configuration.

Avant l'incident, j'ai testé la chaîne de bout en bout : la lecture du fichier de données surveillé a donné une alerte dans le tableau de bord 17 secondes plus tard.

## La méthode : prouver le retour à l'état sain

Une machine physique n'a pas de snapshot. J'utilise donc deux outils.

- **La baseline** : un script lancé depuis Kali relève l'état de la victime en cinq familles (système et paquets, comptes et droits, persistance, réseau, empreintes de fichiers). Les relevés sont rangés hors de la victime, sur une clé USB réservée au lab, avec leur empreinte SHA-256. Un attaquant root sur la victime ne peut donc pas les modifier.
- **L'image disque** : une image Clonezilla chiffrée de la victime, sur la même clé, vérifiée après sa création. Elle sert à la remise à zéro.

La référence est refaite après chaque changement voulu, par exemple l'installation de l'agent Wazuh. Sinon, ce changement ressortirait comme un écart.

Après un incident, je relance le script et je compare le nouveau relevé à la référence avec `diff -r`. Chaque écart doit être expliqué : trace de l'attaque à éradiquer, ou trace de ma propre réponse. Quand il ne reste que des écarts expliqués, c'est ma preuve d'éradication. En dernier recours, je restaure l'image.

## Limites

- La baseline ne couvre pas les dossiers personnels (/home) ni les démarrages automatiques propres à chaque utilisateur (~/.config). Pour ces endroits, les traces viennent d'auditd et de Wazuh, et seulement de ce que leurs règles surveillent.
- auditd ne voit que ce que ses règles décrivent. Une action en dehors de ces règles ne laisse pas de trace dans son journal.
- La victime Windows (mini-PC) sera ajoutée à cette page quand elle sera prête.
