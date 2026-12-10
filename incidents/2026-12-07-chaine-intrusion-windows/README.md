# Incident Windows : la chaîne d'intrusion complète, de l'hameçonnage à la persistance

**Outils :** Kali, PowerShell, Sysmon, Wazuh, Defender

> Heures en UTC. Le poste Windows et le tableau de bord Wazuh affichent l'heure de Paris (UTC+1 en décembre), mais les captures Sysmon citent le champ UtcTime, pas l'heure affichée en tête d'événement. Le lab et la méthode de baseline sont décrits dans [Homelab SOC : le lab et la méthode des incidents](../../homelab/lab-et-methode/).

## Contexte

Dans ce scénario d'incident, un poste Windows 11 de PME (10.0.30.21, compte utilisateur c.morel) est visé par un hameçonnage. Le leurre : une fausse facture au format .lnk, déposée sur le bureau, dont l'extension cachée masque un lanceur PowerShell. Je tiens le rôle de l'attaquant, depuis Kali (10.0.20.20), dans le cadre d'un pentest assisté par IA : j'exécute les actions, l'IA guide la démarche et corrèle les résultats. Le poste est défendu par Defender (activé), Sysmon (config SwiftOnSecurity) et l'agent Wazuh 004.

![Le leurre : facture_2026.pdf sur le bureau c.morel, la fenêtre Propriétés révèle le vrai nom facture_2026.pdf.lnk](img/01-lnk-facture.png)

L'objectif de ce lab a été, dans un premier temps, de quantifier les ressources nécessaires à l'attaquant pour contourner Defender, et dans un deuxième temps, de relever des traces susceptibles d'être laissées par un infostealer.

## Premier essai : bloqué avant tout téléchargement

Première tentative, le 07/12 : la victime double-clique sur le .lnk, ce qui lance PowerShell avec la forme classique `IEX(IWR http://...)` pour télécharger et exécuter le dropper directement en mémoire (fileless). Defender bloque la chaîne avant toute connexion réseau : le journal du serveur de staging sur Kali reste vide, et Sysmon confirme la création du processus sans aucune connexion sortante.

![Deux détections Defender sur le premier essai](img/02-detect-attaque1.png)

Deux détections Defender sur la fenêtre (19:44 UTC, 07/12) : la première porte sur la ligne de commande (couche CmdLine:_), la seconde sur le contenu téléchargé avant exécution (couche amsi:_). Je n'ai pas vu de message à l'écran, et je ne l'ai pas vérifié par commande. Pourtant un blocage silencieux reste une détection : sans le canal Defender, un SOC ne la voit jamais.

## Le contournement, et son coût

Plutôt que de chercher un outil tout fait, j'ai utilisé l'IA pour me rapprocher des techniques d'évasion actuelles et écrire mes propres sondes, cartographiant ainsi les couches de Defender. Les six sondes isolent ce que Defender scanne :

- la ligne de commande elle-même (couche CmdLine:_ : `IEX(IWR ...)` est bloquée à la lecture, avant tout réseau),
- le contenu téléchargé (couche amsi:_ : un contenu contenant Invoke-Mimikatz est bloqué au moment de son exécution),
- le comportement observé en direct (couche behavior:_).

La structure qui passe à tous les coups : télécharger le contenu avec WebClient, l'exécuter via ScriptBlock, arriver par un fichier -File plutôt qu'en ligne de commande. Le patch AMSI lui-même (écriture en mémoire d'AmsiScanBuffer, via du C# compilé à la volée) repose sur une suite d'octets bien documentée en ligne, qui fait retourner une erreur sans scanner le contenu. Écrits tels quels dans le script, ces octets sont une signature connue : Defender les détecte à leur représentation hexadécimale en clair. Encodés en base64 et décodés seulement à l'exécution, ils passent le scan statique sans changer l'effet produit.

![Le stager final passe : GET 200 dans le journal du serveur de staging, aucune détection](img/04-patch-ok-run-1004.png)

Bilan chiffré : après 1h45 et environ 4 EUR de tokens d'IA, la chaîne passe les couches statiques CmdLine:_ et amsi:_, sans outil externe. Mais ça ne suffit pas : le compte admin, qui avait accumulé une dizaine de détections silencieuses pendant les sondes, a quand même vu la couche comportementale détecter le patch final en mémoire, 70 secondes après son exécution, sans bloquer la chaîne. Le compte c.morel, qui n'a exécuté ce même patch qu'une seule fois, n'a déclenché aucune détection.

## L'incident : vol, exfiltration, persistance

La chaîne relancée le 08/12 sous c.morel passe de bout en bout. La chronologie Sysmon de la fenêtre 16:04-16:05 UTC :

| Heure (UTC) | Action | Technique |
| --- | --- | --- |
| 16:04:43 | Double-clic .lnk : PowerShell télécharge le stager (bootstrap DownloadString + ScriptBlock) | T1204.002 |
| 16:04:44 | Add-Type compile le patch AMSI en mémoire | T1562.001 |
| 16:05:04 | Lecture du coffre Brave, dépôt du lanceur, écriture de la clé Run | T1555.003, T1547.001 |
| 16:05:06 | Exfiltration : 3 requêtes POST vers Kali (Local State, LoginData.db, key.txt) | T1041 |
| 16:05:06 | La facture s'ouvre à l'écran : la victime ne voit qu'un PDF qui s'affiche | |

Bout en bout : 21 secondes. Les fichiers du coffre de mots de passe Brave sont copiés puis envoyés en POST, sans aucune détection Defender sur c.morel pendant la fenêtre.

![Les 3 POST d'exfiltration reçus sur Kali](img/05-exfil-post.png)

La persistance est en place au passage : une clé Run lance le script déposé au prochain logon.

![La clé Run qui rejoue la chaîne à chaque logon](img/06-runkey.png)

## La persistance rejoue tout

Test de la persistance : déconnexion, reconnexion. La chaîne entière se rejoue en 21 secondes : téléchargements, vol du coffre, 3 POST d'exfiltration, facture ouverte à l'écran.

![Le replay complet au logon, vu depuis le serveur de staging](img/07-replay-logon.png)

Côté SOC, ce replay est bien visible : 6 alertes Wazuh, dont 3 de niveau 15 (« Executable file dropped in folder commonly used by malware » sur les dépôts dans AppData\SysUpdate). C'est la persistance qui offre cette seconde chance de détection : une chaîne réussie une fois finit par se rejouer.

![Alertes Wazuh sur le replay](img/08-wazuh-alertes.png)

## Ce que le SOC voit, ce qu'il perd

Trois limites changent la lecture de ces alertes.

**Le retard et les timestamps trompeurs.** Le manager Wazuh était arrêté pendant l'attaque. À la reconnexion, l'agent a flushé son buffer (vidé d'un coup la mémoire tampon locale où les événements s'étaient accumulés), ce qui a déclenché une rafale d'environ 20 alertes, horodatées à leur réception (17:13 affichées) et non à l'heure réelle des événements (16:04-16:05 UTC). Un analyste qui lit le dashboard décale l'attaque de 9 minutes, sans savoir qu'il regarde deux fenêtres mélangées : le test admin de 15:46 et l'attaque de 16:04. Seul le champ utcTime de Sysmon reste fiable.

![La rafale du flush : heure de réception, pas heure d'événement](img/09-wazuh-flush.png)

**L'exfiltration n'a jamais été alertée.** Les 6 POST des deux exécutions (test et replay) ne déclenchent rien. Le niveau 15 que voit le SOC porte sur les dépôts de fichiers, pas sur le réseau : sans corrélation avec le flux sortant, l'alerte seule ne dit pas que le coffre est parti.

**La règle la plus bruyante n'est pas la plus utile.** Le niveau 15 porte sur les .dll de compilation Add-Type dans Temp, pas sur les dépôts réels de fichiers volés. Et côté capteur, la limite est symétrique : Sysmon ID 11 ne voit que les écritures directes de PowerShell, pas les copies Copy-Item qui déposent les fichiers volés.

## Limites

- Le canal Windows Defender/Operational n'était pas collecté par l'agent pendant cet incident. Avec un SOC connecté au canal Windows Defender, les échecs même silencieux seraient remontés vers le SIEM.
- Le patch AMSI s'accompagne souvent d'un patch ETW pour couper les logs : je ne l'ai pas fait ici, même limite notée dans [App-Bound Encryption de Brave](../2026-12-08-abe-brave-injection/).

## Conclusion

Les défenses intégrées ont coûté 4 EUR et 1h45 à contourner, et l'incident a quand même fait remonter 6 alertes au SOC. Ce 1h45 reste une mesure en man-in-the-loop : j'exécutais moi-même chaque commande, avec le temps d'apprentissage que ça demande. Une IA connectée directement à la machine aurait sans doute contourné Defender bien plus vite. Trois enseignements côté détection : collecter le canal Defender/Operational (les blocages silencieux sont des détections), vérifier la corrélation réseau pour une exfiltration en POST, et surveiller la persistance qui rejoue la chaîne. La suite du scénario, en deux pièces : l'attaquant revient sur le coffre exfiltré ([App-Bound Encryption de Brave](../2026-12-08-abe-brave-injection/)), puis réutilise le mot de passe admin trouvé dedans pour reprendre la main (partie 2, à venir).

## Ce que j'ai appris

- Un agent Wazuh sans manager disponible continue de bufferiser ses événements localement, et les flushe d'un coup à la reconnexion : un retard ne veut pas dire une absence de détection.
- Defender est constitué d'au moins trois couches (CmdLine:_, amsi:_, behavior:_), et la couche comportementale est la plus difficile à contourner.
- La couche comportementale ajoute une dimension non déterministe à l'exécution d'un payload : un même patch peut être détecté sur un compte et pas sur un autre.
- Un coffre de mots de passe de navigateur s'exfiltre facilement, mais peut rester bloqué au déchiffrement une fois hors ligne : l'App-Bound Encryption de Brave a tenu, détail dans [App-Bound Encryption de Brave](../2026-12-08-abe-brave-injection/).
