# Incident Windows partie 3 : création d'un compte admin et collecte des preuves

**Outils :** Kali, FreeRDP, Sysmon, Wazuh

> Heures en UTC. Le poste Windows et le tableau de bord Wazuh affichent l'heure de Paris (UTC+1 en décembre). Le lab et la méthode de baseline sont décrits dans [Homelab SOC : le lab et la méthode des incidents](../../homelab/lab-et-methode/). Cette pièce est la troisième d'une série : la partie 1, [la chaîne d'intrusion complète](../2026-12-07-chaine-intrusion-windows/), raconte l'intrusion et l'exfiltration du coffre Brave, et la partie 2, [App-Bound Encryption de Brave](../2026-12-08-abe-brave-injection/), raconte son ouverture. Le vol du mot de passe n'est ici que le point de départ.

## Contexte

Lors de l'intrusion racontée en parties 1 et 2, le coffre de mots de passe de Brave a été vidé. Il contenait le mot de passe de `m.fournier`, la directrice de la fausse PME, administratrice locale du poste. Depuis Kali (10.0.20.20), ce mot de passe a servi à ouvrir une session RDP sur le poste (10.0.30.21). Pas de CVE, pas d'outil offensif, pas de contournement de Defender.

Cette pièce part de l'alerte que cet usage a déclenchée, et remonte la chaîne jusqu'à la connexion.

## L'alerte de départ : un ajout aux Administrateurs

À 10:58:19, Wazuh lève la 60154, « Administrators Group Changed » : un compte vient d'être ajouté au groupe Administrateurs du poste.

![Les alertes de la fenêtre, en heure de Paris : 60109 et 60110, puis 60154](img/01-wazuh-60109-60154.png)

Première question : qui a été ajouté ? L'alerte ne donne pas de nom. Le champ `memberSid` ne contient que le SID du membre, qui se termine par `-1005`.

![Le détail de la 60154 : memberSid ...-1005, subjectLogonId 0x383b86, groupe S-1-5-32-544 = Administrateurs](img/02-wazuh-60154-json.png)

C'est un piège pour l'analyste : chercher `SvcBackup` dans les alertes ne trouve pas cet ajout. Il faut chercher sur la fenêtre horaire. Juste avant, à 10:57:43, Wazuh a levé deux alertes, la 60109, « User account enabled or created », puis la 60110, « User account changed ». Elles portent sur un compte local `SvcBackup` créé à cette seconde, avec le même SID en `-1005`.

Sysmon montre les deux commandes qui ont fait ce travail.

![Sysmon enregistre net.exe et net1.exe, avec le mot de passe en clair](img/03-sysmon-net-mdp-clair.png)

Le mot de passe du nouveau compte y est en clair, dans la ligne de commande. Cette ligne part au SIEM, donc toute personne qui lit les alertes le connaît.

Créer un compte administrateur local (T1136.001, Create Account: Local Account) donne à l'attaquant un accès qui ne dépend plus du mot de passe volé, puisque celui-ci peut être changé.

## Depuis quelle session ?

Le champ `subjectLogonId` de la 60154 vaut `0x383b86`. C'est un identifiant de connexion (LogonId) : Windows en donne un à chaque ouverture de session, et il permet de retracer les actions faites pendant cette session. Dans le journal de sécurité, le même identifiant apparaît sur un événement 4624 (« L'ouverture de session d'un compte s'est correctement déroulée ») de `m.fournier`, de type 10 (RemoteInteractive), le type d'une session de bureau à distance. Ce 4624 porte aussi la mention « Jeton élevé : Oui ».

![4624 de type 10 (bureau à distance) : numéro de session 0x383B86, jeton élevé Oui](img/04-4624-jeton-oui.png)

Un jeton est le badge que Windows remet à une session. Pour un compte administrateur, UAC en crée deux à la connexion : un jeton filtré, utilisé par défaut, et un jeton élevé, qui porte les vrais droits d'administration. C'est pourquoi le journal contient, dans la même seconde, un second 4624 de type 10, numéro `0x383BEE`, « Jeton élevé : Non ». Ce n'est pas une seconde connexion.

![L'autre 4624 de type 10, même seconde : numéro de session 0x383BEE, jeton élevé Non](img/05-4624-jeton-non.png)

L'ajout aux Administrateurs a donc été fait depuis la session RDP de `m.fournier`, avec son jeton élevé : quelqu'un a validé UAC dans cette session.

## Comment la session a obtenu les pleins droits

J'ai vérifié dans le lab ce que donne cette session au départ. Dans un terminal ordinaire, `whoami /groups` montre le groupe Administrateurs avec l'attribut « Groupe utilisé pour les refus uniquement » : le groupe est présent, mais neutralisé. La même commande affiche le niveau d'intégrité du terminal, moyen, celui d'un programme sans droits d'administration. C'est le jeton filtré, celui des deux jetons d'un compte administrateur que la session utilise par défaut.

![Jeton filtré : Administrateurs en refus uniquement, intégrité moyenne](img/06-jeton-filtre.png)

Le filtrage de jeton d'UAC s'applique donc aussi au RDP.

Pour passer au jeton élevé, il suffit d'ouvrir un terminal en tant qu'administrateur. UAC s'affiche, mais ne demande pas de mot de passe. C'est un consentement : un clic sur Oui.

![UAC demande une confirmation, pas d'identifiants](img/07-uac-consentement.png)

Dans le nouveau terminal, la même commande affiche le niveau d'intégrité haut, celui d'un programme administrateur.

![Après consentement : intégrité haute](img/08-jeton-eleve.png)

Le mot de passe volé ne donne donc pas les droits d'administration, il donne le droit de les demander. Entre l'utilisateur et l'administrateur, il n'y a pas de second mot de passe, seulement une fenêtre que l'utilisateur légitime a l'habitude de valider.

## Comment le compte est entré

Reste à savoir d'où vient la session. Juste avant les deux 4624 de type 10, dans la même seconde (10:05:09), le journal contient un 4624 de type 3, un logon réseau. C'est la vérification du mot de passe : avec NLA (Network Level Authentication), le client RDP doit prouver le mot de passe avant que Windows ouvre le bureau.

![Le 4624 de type 3 (réseau) précède les deux 4624 de type 10 (bureau à distance) : le mot de passe est accepté avant la session](img/09-4624-type3-puis-jetons.png)

C'est ce type 3 qu'il faut surveiller : il montre qu'un mot de passe a été accepté depuis une IP donnée, ici 10.0.20.20. Une règle qui ne regarde que le type 10 passe à côté. Wazuh a aussi signalé la connexion avec la 92653, « logged using Remote Desktop Connection (RDP) », et la 92657, « Successful Remote Logon Detected ».

Les alertes 92653 de la matinée montrent deux connexions RDP de `m.fournier`. La première, à 09:58:44, vient de 10.0.1.149, un poste interne. La seconde, à 10:05:09, vient de 10.0.20.20, la machine de l'attaquant. C'est l'adresse source qui sépare les deux, pas le compte. La technique n'est pas une exploitation, c'est l'usage d'un compte local valide (T1078.003, Valid Accounts: Local Accounts).

À 11:19:35, une nouvelle connexion RDP arrive depuis 10.0.20.20, avec le compte `SvcBackup`. Le journal montre la même séquence d'événements 4624 (ouverture de session réussie) que pour `m.fournier` : un type 3 (réseau), puis deux type 10 (bureau à distance). Un compte de sauvegarde n'a aucune raison d'ouvrir un bureau à distance, ce logon est donc suspect à lui seul. Le compte `SvcBackup` sert d'accès à l'attaquant.

## Chronologie reconstituée

| Heure UTC | Événement | Source |
| --- | --- | --- |
| 09:58:44 | `m.fournier` en RDP depuis 10.0.1.149, un poste interne | Wazuh 92653 |
| 10:05:09 | 4624 de type 3 puis deux de type 10, `m.fournier` depuis 10.0.20.20 | journal de sécurité, Wazuh 92653 et 92657 |
| non horodaté | consentement UAC, passage en intégrité haute | captures de session |
| 10:57:43 | création de `SvcBackup` | Wazuh 60109 et 60110, Sysmon |
| 10:58:19 | `SvcBackup` ajouté aux Administrateurs depuis le jeton élevé `0x383b86` | Wazuh 60154 |
| 11:19:35 | `SvcBackup` en RDP depuis 10.0.20.20 | journal de sécurité, Wazuh 92653 |

## Remise en état

J'ai fait ce nettoyage à la main, pour apprendre où chaque trace se loge et comment vérifier qu'elle a disparu.

- Le compte `SvcBackup` est supprimé : `Get-LocalUser` ne liste plus que sept comptes.

![Sept comptes restants, SvcBackup absent](img/10-get-localuser-7-comptes.png)

- La clé Run déposée dans la partie 1 est retirée, avec le dossier du lanceur.

![La clé Run du profil de c.morel ne contient plus SysUpdate](img/11-runkey-apres-nettoyage.png)

- Le mot de passe de `m.fournier` est changé, puisqu'il a circulé en clair.

![Le compte après rotation : mot de passe changé le 11/12](img/12-net-user-apres-rotation.png)

Le poste présente encore des traces de l'attaque. Ce n'est pas un problème, car la phase finale sera une restauration de l'image pré-attaque, comme cela se fait en entreprise. Cependant, la fuite du coffre Brave de `c.morel` reste une menace, puisque les mots de passe qu'il contenait sont valables tant qu'ils ne sont pas tous changés.

## Conclusion

Un vol de mot de passe devient grave quand les droits sont trop larges : le compte volé était administrateur du poste, et un clic sur UAC a suffi pour passer administrateur. Voici mes recommandations pour limiter ce risque :

- Séparer les usages du compte utilisateur et du compte admin.
- Les coffres de navigateur ne sont pas assez solides pour contenir des mots de passe aussi importants que ceux d'un administrateur.
- Une connexion RDP depuis une adresse inhabituelle est suspecte, sauf si la pratique est documentée.

## Ce que j'ai appris

- Windows donne deux jetons à un compte admin, pour séparer l'usage courant des droits admin. Le LogonId relie une action sensible à la session qui l'a faite, et le jeton dit si les droits admin ont été utilisés : deux indices pour remonter jusqu'à l'attaquant.
