# App-Bound Encryption de Brave : injection de processus et détection Sysmon

**Outils :** Kali, PowerShell, Sysmon, Brave 158

> Heures en UTC. Le poste Windows affiche l'heure de Paris (UTC+1 en décembre) : les captures Sysmon qui suivent citent le champ UtcTime, pas l'heure affichée en tête d'événement. Cette pièce suit une phase d'un scénario d'incident complet mené sur mon homelab (hameçonnage, vol du coffre Brave, exfiltration, persistance), dont le write-up complet arrive.

## Contexte

Dans le scénario d'incident que je mène sur mon homelab, un poste Windows de PME est compromis par hameçonnage. Je tiens le rôle de l'attaquant, depuis Kali, dans le cadre d'un pentest assisté par IA : j'exécute les actions, l'IA guide la démarche et corrèle les résultats. Après avoir exfiltré la base `LoginData` et le fichier `Local State` du navigateur Brave de la victime (T1555.003), j'essaie de déchiffrer le coffre de mots de passe.

Est-ce que j'y arrive ? C'est la question qui décide de la suite de l'attaque.

## Objectifs

- Voir ce qu'un attaquant peut faire avec une IA dédiée à la cyber en appui (ici GLM 5.3, en man-in-the-loop) : contourner AMSI, puis chercher à ouvrir le coffre ABE.
- Observer de vraies traces d'injection mémoire et comment Sysmon les répertorie.

## Le coffre, vu par l'attaquant

La base `LoginData` contient pour chaque site l'URL, le nom d'utilisateur et un mot de passe chiffré. La clé de déchiffrement est dans `Local State`, sous `os_crypt`, et c'est là que tout se joue : il y a deux clés.

![Les deux clés dans le Local State exfiltré : encrypted_key (DPAPI) et app_bound_encrypted_key (ABE)](img/01-exfilat-appb.png)

- `encrypted_key` : la clé « historique », protégée par DPAPI, le chiffrement Windows lié au mot de passe de l'utilisateur. Le déchiffrage se fait hors ligne, avec ce même mot de passe : c'est ce que les infostealers exploitent depuis des années.
- `app_bound_encrypted_key` : la clé des versions récentes de Chromium (127 et plus), protégée par l'App-Bound Encryption (ABE). C'est un double DPAPI : une première couche en userland, puis une deuxième faite par un service Windows de Brave qui tourne en SYSTEM. Ce deuxième déchiffrement n'est accessible qu'en se faisant passer pour le processus légitime `brave.exe`, via l'interface COM du service, qui fait office de contrat d'accès.

Les fichiers exfiltrés contiennent les deux clés. La première est inutile (les mots de passe sont passés à l'ABE). La deuxième est le coffre-fort proprement dit. Le reste de la pièce raconte ma tentative de l'ouvrir, et pourquoi elle a échoué.

## Le refus : même blocage dans quatre contextes

J'ai appelé le service d'élévation de Brave par son interface COM, en me faisant passer pour le navigateur, dans quatre contextes de plus en plus réalistes : une session PowerShell ordinaire, une DLL injectée dans un brave.exe vierge, la même injection avec une sécurité COM différente (`CoInitializeSecurity` en IMPERSONATE), puis une injection dans un brave.exe vivant, avec une vraie session de navigateur ouverte. Les quatre donnent le même résultat.

![Résultat obtenu depuis la DLL injectée dans le navigateur vivant : CoInitializeSecurity en RPC_E_TOO_LATE, DecryptData en 0x8004A001](img/02-hresult-0xa001.png)

`DecryptData` renvoie 0x8004A001, stable sur les quatre contextes (capture du 4e, le plus réaliste). La différence entre les codes d'erreur est instructive : 0x8004A007 aurait signé un échec de validation de chemin (mauvais binaire appelant), jamais atteint ici. 0x8004A001 signifie que le service n'a pas réussi à identifier l'appelant : sous l'interface COM, un mécanisme RPC cherche à savoir qui est derrière l'appel, et je n'ai jamais réussi à lui parler. Le mur est en amont de la validation de chemin : je ne suis même pas arrivé là où on vérifie si j'ai le droit.

Le 4e contexte est l'injection de processus en mémoire (T1055.001) : j'ai compilé une DLL sur Kali (code écrit avec l'IA — l'appel vtable sur l'interface COM du service, la configuration CoInitializeSecurity) et l'ai injectée dans le brave.exe vivant (PID 9788). Sysmon le prouve :

![Sysmon ID 10 : powershell.exe ouvre brave.exe (PID 9788) avec GrantedAccess 0x142A, CallTrace vers une adresse UNKNOWN](img/03-id10-injection.png)

Powershell ouvre brave avec le niveau d'accès 0x142A : écriture et opération mémoire, création de thread (pas de lecture : PROCESS_VM_READ n'est pas demandé). Le CallTrace se termine par UNKNOWN : la pile d'appels remonte vers du code sans module nommé, la DLL injectée. Les adresses sont bien injectées, le processus ne crashe pas, le thread distant démarre.

Et pourtant : le HRESULT de `DecryptData` reste 0x8004A001. L'injection remplit toutes les prérogatives techniques, mais l'interface COM constitue toujours un mur : les appels partent, personne ne répond de l'autre côté. L'ABE tient.

## Ce que le SOC voit

**La trace principale de l'injection n'est pas le CreateRemoteThread.** L'ID 8 de Sysmon, classiquement associé aux injections, est absent : j'ai compté 17 événements ID 8 dans la journée, aucun n'implique brave, alors que l'injection a bien eu lieu. Le maillon le plus célèbre de la technique n'est pas garanti dans les logs.

![Verdict ID 8 : 17 événements dans la journée du 09, zéro impliquant brave](img/06-id8-verdict.png)

L'ID 10 (ProcessAccess) vient de la toute première étape de l'injection — ouvrir un handle sur brave, avant même d'allouer de la mémoire ou de créer un thread. C'est précisément pourquoi il reste comme preuve quand l'ID 8, plus tardif dans la séquence, ne se déclenche pas : un powershell d'utilisateur qui ouvre un navigateur avec 0x142A, avec un CallTrace UNKNOWN.

Ce qui rend ce signal rare, c'est la nature des droits qu'il contient :

- Légitime (le bruit de fond ci-dessous) : QUERY_INFORMATION / QUERY_LIMITED_INFORMATION — consulter le process, rien de plus.
- Suspect (0x142A) : en plus de la consultation, CREATE_THREAD + VM_OPERATION + VM_WRITE — le pouvoir d'écrire dans sa mémoire et d'y démarrer un thread.

![Bruit normal : svchost accède à brave avec des droits limités (0x1400), jamais un powershell utilisateur en 0x142A](img/04-id10-baseline-bruit.png)

![Le même bruit côté gpsvc, à 0x1000 : les niveaux d'accès faibles sont la norme](img/04b-id10-baseline-bruit-gpsvc.png)

**L'échec ABE est observable indirectement.** Au moment de mon appel, le service d'élévation démarre — visible dans les ID 1 de Sysmon (lancé par services.exe en SYSTEM, 24 secondes après l'OpenProcess). Mais il n'y a aucun ID 10 entre le service et brave : le service n'a jamais réussi à ouvrir l'appelant pour l'identifier, donc rejeté sans laisser de trace ProcessAccess.

![Le service d'élévation de Brave lancé par services.exe en SYSTEM (avec, plus tôt, celui d'Edge au repos)](img/05-activation-com.png)

Après neuf jours, je me suis rendu compte que la section ProcessAccess de ma config Sysmon était morte à cause d'un commentaire XML mal placé dans le RuleGroup — un bug connu de Sysmon : Sysmon acceptait la configuration sans la moindre erreur et n'a journalisé aucun ID 10. On voit l'avant-après du correctif d'un coup dans les comptages :

![0 ID 10 en 9 jours, puis l'histogramme du jour de la réparation : 8 événements à 10h, puis 200 à 420 par heure](img/07-quirk-xml.png)

## Conclusion

Contourner AMSI a pris 1h45 et 4 EUR de tokens d'IA. C'est peu cher pour un attaquant, et ça montre qu'il ne faut pas compter sur AMSI comme seule protection.

L'ABE, c'est l'inverse : mes quatre tentatives ont toutes échoué, que ce soit en PowerShell direct ou en DLL injectée dans le navigateur.

Je n'ai testé que l'appel direct à l'interface COM en me faisant passer pour brave. Une piste restée à tester : hooker une fonction dans brave au moment où il déchiffre lui-même un mot de passe (pour l'autofill par exemple), et récupérer le résultat en clair à ce moment-là. Comme c'est le vrai brave qui ferait l'appel, on évite le problème de vérifier qui appelle.

Deux couches de sécurité, deux coûts très différents pour l'attaquant, dans le même navigateur. La conclusion : il faut surveiller ce que ces couches ne garantissent pas. Un capteur comme Sysmon, bien configuré et vérifié, voit l'injection même quand l'attaquant croit l'avoir cachée.

## Ce que j'ai appris

- Patcher AMSI n'a pas été compliqué : 1h45 et 4 EUR avec une IA en man-in-the-loop (GLM 5.3). Mais un patch AMSI va souvent de pair avec un patch d'ETW pour couper les logs, et je n'ai pas fait ça ici.
- Contrairement à AMSI, l'ABE a tenu bon : je n'ai pas réussi à ouvrir le coffre après l'exfiltration.
- J'ai appris à reconnaître les injections mémoire typiques des infostealers, et à m'appuyer sur l'ID 10 Sysmon plutôt que l'ID 8, souvent absent, pour les détecter.
