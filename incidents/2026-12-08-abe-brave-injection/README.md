# App-Bound Encryption de Brave : l'injection passe, le coffre tient puis cède

**Outils :** Kali, PowerShell, Sysmon, Brave 158

> Heures en UTC. Le poste Windows affiche l'heure de Paris (UTC+1 en décembre) : les captures Sysmon qui suivent citent le champ UtcTime, pas l'heure affichée en tête d'événement. Cette pièce suit une phase d'un scénario d'incident complet mené sur mon homelab (hameçonnage, vol du coffre Brave, exfiltration, persistance), dont le write-up complet se trouve dans [Incident Windows : la chaîne d'intrusion complète](../2026-12-07-chaine-intrusion-windows/).

## Contexte

Dans le scénario d'incident que je mène sur mon homelab, un poste Windows de PME est compromis par hameçonnage. Je tiens le rôle de l'attaquant, depuis Kali, dans le cadre d'un pentest assisté par IA : j'exécute les actions, l'IA guide la démarche et corrèle les résultats. Après avoir exfiltré la base `LoginData` et le fichier `Local State` du navigateur Brave de la victime (T1555.003), j'essaie de déchiffrer le coffre de mots de passe.

Est-ce que j'y arrive ? C'est la question qui décide de la suite de l'attaque.

## Objectifs

- Voir ce qu'un attaquant peut faire avec une IA dédiée à la cyber en appui, pour contourner AMSI puis ouvrir le coffre ABE.
- Observer de vraies traces d'injection mémoire et comment Sysmon les répertorie.

## Le coffre, vu par l'attaquant

La base `LoginData` contient pour chaque site l'URL, le nom d'utilisateur et un mot de passe chiffré. La clé de déchiffrement est dans `Local State`, sous `os_crypt`, et c'est là que tout se joue : il y a deux clés.

![Les deux clés dans le Local State exfiltré : encrypted_key (DPAPI) et app_bound_encrypted_key (ABE)](img/01-exfilat-appb.png)

- `encrypted_key` : la clé « historique », protégée par DPAPI, le chiffrement Windows lié au mot de passe de l'utilisateur. Le déchiffrage se fait hors ligne, avec ce même mot de passe : c'est ce que les infostealers exploitent depuis des années.
- `app_bound_encrypted_key` : la clé des versions récentes de Chromium (127 et plus), protégée par l'App-Bound Encryption (ABE). C'est un double DPAPI : une première couche en userland, puis une deuxième faite par un service Windows de Brave qui tourne en SYSTEM. Ce deuxième déchiffrement n'est accessible qu'en se faisant passer pour le processus légitime `brave.exe`, via l'interface COM du service, qui fait office de contrat d'accès.

Les fichiers exfiltrés contiennent les deux clés. La première est inutile (les mots de passe sont passés à l'ABE). La deuxième est le coffre-fort proprement dit.

## Le 9/12 : quatre échecs identiques, obtenus en itérant à l'aveugle

J'ai appelé le service d'élévation de Brave par son interface COM, en me faisant passer pour le navigateur, dans quatre contextes de plus en plus réalistes : une session PowerShell ordinaire, une DLL injectée dans un brave.exe vierge, la même injection avec une sécurité COM différente (`CoInitializeSecurity` en IMPERSONATE), puis une injection dans un brave.exe vivant, avec une vraie session de navigateur ouverte. J'ai avancé avec GLM 5.3 en appui, par sondes successives : lire la doc de l'API COM, ajuster un paramètre, retester, sans aller lire le vrai code de Brave. Les quatre contextes donnent le même résultat.

![Résultat obtenu depuis la DLL injectée dans le navigateur vivant : CoInitializeSecurity en RPC_E_TOO_LATE (sécurité du proxy posée trop tard), DecryptData en 0x8004A001 (échec d'identification du processus appelant)](img/02-hresult-0xa001.png)

`DecryptData` renvoie 0x8004A001 (échec d'identification du processus appelant), stable sur les quatre contextes. J'en conclus que l'ABE tient : le service ne parvient jamais à identifier l'appelant, avant même la validation du chemin. C'est le 4e contexte qui engage vraiment l'injection mémoire (T1055.001) : j'ai compilé une DLL sur Kali et l'ai injectée dans le brave.exe vivant (PID 9788). Sysmon le prouve :

![Sysmon ID 10 : powershell.exe ouvre brave.exe (PID 9788) avec GrantedAccess 0x142A (écriture mémoire et création de thread), CallTrace vers une adresse UNKNOWN](img/03-id10-injection.png)

Powershell ouvre brave avec le niveau d'accès 0x142A : écriture et opération mémoire, création de thread (pas de lecture : PROCESS_VM_READ n'est pas demandé). Le CallTrace se termine par UNKNOWN : la pile d'appels remonte vers du code sans module nommé, la DLL injectée. Les adresses sont bien injectées, le processus ne crashe pas, le thread distant démarre. Et pourtant le HRESULT reste 0x8004A001 : l'injection remplit toutes les prérogatives techniques, mais l'interface COM reste un mur. Je conclus, à ce stade, que l'ABE tient.

## Le 10/12 : la bonne question n'était pas « est-ce que ça résiste », mais « qu'est-ce qui cloche dans mon client »

Un même code d'erreur sur quatre variantes différentes ne prouve rien sur la cible : ça devrait faire suspecter mon propre client avant de conclure que la défense résiste. Je n'avais lu que la doc générale de l'API COM, jamais le vrai code de Brave.

Avant de rouvrir le dossier, je fais le point sur ce que les quatre échecs du 9/12 m'ont quand même appris : le handler du service répond, il accepte l'appel, et l'injection elle-même fonctionne techniquement (écriture mémoire, création de thread). Ce premier niveau de compréhension me permet de poser une question plus précise à l'IA que « pourquoi ça échoue ». Je garde le fil de travail de la première session (ma méthode conserve le contexte d'une IA à l'autre), je rouvre l'investigation, et je pose une question d'architecture à Deepseek 4.1-Flash : pourquoi appeler la vtable en C, où je dois manipuler moi-même les pointeurs de chaque emplacement mémoire ? Est-ce que ce ne serait pas plus simple de réécrire tout l'exploit en C++ ?

En posant ce constat et en passant en revue les options, Deepseek 4.1-Flash identifie le vrai problème : ce n'est pas le langage qu'il faut changer, c'est une erreur de gestion des pointeurs côté DLL, dans l'appel à la vtable lui-même. Corriger ce point a permis de comprendre et de régler les problèmes qu'il cachait, en cascade : un argument mal placé dans l'appel, un réglage de sécurité manquant, et les données envoyées dans le mauvais format. Trois erreurs dans mon propre code, pas une résistance du navigateur.

Avec ces trois corrections, `DecryptData` renvoie S_OK : le service rend la clé app-bound (32 octets, AES-256). Ce premier verrou ne tombe pas par cryptanalyse : il tombe parce que le service accepte de nous remettre la clé en clair, croyant parler au vrai `brave.exe`.

![Sur le poste Windows : DecryptData HRESULT 0x00000000 (S_OK), clé app-bound rendue en hexadécimal](img/09-decrypt-sok-cle.png)

À partir de là, tout se joue hors ligne, sans repasser par Windows ni par le service COM. Avec cette clé en main, je retourne sur Kali, sur un fichier différent : `LoginData.db`, déjà exfiltré. J'y déchiffre directement le blob `v20` du mot de passe du compte admin m.fournier, enregistré dans le coffre de c.morel, en AES-GCM — un calcul symétrique classique, aucune résistance à ce stade.

![Depuis Kali : le script de déchiffrement affiche le mot de passe du compte admin trouvé dans le coffre](img/10-coffre-ouvert-motdepasse.png)

Trente minutes de travail, une fois le diagnostic posé par la lecture du code source. Le service n'a jamais été attaqué sur sa cryptographie. Il a été appelé correctement, avec les bons paramètres : la défense repose entièrement sur l'identité de l'appelant, et cette identité est satisfaisable par quiconque exécute du code dans le processus du navigateur.

## Ce que le SOC voit

**Trois IDs, trois angles de détection possibles.** Une injection par DLL laisse en théorie trois traces Sysmon : ID 10 (ProcessAccess, l'ouverture du handle), ID 8 (CreateRemoteThread, la création du thread distant) et ID 7 (ImageLoad, le chargement de la DLL). Sur la config d'origine, un seul des trois a été fonctionnel.

![Verdict ID 8 : 17 événements dans la journée du 09, zéro impliquant brave](img/06-id8-verdict.png)

- **ID 8 : absent, mécanisme qui échappe au déclencheur.** Classiquement associé aux injections, il journalise bien des CreateRemoteThread ailleurs sur la machine (17 dans la journée), mais aucun sur cette injection, alors qu'elle a bien eu lieu : soit un autre mécanisme a démarré le thread distant, soit l'ordre des opérations échappe à cet ID précis. Le maillon le plus célèbre de la technique n'est pas garanti dans les logs.
- **ID 7 : mort par conception, aucune chance dès le départ.** La config SwiftOnSecurity par défaut livre cette section vide (`<ImageLoad onmatch="include">` sans aucune règle) : le fichier le dit lui-même en commentaire, personne ne l'a réactivée. Avec cette config, aucune DLL chargée, légitime ou malveillante, n'est jamais journalisée.
- **ID 10 : fonctionne, mais a failli ne jamais fonctionner.** C'est le seul des trois à avoir laissé une trace sur cette injection, et il a passé 9 jours caché par un bug de configuration (détaillé plus bas).

L'ID 10 vient de la toute première étape de l'injection — ouvrir un handle sur brave, avant même d'allouer de la mémoire ou de créer un thread. C'est précisément pourquoi il reste comme preuve quand l'ID 8, plus tardif dans la séquence, ne se déclenche pas : un powershell d'utilisateur qui ouvre un navigateur avec 0x142A (écriture mémoire et création de thread), avec un CallTrace UNKNOWN.

Ce qui rend ce signal suspect, c'est la nature des droits qu'il contient :

- Légitime (le bruit de fond ci-dessous) : QUERY_INFORMATION / QUERY_LIMITED_INFORMATION — consulter le process, rien de plus.
- Suspect (0x142A) : droits abusifs : CREATE_THREAD + VM_OPERATION + VM_WRITE — le process peut écrire dans la mémoire de brave.exe et y démarrer un thread pour exécuter son code.

![Bruit normal : svchost accède à brave avec des droits limités (0x1400, consultation seule, aucun pouvoir d'écriture), jamais un powershell utilisateur en 0x142A](img/04-id10-baseline-bruit.png)

![Le même bruit côté gpsvc, à 0x1000 (consultation seule) : les niveaux d'accès faibles sont la norme](img/04b-id10-baseline-bruit-gpsvc.png)

**Le succès et l'échec de l'exfiltration de la clé sont noyés dans le bruit.** Que l'appel à `DecryptData` réponde S_OK (succès, 10/12) ou 0x8004A001 (échec d'identification de l'appelant, 9/12), Sysmon montre exactement la même chose : le service d'élévation lancé par services.exe en SYSTEM. Ce lancement ne dit rien du résultat qui se joue à l'intérieur du service, et il se confond avec le bruit normal — ce même service démarre pour des raisons légitimes chaque fois que le navigateur en a besoin. Depuis les seules traces Sysmon, impossible de distinguer une tentative réussie d'une tentative échouée : le log montre qu'il y a eu une injection et un appel au service, mais jamais ce que ce service a répondu. Le SOC voit l'attaque se produire, pas si elle a marché.

![Le service d'élévation de Brave lancé par services.exe en SYSTEM (avec, plus tôt, celui d'Edge au repos)](img/05-activation-com.png)

Après neuf jours, je me suis rendu compte que ma config Sysmon ne journalisait aucun ID 10 : un commentaire XML mal placé — un bug connu de Sysmon — avait rendu la section ProcessAccess muette, sans la moindre erreur au chargement. L'avant-après du correctif se voit d'un coup dans les comptages :

![0 ID 10 en 9 jours, puis l'histogramme du jour de la réparation : 8 événements à 10h, puis 200 à 420 par heure](img/07-quirk-xml.png)

Résultat pour le SOC : la trace la plus directe (le chargement de la DLL) n'est pas active par défaut et nécessite la mise en place de règles supplémentaires, et celle qui reste a été cachée 9 jours par un bug. "Sysmon est installé" ne veut rien dire en soi : il faut vérifier ce qu'il voit vraiment, par le comportement, pas par la lecture du fichier de config — ce write-up en a trouvé plusieurs preuves.

## Conclusion

Contourner AMSI a pris 1h45 et 4 EUR de tokens d'IA avec GLM 5.3. C'est peu cher pour un attaquant, et ça montre qu'il ne faut pas compter sur AMSI comme seule protection.

Ouvrir le coffre ABE a coûté bien plus cher : 16h et 12 EUR de tokens d'IA. Cette différence ne vient pas de la défense elle-même, mais de la question posée à l'IA. Les quatre premiers échecs venaient d'une gestion des pointeurs incorrecte, côté DLL : appeler une vtable COM depuis du code C impose de manipuler soi-même chaque pointeur. Une fois ce point identifié, Deepseek 4.1-Flash a fait tomber trois erreurs en cascade d'un coup (un argument mal placé, un réglage de sécurité manquant, un format de données incorrect), et le coffre a cédé en 30 minutes. Le mur n'était pas dans l'ABE, il était la gestion des pointeurs.

Ce que ce lab retient, au-delà d'ABE : un même code d'erreur répété sur plusieurs variantes est la signature d'un défaut reproduit, pas une preuve de résistance — ça doit faire suspecter son propre outil avant la cible. Et côté détection, même avec un capteur bien configuré, Sysmon voit la tentative d'injection, jamais son issue : le SOC ne peut pas dire, depuis les logs seuls, si un coffre a été ouvert ou non. La détection doit viser la tentative, pas le résultat.

## Ce que j'ai appris

- Patcher AMSI n'a pas été compliqué : 1h45 et 4 EUR avec une IA en man-in-the-loop (GLM 5.3). Mais un patch AMSI va souvent de pair avec un patch d'ETW pour couper les logs, et je n'ai pas fait ça ici.
- Un même échec répété sur plusieurs variantes ne prouve pas que la cible résiste : ça doit faire suspecter le client avant la défense.
- L'ABE n'a jamais cédé sur la cryptographie : la défense repose entièrement sur l'identité de l'appelant, satisfaisable par quiconque exécute du code dans le navigateur.
- J'ai appris à reconnaître les injections mémoire typiques des infostealers, et à m'appuyer sur l'ID 10 Sysmon plutôt que l'ID 8, souvent absent, pour les détecter.
- J'ai appris à ne pas me fier à une configuration Sysmon "prête à l'emploi" : elle a montré des trous de couverture tout au long de ce write-up.
- J'ai appris à ne pas lâcher le morceau : reposer les bases théoriques avec une nouvelle IA, plutôt que de continuer à itérer sur les mêmes paramètres, a débloqué la situation.
- J'ai appris les différentes couches de l'App-Bound Encryption et comment elles interagissent entre elles.
