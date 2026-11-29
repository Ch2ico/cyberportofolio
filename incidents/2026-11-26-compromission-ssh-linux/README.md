# Incident Linux : compromission SSH d'un poste de travail, de l'alerte à l'éradication

**Outils :** Kali (hydra), Wazuh 4.14, auditd, OPNsense

> Heures en UTC. Le tableau de bord Wazuh affiche l'heure de Paris (UTC+1 en novembre). Le lab, la détection et la méthode de baseline sont décrits dans [Homelab SOC : le lab et la méthode des incidents](../../homelab/lab-et-methode/).

## Contexte

Cet incident oppose deux machines de mon homelab : Kali (10.0.20.135), l'attaquant, et un portable Ubuntu de test (10.0.30.20), la victime. Les IOC nécessaires à la reconstitution de l'attaque sont remontés par mon SIEM Wazuh, que j'ai mis en place lors de mon dernier write-up, [Détecter un brute force NTLM avec Wazuh](../../homelab/wazuh/).

Le poste « victime » avait deux faiblesses créées pour l'analyse : le compte jmartin avec un mot de passe faible, joignable en SSH, et une règle sudo qui lui permet de lancer `find` en root sans mot de passe.

## L'alerte et la qualification

Dans le SIEM Wazuh, l'attaque commence par une série d'échecs d'authentification SSH sur jmartin, à quelques millisecondes d'intervalle (Brute Force). Dans auth.log, j'ai compté 7961 échecs sur ce compte, tous depuis 10.0.20.135.

![Alertes Wazuh du brute force SSH (heure de Paris)](img/01-alertes-brute-force.png)

Les échecs sont suivis d'une connexion réussie sur le même compte, depuis la même adresse. C'est un vrai positif : le mot de passe a été trouvé. Cette connexion est le point de départ de mon enquête sur le poste compromis.

![Connexion SSH réussie sur jmartin (heure de Paris)](img/02-connexion-reussie.png)

## Ce que l'attaquant a fait

La première étape a été de reconstruire la chronologie avec les alertes Wazuh, auth.log, le journal d'auditd et les dates des fichiers. Ceci permet d'avoir une idée globale de l'attaque et de définir un cadre d'enquête.

| Heure (UTC) | Action | Technique |
| --- | --- | --- |
| 17:52 | Début du brute force SSH sur jmartin avec hydra | T1110.001 |
| 18:46 | Mot de passe trouvé. Session interactive à 18:52 | |
| 19:15 | `sudo find` avec l'option `-exec /bin/sh` : shell root | T1548.003 |
| 19:30 | Création d'un compte caché, evildude, ajouté au groupe sudo | T1136.001 |
| 19:43 | Clé SSH de l'attaquant ajoutée dans authorized_keys de jmartin | T1098.004 |
| 19:54 | Service systemd network-helper : shell root renvoyé vers Kali sur le port 4444 | T1543.002 |
| 20:10 | Copie du fichier secrets.txt vers Kali par scp | T1048 |

![hydra trouve le mot de passe de jmartin (Kali, mot de passe de test du lab)](img/03-hydra.png)

Le shell renvoyé s'est fermé à 20:15 et la session SSH de jmartin à 20:25. Aucune connexion par la clé déposée n'apparaît dans auth.log.

![Escalade de privilèges par sudo find](img/04-sudo-find-root.png)

## La réponse

**Confinement.** Sur OPNsense, j'ai ajouté des règles de pare-feu pour bloquer Kali (attaquant) en entrée et en sortie. Toujours sur OPNsense, j'ai supprimé les connexions déjà établies pour m'assurer que toutes les connexions passent désormais par les règles de confinement. Sur le portable, j'ai verrouillé et expiré les comptes jmartin et evildude, ce qui m'assure un blocage des connexions par mot de passe ainsi que des connexions SSH par clé. Enfin, j'ai désactivé le service qui servait de porte dérobée.

**Préservation.** Avant toute suppression, j'ai archivé les preuves (journaux, fichiers de comptes, service, clés) et calculé une première empreinte SHA-256. Une fois les archives copiées sur mon PC fixe, j'ai calculé une deuxième empreinte SHA-256. Une fois les empreintes comparées et identiques, les preuves sont intactes.

![Empreintes SHA-256 des deux archives de preuves, recalculées sur le PC fixe](img/05-sha256-archives.png)

**Éradication.** J'ai supprimé la clé SSH, le service, le compte evildude, la copie de secrets.txt et les traces de Kali dans known_hosts de root.

**Preuve.** J'ai relancé le script de baseline et comparé le relevé à la référence d'avant l'incident avec `diff -r`. Chaque écart restant est rattaché à une cause bénigne.

![diff -rq entre la référence d'avant l'incident et le relevé après éradication : 4 fichiers différents, tous expliqués (Kali)](img/06-diff-eradication.png)

Une fois toutes les causes vérifiées, j'ai désactivé les règles de confinement, puis vérifié depuis Kali que le port SSH du portable répondait de nouveau.

## Volet RGPD

Le fichier secrets.txt contient des données personnelles (fictives ici). Sa copie chez l'attaquant est une violation de données personnelles. En entreprise : notification à la CNIL sous 72 h après sa découverte, information des personnes vu le risque élevé, inscription au registre interne.

## Limites

- J'ai éteint les machines le soir de l'attaque, avant le confinement. Le shell renvoyé et la session SSH étaient déjà fermés, mais la mémoire et l'état à chaud sont perdus. En entreprise, on isole sans éteindre.
- Mes règles auditd ne tracent que le lancement des programmes prévus par le scénario (ici scp). Les autres commandes passées dans le shell renvoyé ne sont pas journalisées.

## Ce que j'ai appris

- Une chronologie précise donne la fenêtre de l'attaque, qui permet de chercher les fichiers modifiés pendant cette période et de garder une analyse efficiente de la machine.
- Comme attaquant, j'ai déguisé evildude en compte système (uid 997, commentaire « system account », home /nonexistent). Comme analyste, je l'ai repéré grâce à trois éléments absents d'un vrai compte de service : un mot de passe, un shell et le groupe sudo.
- Un service systemd est une persistance discrète : il se relance à chaque démarrage et donne un accès root à la machine.
