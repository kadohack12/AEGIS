# AEGIS — Sentinel Audit

> Autonomous security auditing, bounded by scope and authorization.

AEGIS est un moteur d'audit de sécurité autonome. Il explore, teste et
documente une cible **uniquement** dans le périmètre qui lui a été
explicitement accordé, et refuse tout ce qui sort de ce périmètre.

Le projet part d'un constat simple : un scanner autonome est facile à écrire,
un scanner autonome **dont on peut prouver qu'il n'a pas dépassé son mandat**
est difficile. AEGIS est construit autour de cette contrainte.

## Principes

1. **Scope d'abord.** Aucune action sans un fichier de périmètre signé
   (domaines, CIDR, URLs, méthodes autorisées, fenêtre de temps).
2. **Refus par défaut.** Ce qui n'est pas explicitement autorisé est interdit.
   Pas de liste noire, seulement une liste blanche.
3. **Traçabilité.** Chaque action réseau est journalisée : cible, outil,
   horodatage, décision d'autorisation, résultat.
4. **Lecture avant écriture.** Les modules destructifs ou intrusifs sont
   désactivés tant qu'ils ne sont pas demandés nommément.
5. **Rapport honnête.** Chaque constat indique sa preuve, sa sévérité et sa
   limite de confiance.

## État

Le dépôt est en cours d'initialisation : la charte ci-dessus est la référence,
les modules seront ajoutés progressivement.

## Avertissement

AEGIS ne doit être utilisé que sur des systèmes que vous possédez ou pour
lesquels vous disposez d'une autorisation écrite. L'utilisateur reste
responsable de son usage.
