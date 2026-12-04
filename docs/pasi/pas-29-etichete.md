# Pas 29 (etichete) — Escalate / Drop / Investigate + aprobarea feedback-ului

Ramura `faza-29-etichete` (din `faza-29-baza`). Anuleaza decizia din pas-27 ("Ce NU s-a adus": trei
etichete si aprobarea feedback-ului), la cererea omului din 2026-12-04.

**POARTA DATORATA**: schimbarea atinge calea de verdict (pasul 2 si pasul 3 ai cascadei, motivele noi de
escaladare, gravitatea cazului). Harness-ul de regresie nu poate rula fara tinte; inainte de a porni
cascada in `on` cu modele antrenate pe trei decizii, harness-ul trebuie rulat de om.

## Ce s-a facut

- **Deciziile** (`elasticlab/contracts/learning.py`): `Decision` = `escalate` / `drop` / `investigate`;
  `Approval` = `pending` / `approved` / `rejected`. Traducerea e determinista si sta intr-un singur loc
  (`to_decision`, `decision_value`, `is_drop`); etichetele vechi `attack` / `benign` se citesc ca
  `escalate` / `drop` peste tot (documente, voturi, artefacte, API, configurarea surselor externe), fara
  rescrierea indexului. Valorile scrise de acum sunt cele noi.
- **Consensul pe trei decizii** (`core/buckets.py`): cel mai votat castiga; egalitate in varf fara Drop
  (escalate = investigate) -> `investigate`; egalitate in varf cu Drop -> `tie` (nedecis, trece la
  model, ca inainte). Decizia asteptata (override) ramane finala. Se scriu `votes_escalate`, `votes_drop`,
  `votes_investigate`, `pending_votes` si, pentru cititorii vechi, `votes_attack` (= escalate) si
  `votes_benign` (= drop).
- **Clasificatorul** (`core/classifier.py`): format nou `nb-categorical-v2`, K clase (escalate, drop si
  investigate doar daca exista exemple). Pe etichete binare da EXACT predictiile formatului vechi
  (testat); artefactele `nb-categorical-v1` (attack / benign) raman valabile. Drop se propune doar daca
  P(drop) >= `benign_close` si grupul nu e outlier; altfel, daca P(nu drop) >= `attack_likely`,
  `investigate` (cand P(investigate) > P(escalate)) sau `attack`; altfel `uncertain`.
- **Controlorul** (`core/controller.py`): cel putin la fel de strict pentru Drop. Nou: un model care
  inchide un grup etichetat `investigate` la validare nu e activat (`closed_investigate`), `not_worse`
  il compara, iar o eticheta umana `investigate` (sau un vot `escalate` / `investigate` inca in asteptare)
  pe un grup inchis de cascada retrogradeaza modelul activ. Minimul de 50 etichete ramane pe escalate si
  pe drop (investigate nu inlocuieste escalate).
- **Metricile pe trei clase** (`core/feedback_stats.py`, `tier3/learning.py`): `system_decision`,
  `confusion3` (matrice 3x3, precizie / recall / F1 pe clasa, acuratete), `class_precision` (precizie +
  limita Wilson + n); `pipeline_metrics` adauga `decisions` si `decision_precision` (in documentul
  soc-metrics `type=cascade_metrics`). Matricea binara veche ramane (investigate = "nu drop").
- **Aprobarea** (`FEEDBACK_APPROVAL=off|on`, implicit off): cu `on`, votul pleaca `pending` si nu
  conteaza (consens, antrenare, metrici) pana il aproba un administrator (LABEL_UI_ADMINS) diferit de
  votant. Respins = nu conteaza; ramane votul anterior al omului, daca exista. Urma: pe vot
  (`approval`, `reviewed_by`, `reviewed_at`, `review_notes`), in `approval_log` pe grup (ultimele 100) si
  in soc-learning-audit (`type=feedback_approval`).
- **Interfata**: trei butoane (Escalate / Drop / Investigate) in lista si pe grup, decizia asteptata cu
  trei butoane, pagina `/approvals` (coada + ultimele revizuiri) in modulul nou
  `elasticlab/apps/label_ui_approvals.py`, pagini de pipeline cu matricea 3x3 si precizia Wilson pe clasa.
  Anti-ancorarea ramane: decizia sistemului si istoricul voturilor apar doar dupa votul tau.
- **API Arcanna** (`/api/v1/jobs/{job}/labels`, `/api/v1/buckets/.../feedback`, antet `x-arcanna-api-key`):
  intoarce `["escalate","drop","investigate"]`, accepta cele trei (orice majuscule) si `attack` / `benign`.
  Raspunsul la feedback are `feedback` (decizia scrisa) si `approval` (null sau `pending`).
- **Sursa externa** (`tier1/decision_source.py`): valorile mapate pot fi si `escalate` / `drop` /
  `investigate`; `values` din `config/pipelines.yml` nu se traduce la incarcare, deci hash-ul sursei ramane
  acelasi.
- **Gravitatea cazului** (`store/cases.py`): motivele escalate dau cel putin `high`, cele investigate cel
  putin `medium`; gravitatea nu coboara niciodata.
- `deploy/install.sh` (admin): `PUT soc-buckets/_mapping` pentru cele patru numaratori noi.

### Tabelul deciziilor

| Decizie | Eticheta veche | Pasul 2 (consensul grupului) | Pasul 3 (modelul) | Motiv de escaladare | Gravitate minima | Echivalent verdict |
|---|---|---|---|---|---|---|
| drop | benign | inchide (`would_close`, aplicat doar cu cascada `on` si fara esantion de control) | `benign` >= benign_close, nu outlier -> inchide | — | — | benign inchis |
| escalate | attack | escaladeaza | `attack` | `bucket_labeled_attack` / `model_attack_likely` | high | suspicious / malicious |
| investigate | — | escaladeaza | `investigate` (nou) | `bucket_labeled_investigate` / `model_investigate_likely` (noi) | medium | undetermined (sau benign escaladat) |
| tie / none | — | trece la pasul 3 | — | — | — | — |

Doar Drop inchide. Escalate si Investigate trimit la om; Investigate pastreaza semantica "nedeterminat".
Verdictul la nivel de caz (`ground_truth` in verdicts-history) ramane binar (attack / benign);
`escalate` / `drop` sunt acceptate ca nume, `investigate` nu (nu e un adevar despre caz).

### Functia de precizie (pentru agentul 2, autonomie castigata)

```python
# elasticlab/tier3/learning.py
pipeline_class_precision(es, pipeline: str, decision: str = "drop", *, days: int = STATS_DAYS,
                         cascade_only: bool = False, now: datetime | None = None) -> dict
# -> {"decision", "n", "correct", "precision", "wilson_lower", "wrong": {alta_decizie: nr},
#     "pipeline", "days", "cascade_only", "cases", "truncated"}

# elasticlab/core/feedback_stats.py (pura)
class_precision(pairs, decision="drop", z=stats.WILSON_Z) -> dict
# pairs = [(eticheta_omului, decizia_sistemului)]; perechile fara una din ele sunt ignorate
```

`n` = cazuri decise `decision` de sistem si etichetate de om (ground_truth pe caz, altfel decizia finala
a grupului). Pentru Drop, o eticheta umana `investigate` conteaza ca GRESEALA. `precision` /
`wilson_lower` sunt `None` cand `n` = 0. `cascade_only=True` masoara doar inchiderile cascadei (pasii
2-3), nu si verdictele LLM. Exceptiile ES se propaga: fara masuratoare = fara autonomie.

## Decizii (si alternativa respinsa)

1. **Citire cu traducere, fara rescrierea indexului.** Respins: migrare in masa a soc-buckets (scrieri
   conditionate pe mii de documente, risc la rollback, fara castig).
2. **Egalitatea escalate = investigate -> investigate**, nu `tie`. Ambii oameni vor un om pe caz; `tie`
   ar fi trimis grupul la model, care l-ar fi putut inchide. Egalitatea cu Drop ramane `tie` (ca inainte).
3. **Modelul pe K clase, cu aceeasi formula pe doua clase.** Respins: un al doilea model binar
   "investigate vs rest" (doua artefacte, doua validari, praguri noi).
4. **Pragurile existente, nu praguri noi pentru investigate.** Drop are aceeasi poarta (benign_close +
   outlier); investigate e doar o eticheta a ramurii care escaladeaza oricum.
5. **Votul in asteptare declanseaza retrogradarea imediat** (directia sigura); aprobarea nu poate
   intarzia oprirea unui model care inchide atacuri.
6. **Patru ochi la aprobare** (administratorul nu-si aproba propriul vot). Respins: auto-aprobare pentru
   administratori (ar face fluxul formal). Consecinta: cu `on` trebuie cel putin doi oameni in
   LABEL_UI_ADMINS. Decizia asteptata (override) ramane imediata: e deja actul unui administrator.
7. **Rutele noi intr-un modul nou** (`label_ui_approvals.py`), inregistrat cu o singura linie in
   `label_ui.py`. Respins: inca ~150 de linii in label_ui.py (fisier comun).
8. **Coada de aprobare** cauta pe `pending_votes >= 1` si, de rezerva, pe `labeled_at` (merge si fara
   mapping-ul nou si pe documente scrise inainte de el).

## Cum se activeaza

- Cele trei decizii: automat, odata cu codul (fara configurare). Modelele vechi raman active.
- Aprobarea: `FEEDBACK_APPROVAL=on` in `~/lab/soc.env` si restart `soc-label-ui`. Alta valoare decat
  off / on opreste interfata la pornire (cod 2). Inainte: cel putin doi administratori in
  `LABEL_UI_ADMINS` (altfel nimeni nu poate aproba voturile administratorului unic).

## Ce face OMUL pe gazde (comenzi NEexecutate)

Pe es-node-1, dupa integrarea ramurii in ~/lab:

```bash
# 1. mapping-ul nou pe soc-buckets (aditiv, idempotent), INAINTE de codul nou — fie prin pasul admin
#    din install.sh (contul elastic, ca la fazele anterioare):
LAB=~/lab bash <worktree>/deploy/install.sh admin
# fie direct, cu contul elastic:
curl -s -u elastic -X PUT "$ES/soc-buckets/_mapping" -H 'Content-Type: application/json' -d '{"properties": {
  "votes_escalate": {"type": "integer"}, "votes_drop": {"type": "integer"},
  "votes_investigate": {"type": "integer"}, "pending_votes": {"type": "integer"}}}'
# 2. codul nou in interfata si in invatare
sudo systemctl restart soc-label-ui
# (soc-learn / soc-tier3 / orchestratorul iau codul nou la urmatoarea rulare / restart)
# 3. optional, aprobarea feedback-ului (dupa ce exista cel putin doi administratori)
#    in ~/lab/soc.env: FEEDBACK_APPROVAL=on
sudo systemctl restart soc-label-ui
# 4. verificare
journalctl -u soc-label-ui -n 50 --no-pager
```

Inainte de cascada `on` cu un model antrenat pe trei decizii: harness-ul de regresie (poarta datorata).

## Riscuri

- **Rollback la codul vechi dupa voturi noi**: codul vechi nu recunoaste `escalate` / `drop` /
  `investigate` (sare peste ele, iar la urmatorul vot le pierde din consens); manifestul de modele cu
  campurile noi (`labels_investigate`, `closed_investigate`) nu trece de parserul vechi (extra=forbid)
  si artefactele `nb-categorical-v2` sunt refuzate. Toate duc spre directia sigura (escaladare / pasul
  tier3 esuat), dar un rollback cere si revenirea manifestului. Dedus, netestat pe codul vechi rulat.
- verdicts-history nu pastreaza flagul de escaladare; decizia sistemului la pasul 4 se deduce din
  `classification` + `proposed_action` (aceeasi regula ca `labeling.is_flagged`).
- `ops/kibana_tags.py` (zona agentului 2) nu e schimbat: motivele investigate primesc eticheta
  "atac-probabil" in Kibana.
- Fara mapping-ul nou, coada de aprobare scaneaza dupa `labeled_at` (cele mai noi 500); un vot pending
  mai vechi decat atat nu apare in coada (pagina spune cand e trunchiata).
- Voturile isi pastreaza starea cand se schimba flagul: dupa `on` -> `off`, voturile `pending` raman
  necontate pana la aprobare (pagina /approvals ramane accesibila).
- Pagina unui verdict (nu a unui grup) ramane binara (ground_truth).
- Un model antrenat cu investigate are probabilitatile impartite pe trei clase; pe aceleasi date poate
  propune Drop mai rar (mai multe `uncertain`) — dedus din teste, efect pe date reale nemasurat.

## Teste

Nou: `tests/test_etichete_faza29.py` (69 de teste: traducere, consens, compatibilitate cu documente /
voturi / artefacte / surse vechi, calea de verdict, clasificator, controlor, metrici 3x3 + Wilson,
precizia pe pipeline, aprobarea la scriitor si in interfata, API). Teste existente adaptate (valorile
scrise sunt acum decizii; comportamentul de siguranta e acelasi):
`test_cascada_adversar` (artefactul scris de mana e `nb-categorical-v1`), `test_controlor`,
`test_invatare_nucleu` (`class_counts` pe escalate / drop), `test_controlor_adversar`, `test_scriitor`,
`test_feedback_stats`, `test_masurare`, `test_label_ui_grupuri`, `test_label_ui_arcanna` (`Drop` e acum
eticheta valida, `Exploit` ramane 400), `test_verificare_finala` (eticheta `drop`),
`test_label_ui_productie` (ruta noua de aprobare in lista rutelor cu CSRF).

## De adaugat in documentatie

- README, sectiunea label_ui: "Etichetele sunt Escalate / Drop / Investigate (attack / benign raman
  acceptate). Doar Drop inchide; Escalate si Investigate trimit la om. Cu FEEDBACK_APPROVAL=on votul
  asteapta aprobarea altui administrator in /approvals."
- README, variabile: `FEEDBACK_APPROVAL=off|on` (implicit off).
- CLAUDE.md, principii: "Un vot `pending` sau `rejected` nu conteaza nicaieri; self-approval interzis.
  Doar Drop poate inchide. Investigate = nedeterminat, escaladeaza."
- DE_FACUT: tag Kibana separat pentru motivele investigate (agentul 2); harness-ul pe modele v2;
  migrarea optionala a etichetelor vechi (nu e necesara).
