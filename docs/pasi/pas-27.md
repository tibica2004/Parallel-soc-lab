# Pasul 27 — apropierea de Arcanna (interfata, statistici, API)

Ramura `faza-27-apropiere-arcanna`, pornita din `faza-24-decizie-invatata` (2026-12-02). Cererea
omului: aplicatia sa semene cat se poate cu Arcanna. Mecanismul (pipeline-uri, puncte de decizie,
grupuri, feedback, consens, model, cascada, controlor) exista din faza 24; aici se aduce ce lipsea
din ce VEDE si FACE omul in Arcanna, fara sa se atinga calea de verdict.

Comparatia e facuta cu documentatia publica docs.arcanna.ai, versiunea 1.96 (23 noiembrie 2026).

## Ce nu s-a schimbat (verificat)

- cascada, podelele, politicile, promptul: neatinse (`prompt_set=23664c93b9cd`, la zi);
- nimic rulat pe hosturi; niciun indice, mapping sau cheie noua (soc-buckets are `dynamic: false`,
  campurile noi stau doar in `_source`);
- teste: 1691 inainte, **1708** dupa (17 noi), 1 sarit; import-linter 8/8.

## Ce s-a adus

| Arcanna | Aici | Cod |
|---|---|---|
| lista "AI Pipelines" | `/pipelines`: stare model, grupuri, alerte, decizii, baza de cunostinte, acuratete, timp economisit | `apps/label_ui.py`, `templates/label_ui.html` |
| "Overview" (time saved, changed vs confirmed, accuracy, F-score, confusion matrix) | `/p/{id}`: indicatori, matricea de confuzie, precizie/recall/F1 pe clasa, pasii cascadei | idem; cifrele: `core/feedback_stats.py` + ultimul `cascade_metrics` din soc-metrics |
| model history + rollback | tabelul modelelor cu stare si validare; "Revino la acesta" (doar la un model care a mai fost activ) | `POST /p/{id}/rollback` -> `tier3.learning.rollback_cmd` (aceeasi comanda ca `tier3.py --model-revenire`) |
| butonul "Train AI model" | "Antreneaza acum" | `POST /p/{id}/train` -> `learning.run` (aceeasi rulare ca cea orara) |
| "Automatic train blockers" | "Inainte de o reantrenare": prea putine decizii noi, decizii schimbate in baza de cunostinte, egalitati, acord slab | `feedback_stats.retrain_blockers` (informativ) |
| bucket_state (New / Analyzed / In KB / Analyzed with updates) | starea grupului fata de modelul curent | `feedback_stats.bucket_state` |
| filtre in pagina Feedback | `/buckets?view=queue|decided|all` (+ `pipeline=`) | `store/buckets.listing` |
| AGS (Analyst Agreement Score) | acordul analistilor pe grup | `feedback_stats.agreement_score` |
| ACS (Analyst Consistency Score), "Team statistics" | tabelul analistilor, distributia acordului, acoperirea | `feedback_stats.analysts`, `agreement_distribution`, `coverage` |
| "Expected decision" (overwrite, doar Admin) | decizia asteptata pe grup, doar administratori | `POST /b/{id}/override`, `labeling.build_bucket_override`, `writer.set_bucket_override` |
| "AI explainability" (evenimente similare antrenate) | explicatia deciziei: greutatea fiecarui punct de decizie + cele mai apropiate grupuri invatate | `classifier.predict` pe modelul curent, in pagina grupului |
| praguri de incredere 0-59 / 60-100 | numarul de grupuri cu incredere sub 60 | `feedback_stats.CONFIDENCE_HIGH` |
| API `/api/v1/jobs`, `/jobs/{id}`, `/jobs/{id}/labels`, `/jobs/{id}/train`, `/api/v2/metrics/job`, antetul `x-arcanna-api-key` | aceleasi cai (job = pipeline), acelasi token ca API-ul din faza 24 | `apps/label_ui.py` |
| feedback si rezultat pe eveniment (`/events/{job}/{event}`) | pe GRUP: `GET /api/v1/buckets/{job}/{bucket}`, `PUT .../feedback` | idem |

## Decizii (si alternativa respinsa)

1. **Decizia sistemului ramane ascunsa pana la votul omului**, si in vederile noi (coloana "Sistem"
   arata "ascuns" pe grupurile nevotate de omul curent). Arcanna o arata de la inceput. Respins:
   afisarea ei; ar ancora eticheta, iar etichetele sunt singurul adevar al antrenarii (L3).
2. **Administratorii**: `LABEL_UI_ADMINS="nume,nume"`. Cu parola unica (fara `LABEL_UI_USERS`) singurul
   om, "operator", e si administrator. Antrenarea la cerere, revenirea si decizia asteptata cer
   administrator + CSRF. Respins: orice om autentificat (revenirea schimba modelul activ).
3. **Decizia asteptata e tot eticheta umana** (L2/L3): o construieste doar `eval/labeling.py`, cu
   omul din sesiune; voturile raman neatinse, votul majoritar se pastreaza in `consensus_votes`,
   istoricul in `override_history`. Un vot nou nu o rastoarna. Pusa "attack" pe un grup inchis de
   cascada cere aceeasi retrogradare imediata ca votul.
4. **Formulele AGS si ACS sunt ale noastre** (documentatia Arcanna nu le da): AGS = voturile
   majoritatii / toate voturile; ACS = voturile omului care coincid cu decizia finala, doar pe
   grupurile decise de cel putin doi oameni sau printr-o decizie asteptata.
5. **Timpul economisit** = cazurile inchise de cascada x `SOC_MINUTES_PER_CASE` (implicit 10). Cat
   cascada e in umbra sau oprita, e 0: nu se numara inchideri care nu au avut loc.
6. **Revenirea din interfata nu ocoleste controlorul**: e comanda existenta, iar controlorul
   retrogradeaza modelul la urmatoarea rulare daca un declansator se aplica.
7. **API-ul pe eveniment e pe grup**, iar omul e cel al tokenului; un camp ca `cortex_user` din
   cerere e ignorat (altfel oricine cu token ar vota in numele altcuiva).

## Ce NU s-a adus, si de ce (decizia omului)

> **Nota 2026-12-04 (faza 29).** Omul a revenit asupra a trei puncte de mai jos: trei decizii
> (Escalate / Drop / Investigate), aprobarea feedback-ului si post-decizia care inchide alerta in
> Kibana au fost aduse in faza 29, in spatele unor comutatoare cu implicit off (`FEEDBACK_APPROVAL`,
> `AUTONOMY_AUTO_CLOSE`) si cu poarta datorata. Vezi `docs/pasi/pas-29.md`,
> `pas-29-etichete.md` si `pas-29-autoinchidere.md`. Restul listei ramane valabil.

- **Trei decizii (Escalate / Drop / Investigate) si etichete definite de om.** Aici sunt doua
  (attack / benign), iar L2-L4, clasificatorul si controlorul sunt scrise pe ele. A treia clasa
  schimba calea de verdict -> cere poarta.
- **Aprobarea feedback-ului** (Pending / Approved / Rejected). Cu unul-doi oameni nu aduce nimic;
  consensul si decizia asteptata acopera cazul.
- **Post-decizia care inchide alerta in Kibana** sau ii schimba campuri. Azi se pune doar eticheta
  `soc-decizie:*`; schimbarea starii alertei e actiune -> principiul 4 si regula cu aprobarea.
- **Alegerea punctelor de decizie din interfata, Flows, Code Block.** Aici punctele de decizie sunt
  cod revizuit, in git (`config/pipelines.yml`, catalog inchis); cod Python scris din browser si
  rulat pe fiecare alerta contrazice principiile 2 si 3.
- **Pipeline-ul pe eveniment (ECDI), analiza cauzei (RCA), pipeline-ul de automatizare.**
- **AI Assistant, Agentic Workflows, RAG, MCP, Ontology Graphs.** Rolul lor il au Tier 2 si Tier 3;
  un asistent cu unelte in interfata e alta faza.
- **Retea neuronala.** Ramane Bayes naiv categorial + vecini (determinist, explicabil, fara pickle;
  pas-24, decizia 1).

## Riscuri

- Paginile noi citesc `soc-metrics` cu cheia de invatare (are citire din faza 24). Fara acea cheie
  sau fara documente `cascade_metrics`, ansamblul arata restul cifrelor si spune ca lipsesc.
- `/p/{id}` citeste pana la 2000 de grupuri pe pipeline la fiecare afisare. Peste atat, cifrele de
  acoperire sunt pe cele mai recente 2000.
- Revenirea si antrenarea din interfata scriu in `data/models`: procesul label_ui trebuie sa aiba
  drept de scriere acolo (ca `tier3.py`).
- Nerulat pe date reale: faza 24 nu e aplicata pe es-node-1 (soc-buckets nu exista inca), deci
  paginile au fost verificate doar prin teste.

## Aplicare

Nimic de instalat in plus. Dupa instalare (`deploy/install.sh`, README.md), interfata ruleaza ca serviciu
(`soc-label-ui`) sau de mana (`python3 label_ui.py`); optional in mediu: `LABEL_UI_ADMINS`, `SOC_MINUTES_PER_CASE`.
