# results/ — rezultatele de referinta

Aici stau DOAR rularile citate ca dovada in documentatie. Iesirile rularilor noi sunt ignorate de git
(`.gitignore`); una care devine referinta se adauga explicit (`git add -f results/<fisier>`) si se trece
in tabelul de mai jos. Rularile intermediare pe faze (72 de fisiere) au fost scoase pe 2026-12-02; raman
in istoricul git (`git log --diff-filter=D --name-only -- results/`).

Portile NU se pot reface acum: genereaza atacuri reale pe web-prod, sters pe 2026-11-26 (README.md, "Limitari").

| Fisiere | Ce arata | Citat in |
|---|---|---|
| `faza22-rep2-{dev,validation}-2026-11-17-1328.txt` | ultima poarta pe codul din productie (faza 22, 80a867c, prompt_set 23664c93b9cd): dev recall 8/8 cu 2 FP din 6, validare recall 4/4 cu 0 FP | `docs/pasi/stare.md` |
| `determinism-2026-11-17-1306.txt` | determinism: 40/40 verdicte identice | `docs/pasi/stare.md` |
| `poarta-d255ce3-{dev,validation,injection}-2026-11-17-1144.txt` | poarta regulii asimetrice Tier 2 (respinsa: FP in regresie, regula scoasa) | `docs/pasi/stare.md`, `docs/pasi/de-facut-2026-11.md` |
| `poarta-final-{fast,dev,val,inj}-2026-11-02-1549.txt` | poarta de la sfarsitul planului 0-day (82feeb4): fast 4/4, dev recall 8/8 cu 2 FP cunoscute, validare 8/8, injectie 4/4 | `CLAUDE.md` (cifrele de referinta) |
| `gate-scenarios*-2026-11-0*.json` | aceleasi porti ca document (`eval/gate_metrics.py`): TP/FN/TN/FP, commit, prompt_set | `docs/plann.md` A5 |
| `poarta3-{fast,dev,val,0day}-2026-11-02-0706.txt` | poarta pasului 3, cu singura rulare a scenariului 0-day (1/1) | `docs/pasi/stare.md` |
| `prompt-injection-2026-11-02-1147.json` | suita de injectie: 48 de cazuri, 42/42 identice, 40/40 malitioase pastrate | `docs/pasi/stare.md` |
| `ablatie-2026-10-13-0245.txt`, `ablatie-alerte-2026-10-13-0539.json`, `ablatie-reluare-faza14-2026-10-19-1527.txt` | studiul de ablatie A-D al Tier 1 (rularea, alertele salvate pentru `python -m elasticlab.eval.ablation --alerte`, reluarea pe qwen3:14b) | `docs/faze.md` |
| `ab-faza7-2026-10-12-0347.txt` | rata de acord intre investigatorii A si B | `experiments/ab_agreement.py`, `docs/faze.md` |
| `fast-redsage-2026-10-05-*.txt`, `fast-qwen-2026-10-05-0424.txt` | comparatia RedSage 8B / Qwen3 14B pe calea rapida | `docs/pasi/stare.md` |
| `dev-faza1-2026-10-09-0534.txt`, `fast-faza1-2026-10-09-0534.txt` | referinta de la inceputul fazelor | `docs/faze.md` |
| `migrare-{fast,val,dev}-2026-10-26-*.txt` | portile dupa mutarea pe OpenStack | `docs/migrare.md` |
| `ghiduri-{fast,dev}-2026-11-03-*.txt`, `completari-fast-2026-11-04-1424.txt` | portile dupa ghidurile de investigatie si dupa completarile pasului 13 | `docs/pasi/stare.md`, `docs/pasi/pas-13-completari.md` |
| `static-v2-eval-2026-11-02-0841.txt` | re-triajul static v1 -> v2: modelul nu inchide rezultate (motivul pentru `STATIC_USE_MODEL=0`) | `docs/pasi/pas-02.md`, `elasticlab/extras/static_triage.py` |

Lipseste din depozit: poarta fazei 22 din 2026-11-17 08:16 (fast 4/4, dev 8/8 cu 1 FP, validare 8/8,
injectie 4/4, suita 48/48). Fisierele `faza22-*-2026-11-17-0816.txt` au ramas in `~/lab/results/` pe
es-node-1, neurmarite; cifrele sunt notate in `docs/pasi/stare.md`.
