# Pasul 31 — mutarea SOC-ului de pe es-node-1 pe Srv-AISOC (2026-12-07)

Operare, fara schimbari de cod. SOC-ul (aplicatia: orchestratorul, interfata de etichetare, timerele
Tier 3 / invatare / sonde) ruleaza din 2026-12-07 pe **Srv-AISOC**, cu codul fazei 30 (main @ 59ce66c).
Pe **es-node-1** raman doar Elasticsearch + Kibana 9.5.1 (Docker) si Fleet Server. Motivul: SOC-ul
in segmentul lui (soc-net), separat de SIEM si de tinte, ca in arhitectura tinta a laboratorului.

## De ce nu un volum clonat

- Discul lui es-node-1 are 160 GB; Cinder refuza volume din imagini atat de mari ("exceeds available
  space", 2026-11-26), iar clona ar fi adus si Elasticsearch / Kibana / Docker.
- Srv-AISOC are 2 vCPU / 4 GB / 20 GB: nu incape Elastic (~9 GB RAM), dar incape aplicatia
  (orchestrator ~130 MB, label_ui ~70 MB RSS).
- Aplicatia e mica: codul din git, venv-ul refacut din `requirements.lock`, `data/` (~80 MB),
  `soc.env` / `env.sh`, `soc/` si rezultatele portilor (`results/`, fisierele neurmarite).

## Adresele

| Gazda | IP | Rol |
|---|---|---|
| Srv-AISOC | 192.168.40.10 (soc-net, fara IP flotant) | SOC-ul: soc-orchestrator, soc-label-ui, soc-llm-tunnel, 14 timere |
| es-node-1 | 192.168.10.121 (flotant 172.30.6.106) | Elasticsearch :9200, Kibana :5601, Fleet Server :8220, soc-fw |
| GPU | 172.30.6.231 | Ollama qwen3:14b; Srv-AISOC iese spre el prin router1 ca 172.30.6.47 |

`soc.env` pe Srv-AISOC: `ES_URL=http://192.168.10.121:9200`, `KIBANA_URL=http://192.168.10.121:5601`,
`FLEET_STATUS_URL=http://192.168.10.121:8220`, `LABEL_UI_HOST=127.0.0.1` (la fel in `env.sh`).
Pasii `install.sh` pe Srv-AISOC cer `ES_URL_ADMIN=http://192.168.10.121:9200` si
`KIBANA_URL_ADMIN=http://192.168.10.121:5601` (implicit `localhost`).

## Ce s-a facut (in ordine)

1. Security groups: `soc-app` 22 din 192.168.10.121 (SSH prin es-node-1); `es-sg` 9200, 5601, 8220 din
   192.168.40.10/32.
2. es-node-1, `/etc/soc/soc-fw.nft` (omul, sudo, cu `deploy/soc-fw-apply.sh`): 192.168.40.10 in
   `es_clients_v4` (9200, Docker forward), in regula 5601 din `forward_guard` si o regula 8220 in `input`.
   Aceeasi schimbare e acum in `deploy/es-node-1/soc-fw.nft`.
3. Srv-AISOC (omul, sudo): `git python3-venv autossh rsync`, utilizatorul `tiberiu` (unitatile au
   `User=tiberiu` si `/home/tiberiu/lab`), cheia omului in `authorized_keys`. Pe elastic-lab:
   `Host Srv-AISOC` cu `ProxyJump es-node-1`.
4. es-node-1 (omul, contul elastic): `~/lab-final` adus pe main (59ce66c), apoi
   `LAB=~/lab bash ~/lab-final/deploy/install.sh admin`. Cheile noi ale fazei 29 au ajuns in
   `~/lab/soc.env`; parola elastic nu a parasit es-node-1.
5. Copia (de pe es-node-1, cu SOC-ul vechi inca pornit): `soc.env`, `env.sh`, `data/`, `soc/`,
   `results/` (cu `--ignore-existing`, ca fisierele urmarite de git sa ramana curate).
6. Srv-AISOC: `.git` adus in `~/lab` existent (`git clone --no-checkout` + `git checkout -f --detach 59ce66c`),
   venv din `requirements.txt` + `requirements-test.txt` cu `-c requirements.lock`; `prompt_set` la zi.
7. Adresele noi in `soc.env` / `env.sh` (mai sus); ES, Kibana, Fleet raspund 200 de pe Srv-AISOC.
8. Tunelul LLM: cheie noua pe Srv-AISOC (`soc@srv-aisoc`), pe GPU restrictionata:
   `restrict,port-forwarding,permitopen="localhost:11434"`. `GET /api/tags` = 200.
9. `TARGET_HOSTS=absent bash deploy/install.sh config` pe Srv-AISOC.
10. Mutarea: pe es-node-1 `systemctl disable --now` pentru soc-orchestrator, soc-label-ui, soc-llm-tunnel si
    toate `soc-*.timer` (a ramas doar soc-fw.service); ultimul `rsync` al `data/`; `config` din nou.
11. `bash deploy/install.sh systemd` pe Srv-AISOC (omul, sudo): teste unitare, unitatile, primul ciclu.
12. `deploy/install.sh verify`: **0 verificari picate**, 6 atentionari (cheia `ES_READER_API_KEY` primeste
    403 pe soc-traces, soc-state, soc-hunts, soc-buckets, soc-learning-audit, static-findings: existenta
    neverificata; aceleasi chei ca pe es-node-1).

Primul ciclu pe Srv-AISOC (08:10 UTC) a pornit de la 08:07:30, de unde se oprise SOC-ul vechi:
nicio fereastra de alerte pierduta. Shadow fortat, cascada `shadow`, `WAF_PUSH=off`, `targets-absent` pus.

## Interfata de etichetare

Asculta doar pe 127.0.0.1:8088 pe Srv-AISOC. Omul intra cu un tunel de pe elastic-lab:

    ssh -N -L 8088:127.0.0.1:8088 Srv-AISOC      # apoi http://localhost:8088

## Revenirea pe es-node-1

`~/lab` de pe es-node-1 (faza 28, ac2ff41) e neatins. Codul vechi merge cu indicii si mapping-urile noi
(`admin` doar adauga).

    # Srv-AISOC
    sudo systemctl disable --now soc-orchestrator soc-label-ui soc-llm-tunnel \
      $(systemctl list-unit-files --no-legend 'soc-*.timer' | awk '{print $1}')
    # es-node-1 (la fel, cu enable --now); data/ de pe es-node-1 ramane cea de la 2026-12-07

## Ramas de facut (si in DE_FACUT.md)

- Dupa 1-2 zile: cheia lui es-node-1 scoasa din `authorized_keys` pe Srv-AISOC; regula `soc-app` 22 din
  `server-web1` stearsa; `tiberiu` in grupul `systemd-journal`.
- `config/targets.yml`: `soc_host` = 192.168.40.10 (din aceasta ramura). La onboarding-ul tintelor WAF,
  `from=` din `authorized_keys` si security group-ul tintei folosesc Srv-AISOC, nu es-node-1.
- Implicitele din cod (`soc_host`, `label_ui --host`, mesajul `soc-notify-failure@`) indica inca es-node-1;
  mediul si configul le suprascriu.
- TLS intre Srv-AISOC si es-node-1 (HTTP azi, cu cheile API in clar intre subretele).
