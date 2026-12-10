"""Pragul implicit de escaladare pe incredere."""
import importlib


def test_low_conf_implicit_90(monkeypatch):
    monkeypatch.delenv("ESC_LOW_CONF", raising=False)
    from elasticlab.core import escalation
    importlib.reload(escalation)
    assert escalation.LOW_CONF == 90


# --- podeaua 4: serverul web a pornit un proces (pasul 6.1) ------------------------------
from elasticlab.core.escalation import web_exec_floor


def test_podea_web_exec():
    assert web_exec_floor(True, "apache2", None)          # alerta RCE: sh cu parinte apache2
    assert web_exec_floor(True, "dash", None)             # finding dash -> whoami ca www-data
    assert web_exec_floor(True, "/usr/bin/dash", None)
    assert not web_exec_floor(True, "dash", "tiberiu")    # wp-cli prin sudo -u www-data
    assert not web_exec_floor(True, "python3", None)      # soc-wp-update (systemd)
    assert not web_exec_floor(False, "apache2", None)     # alt utilizator
    assert not web_exec_floor(True, None, None)


# --- 2026-12-10: Srv-Web2 (Nginx + PHP-FPM, pool-uri dvwa / drupal) si Srv-Web3 (Caddy, dvna, vampi) ----
from elasticlab.core import decision_points as DP
from elasticlab.core.facts import WEB_SVC_USERS


def test_conturile_web_de_pe_web2_si_web3():
    assert {"www-data", "caddy", "dvwa", "drupal", "dvna", "vampi"} <= WEB_SVC_USERS
    assert "root" not in WEB_SVC_USERS and "ubuntu" not in WEB_SVC_USERS


def test_podea_web_exec_web2_php_fpm():
    assert web_exec_floor(True, "php-fpm8.3", None, "dvwa")      # DVWA: pool dvwa, PHP 8.3
    assert web_exec_floor(True, "php-fpm7.2", None, "drupal")    # Drupal: pool drupal, PHP 7.2
    assert web_exec_floor(True, "/usr/sbin/php-fpm7.2", None)
    assert web_exec_floor(True, "nginx", None, "www-data")
    assert not web_exec_floor(True, "php-fpm7.2", "tiberiu", "drupal")    # prin sudo


def test_podea_web_exec_web3_interpretoare_doar_pentru_contul_aplicatiei():
    assert web_exec_floor(True, "python3.12", None, "vampi")     # VAmPI: venv/bin/python -> python3.12
    assert web_exec_floor(True, "/opt/vampi/venv/bin/python", None, "vampi")
    assert web_exec_floor(True, "node", None, "dvna")            # DVNA: /usr/bin/node server.js
    assert web_exec_floor(True, "caddy", None, "caddy")
    # interpretorul altei aplicatii sau al contului www-data (scripturi de intretinere): nu
    assert not web_exec_floor(True, "node", None, "vampi")
    assert not web_exec_floor(True, "python3", None, "dvna")
    assert not web_exec_floor(True, "python3", None, "www-data")  # soc-wp-update
    assert not web_exec_floor(True, "node", None, None)
    assert not web_exec_floor(True, "python3.12", "ubuntu", "vampi")    # prin sudo
    assert not web_exec_floor(False, "node", None, "dvna")              # contul nu e de serviciu web


def test_punctul_de_decizie_web_exec_foloseste_contul():
    def env(user, parent):
        return DP.Env({"ran_by_web_service_account": user in WEB_SVC_USERS,
                       "execution": {"user": user, "parent": parent}}, {}, None, [])
    assert DP._web_exec(env("vampi", "python3.12")) == "yes"
    assert DP._web_exec(env("dvna", "node")) == "yes"
    assert DP._web_exec(env("www-data", "python3")) == "no"
    assert DP._web_exec(env("drupal", "php-fpm7.2")) == "yes"
    assert DP.user_class({"execution": {"user": "dvna"}}) == "web_service"
