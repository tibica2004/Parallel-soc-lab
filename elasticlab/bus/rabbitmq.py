"""Adaptorul RabbitMQ al magistralei (faza 24). OPTIONAL si DEZACTIVAT implicit.

Se alege cu SOC_BUS=rabbitmq (si SOC_RABBITMQ_URL); fara ele orchestratorul foloseste magistrala in
proces. Biblioteca `pika` NU e in requirements.txt (venv-ul de productie ramane neschimbat): se
importa lenes, doar cand adaptorul e construit fara o conexiune injectata. Testele folosesc un
broker fals (tests/test_magistrala.py), fara retea.

Semantica:
  - un exchange `topic` durabil (`soc`), cheia de rutare = subiectul;
  - publicare cu confirmare (confirm_delivery) si mesaje persistente; corpul = JSON-ul Pydantic;
  - la consum: mesajul se VALIDEAZA (tipul subiectului, extra=forbid) inainte de handler; ack doar
    dupa ce handler-ul s-a terminat; un mesaj invalid sau un handler care crapa -> nack fara
    reintroducere (mesajul ajunge in coada de esuate, daca brokerul o are configurata).
"""
from __future__ import annotations

import logging
import os
import time
from typing import Callable

from pydantic import BaseModel, ValidationError

from elasticlab.bus.base import check
from elasticlab.contracts.messages import TOPICS

log = logging.getLogger("soc.bus.rabbitmq")
EXCHANGE = "soc"


SOCKET_TIMEOUT_S = 5
BLOCKED_TIMEOUT_S = 10
RECONNECT_COOLDOWN_S = 60


def _connect(url: str):
    import pika  # noqa: PLC0415 — dependenta optionala, importata doar la cerere
    params = pika.URLParameters(url)
    # Plafoane explicite: fara ele, un broker in stare "blocked" (alarma de memorie/disc) tine
    # basic_publish cu confirmare blocat la nesfarsit, adica ciclul orchestratorului.
    params.socket_timeout = SOCKET_TIMEOUT_S
    params.blocked_connection_timeout = BLOCKED_TIMEOUT_S
    params.connection_attempts = 1
    return pika.BlockingConnection(params)


def _props(persistent: bool = True):
    try:
        import pika  # noqa: PLC0415
        return pika.BasicProperties(content_type="application/json", delivery_mode=2 if persistent else 1)
    except ImportError:          # brokerul fals din teste nu are nevoie de proprietati reale
        return {"content_type": "application/json", "delivery_mode": 2}


class RabbitBus:
    def __init__(self, url: str | None = None, connection=None, queue_prefix: str = "soc",
                 connect: Callable[[str], object] | None = None, clock=time.monotonic) -> None:
        # Cu o conexiune injectata (teste) nu exista adresa, deci nici reconectare.
        self._url = None if connection is not None else (url or os.environ["SOC_RABBITMQ_URL"])
        self._connect = connect or _connect
        self._clock = clock
        self._retry_after = 0.0
        self.reconnects = 0
        self.queue_prefix = queue_prefix
        self._open(connection)

    def _open(self, connection=None) -> None:
        self.connection = connection or self._connect(self._url)
        self.channel = self.connection.channel()
        self.channel.exchange_declare(exchange=EXCHANGE, exchange_type="topic", durable=True)
        self.channel.confirm_delivery()

    def _send(self, topic: str, body: bytes) -> None:
        self.channel.basic_publish(exchange=EXCHANGE, routing_key=topic, body=body,
                                   properties=_props(), mandatory=False)

    def publish(self, topic: str, msg: BaseModel) -> None:
        """Publica; daca conexiunea a murit, O reconectare si o reincercare.

        BlockingConnection nu proceseaza heartbeat-uri cat orchestratorul doarme intre cicluri
        (120 s), deci brokerul inchide conexiunea dupa cateva minute; fara reconectare copia pe
        RabbitMQ murea definitiv dupa primul ciclu. Dupa o reconectare esuata se asteapta
        RECONNECT_COOLDOWN_S (un broker cazut nu costa cate un timeout la fiecare mesaj).
        Abonarile facute pe conexiunea veche nu se refac (orchestratorul doar publica aici)."""
        check(topic, msg)
        body = msg.model_dump_json().encode("utf-8")
        if self._clock() < self._retry_after:
            raise ConnectionError("RabbitMQ indisponibil (in asteptare dupa o reconectare esuata)")
        try:
            self._send(topic, body)
            return
        except Exception:  # noqa: BLE001 — conexiune inchisa / canal stricat
            if self._url is None:
                raise
        try:
            self.close()
            self._open()
            self.reconnects += 1
            self._send(topic, body)
        except Exception:
            self._retry_after = self._clock() + RECONNECT_COOLDOWN_S
            raise

    def subscribe(self, topic: str, handler: Callable[[BaseModel], None], *, isolated: bool = False) -> None:
        cls = TOPICS.get(topic)
        if cls is None:
            raise TypeError(f"subiect necunoscut: {topic!r}")
        queue = f"{self.queue_prefix}.{topic}"
        self.channel.queue_declare(queue=queue, durable=True)
        self.channel.queue_bind(queue=queue, exchange=EXCHANGE, routing_key=topic)

        def _on_message(ch, method, properties, body):
            try:
                msg = cls.model_validate_json(body)
            except ValidationError:
                log.warning("bus: mesaj invalid pe %s, respins", topic)
                ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)
                return
            try:
                handler(msg)
            except Exception as e:  # noqa: BLE001
                log.warning("bus: handler pe %s a esuat: %s", topic, type(e).__name__)
                ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)
                return
            ch.basic_ack(delivery_tag=method.delivery_tag)

        self.channel.basic_consume(queue=queue, on_message_callback=_on_message, auto_ack=False)

    def close(self) -> None:
        try:
            self.connection.close()
        except Exception:  # noqa: BLE001
            pass
