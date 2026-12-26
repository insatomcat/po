# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""MMS subscriptions when things go wrong: slow connections, blocks in use, files and bodies to refuse."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest
from test_mms_service import FakeIed, _wait, service  # noqa: F401 - a fixture

from mms import mms_service
from mms.mms_api import handle_mms
from open61850.data import BoolData, IntData
from open61850.mms import transport

Service = tuple[mms_service.SubscriptionManager, FakeIed, list[str]]


def _config(**fields: object) -> mms_service.SubscriptionConfig:
    base: dict[str, object] = dict(id="s", ied_host="ied", ied_port=102, domain="LD0")
    return mms_service.SubscriptionConfig(**{**base, **fields})  # type: ignore[arg-type]


def _workers() -> int:
    return sum(t.name.startswith("mms-s") for t in threading.enumerate())


def _set_free(ied: FakeIed, free: bool) -> None:
    ied.model.values["LLN0$BR$CB_A02$RptEna"] = BoolData(not free)
    ied.model.values["LLN0$BR$CB_A02$ResvTms"] = IntData(0 if free else 5)


def test_a_change_during_a_slow_connection_leaves_one_worker(
    service: Service, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    manager, ied, pushed = service
    answer = threading.Event()
    hosts: list[str] = []

    def connect(address: tuple[str, int], *_args: object, **_kwargs: object) -> object:
        hosts.append(address[0])
        if address[0] == "slow":
            answer.wait(10)
        return ied.connect()

    monkeypatch.setattr(transport.socket, "create_connection", connect)
    manager.create_subscription(_config(ied_host="slow"))
    _wait(lambda: hosts == ["slow"])
    start = time.monotonic()
    runtime = manager.update_subscription("s", {"ied_host": "ied"})
    assert time.monotonic() - start < 2.0  # nothing to release: no reason to wait for the connection
    _wait(lambda: len(pushed) >= 8)
    answer.set()  # the first connection succeeds, too late
    _wait(lambda: _workers() == 1)
    assert hosts == ["slow", "ied"]
    assert runtime.connected and runtime.rcb_items == ["LD0/LLN0$BR$CB_A02"]
    assert runtime.last_error is None

    manager.delete_subscription("s")
    _wait(lambda: _workers() == 0)


def test_concurrent_changes_leave_one_worker(service: Service) -> None:  # noqa: F811
    manager, ied, pushed = service
    manager.create_subscription(_config())
    _wait(lambda: len(pushed) >= 8)
    threads = [
        threading.Thread(target=manager.update_subscription, args=("s", {"integrity_ms": 1000 + i})) for i in range(6)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    _wait(lambda: _workers() == 1)
    manager.delete_subscription("s")
    _wait(lambda: _workers() == 0)


def test_a_block_in_use_is_tried_again(service: Service, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    manager, ied, pushed = service
    monkeypatch.setattr(mms_service, "_RETRY_BLOCKS_S", 0.1)
    _set_free(ied, False)
    runtime = manager.create_subscription(_config())
    _wait(lambda: runtime.last_error is not None)
    assert "in use" in (runtime.last_error or "") and runtime.rcb_items == []
    _set_free(ied, True)
    _wait(lambda: len(pushed) >= 8)
    assert runtime.rcb_items == ["LD0/LLN0$BR$CB_A02"] and runtime.last_error is None
    assert len(ied.servers) == 1  # on the same connection


def test_no_block_selected_is_an_error(service: Service) -> None:  # noqa: F811
    manager, _, _ = service
    runtime = manager.create_subscription(_config(rcb_filter="CB_Z*"))
    _wait(lambda: runtime.last_error is not None)
    assert "no report control block selected" in (runtime.last_error or "")


def test_a_lost_connection_is_shown(service: Service) -> None:  # noqa: F811
    manager, ied, pushed = service
    runtime = manager.create_subscription(_config())
    _wait(lambda: len(pushed) >= 8)
    assert mms_service.runtime_to_json(runtime)["connected"] is True
    ied.servers[0].close()
    _wait(lambda: not runtime.connected)
    assert "connection closed" in (runtime.last_error or "") or "connection lost" in (runtime.last_error or "")


def test_an_rcb_list_file_stays_out_of_the_log(
    service: Service, tmp_path: Path, caplog: pytest.LogCaptureFixture  # noqa: F811
) -> None:
    # The API client chooses the path and reads the log: the file may be any file of the host.
    caplog.set_level("INFO")
    manager, _, pushed = service
    secret = tmp_path / "names.txt"
    secret.write_text("# blocks\nLLN0$BR$CB_A\npassword=1234\n", encoding="utf-8")
    manager.create_subscription(_config(rcb_list=str(secret)))
    _wait(lambda: len(pushed) >= 8)
    assert "1234" not in caplog.text
    assert "1 name(s)" in caplog.text and "entries 2" in caplog.text


@pytest.mark.parametrize("content", [b"\xff\xfe\x00binary", b"x" * (1024 * 1024 + 1)])
def test_an_rcb_list_that_is_no_list_is_ignored(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "file"
    path.write_bytes(content)
    assert mms_service.load_rcb_list(str(path)) is None
    assert mms_service.load_rcb_list(str(tmp_path)) is None


def _api(manager: mms_service.SubscriptionManager, method: str, path: str, body: object = None) -> tuple[int, object]:
    return handle_mms(manager, path, method, None if body is None else json.dumps(body).encode())


def test_ids_are_percent_decoded(service: Service) -> None:  # noqa: F811
    manager, _, _ = service
    assert _api(manager, "POST", "/subscriptions", {"id": "bay é/1", "ied_host": "ied", "domain": "LD0"})[0] == 201
    path = "/subscriptions/bay%20%C3%A9%2F1"
    assert _api(manager, "GET", path)[0] == 200
    assert _api(manager, "PUT", path, {"debug": True})[1]["debug"] is True  # type: ignore[index]
    assert _api(manager, "DELETE", path)[0] == 204
    command = {"id": "open DJ", "ied_host": "ied", "domain": "LD0", "item": "CSWI1$CO$Pos"}
    assert _api(manager, "POST", "/commands", command)[0] == 201
    assert _api(manager, "DELETE", "/commands/open%20DJ")[0] == 204


@pytest.mark.parametrize(
    "fields",
    [{"ied_host": ""}, {"ied_host": 5}, {"ied_port": 99999}, {"ied_port": "x"}, {"integrity_ms": -1},
     {"first_instance": 0}, {"debug": "false"}, {"domain": ["LD0"]}, {"triggers": "nope"}],
)
def test_invalid_fields_are_refused_by_post_and_put(service: Service, fields: dict[str, object]) -> None:  # noqa: F811
    manager, _, _ = service
    assert _api(manager, "POST", "/subscriptions", {"id": "bad", "ied_host": "ied", **fields})[0] == 400
    assert _api(manager, "POST", "/subscriptions", {"id": "ok", "ied_host": "ied", "domain": "LD0"})[0] == 201
    before = manager.get_subscription("ok").config  # type: ignore[union-attr]
    assert _api(manager, "PUT", "/subscriptions/ok", fields)[0] == 400
    assert manager.get_subscription("ok").config is before  # type: ignore[union-attr]


def test_no_integrity_report_can_be_asked(service: Service) -> None:  # noqa: F811
    manager, _, _ = service
    status, result = _api(manager, "POST", "/subscriptions", {"id": "i0", "ied_host": "ied", "integrity_ms": 0})
    assert status == 201 and result["integrity_ms"] == 0  # type: ignore[index]


def test_a_state_file_it_cannot_read_is_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SUBSCRIPTIONS_PATH", "RECENTS_PATH", "COMMANDS_PATH"):
        monkeypatch.setattr(mms_service, name, tmp_path / f"{name}.json")
    monkeypatch.setattr(mms_service.SubscriptionManager, "_restart_worker", lambda *_: None)
    path = tmp_path / "SUBSCRIPTIONS_PATH.json"
    copy = tmp_path / "SUBSCRIPTIONS_PATH.json.unreadable"

    path.write_text("[{", encoding="utf-8")
    assert mms_service.SubscriptionManager(None, 0).list_subscriptions() == {}
    assert copy.read_text(encoding="utf-8") == "[{"

    newer = json.dumps([{"id": "a", "ied_host": "h", "ied_port": 102, "from_a_newer_version": 1}, {"id": "b"}, "x"])
    path.write_text(newer, encoding="utf-8")
    assert list(mms_service.SubscriptionManager(None, 0).list_subscriptions()) == ["a"]
    assert copy.read_text(encoding="utf-8") == newer
