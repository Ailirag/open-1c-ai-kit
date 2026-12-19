import json
import httpx
import pytest

from onec_stand_mcp.client import StandClient, StandConfig


def _mock_client(cfg: StandConfig, handler):
    return StandClient(cfg, transport=httpx.MockTransport(handler))


def test_rejects_prod_or_empty_role():
    for bad_role in ("", "prod", "production"):
        c = _mock_client(StandConfig(url="http://localhost:8200/app", role=bad_role), lambda r: httpx.Response(200))
        with pytest.raises(PermissionError, match="ONEC_STAND_ROLE"):
            c.ping()


def test_default_rollback_true_and_write_blocked():
    seen = {}

    def handler(request: httpx.Request):
        seen["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True, "mode": "rollback", "result": 42})

    c = _mock_client(StandConfig(url="http://localhost:8200/app", role="dev", allow_write=False), handler)
    res = c.run_bsl("Результат = 42;")
    assert res["ok"] is True
    assert seen["body"]["mode"] == "rollback"

    with pytest.raises(PermissionError, match="ONEC_STAND_ALLOW_WRITE"):
        c.run_bsl("Результат = 1;", rollback=False)

    with pytest.raises(PermissionError, match="ONEC_STAND_ALLOW_WRITE"):
        c.publish_odata()


def test_write_allowed_when_both_flags_set():
    seen = {}

    def handler(request: httpx.Request):
        seen["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True, "mode": "commit", "result": 10})

    c = _mock_client(StandConfig(url="http://localhost:8200/app", role="test", allow_write=True), handler)
    res = c.run_bsl("Результат = 10;", rollback=False)
    assert res["ok"] is True
    assert seen["body"]["mode"] == "commit"


def test_403_and_exec_query_template():
    def handler403(request: httpx.Request):
        return httpx.Response(403, json={"ok": False, "error": "Нет метки стенда"})

    c403 = _mock_client(StandConfig(url="http://localhost:8200/app", role="dev"), handler403)
    res403 = c403.run_bsl("Результат = 1;")
    assert res403["http_status"] == 403
    assert res403["ok"] is False
    assert "метки" in res403["error"]

    captured = {}

    def handler_q(request: httpx.Request):
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True, "mode": "rollback", "result": {"total_rows": 1, "rows": [{"A": 1}]}})

    cq = _mock_client(StandConfig(url="http://localhost:8200/app", role="dev"), handler_q)
    res_q = cq.exec_query("ВЫБРАТЬ 1 КАК A", max_rows=5000)
    assert res_q["ok"] is True
    assert captured["body"]["mode"] == "rollback"
    assert captured["body"]["params"]["МаксСтрок"] == 1000


def test_multi_stand_registry_and_workspace_binding(tmp_path, monkeypatch):
    from onec_stand_mcp.client import list_stands

    stands_file = tmp_path / "stands.json"
    stands_file.write_text(
        json.dumps(
            {
                "default": "ut_dev",
                "stands": {
                    "ut_dev": {
                        "url": "http://localhost/ut_dev",
                        "role": "dev",
                        "workspace": "demo_ut",
                        "user": "dev_user",
                        "password_env": "UT_DEV_PWD",
                    },
                    "buh_test": {
                        "url": "http://localhost/buh_test",
                        "role": "test",
                        "workspace": "demo_buh",
                        "user": "qa_user",
                        "password_env": "BUH_TEST_PWD",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ONEC_STANDS_FILE", str(stands_file))
    monkeypatch.setenv("UT_DEV_PWD", "secret123")
    monkeypatch.setenv("BUH_TEST_PWD", "secret456")

    cfg_default = StandConfig.from_env()
    assert cfg_default.url == "http://localhost/ut_dev"
    assert cfg_default.password == "secret123"

    cfg_by_ws = StandConfig.from_env("demo_buh")
    assert cfg_by_ws.url == "http://localhost/buh_test"
    assert cfg_by_ws.role == "test"
    assert cfg_by_ws.password == "secret456"

    cfg_by_id = StandConfig.from_env("buh_test")
    assert cfg_by_id.url == "http://localhost/buh_test"

    listed = list_stands()
    assert listed["default"] == "ut_dev"
    assert len(listed["stands"]) == 2
    dumped = json.dumps(listed)
    assert "secret123" not in dumped and "secret456" not in dumped


def test_file_stand_support_and_prod_guard(tmp_path, monkeypatch):
    from onec_stand_mcp.client import list_stands

    db_dir = tmp_path / "ut_file_db"
    db_dir.mkdir()
    (db_dir / "1Cv8.1CD").write_bytes(b"")

    stands_file = tmp_path / "stands_file.json"
    stands_file.write_text(
        json.dumps(
            {
                "default": "ut_file",
                "stands": {
                    "ut_file": {
                        "kind": "file",
                        "file_path": str(db_dir),
                        "role": "dev",
                        "workspace": "demo_ut",
                        "platform": "8.3.27.1500",
                    },
                    "prod_file": {
                        "kind": "file",
                        "file_path": str(db_dir),
                        "role": "prod",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ONEC_STANDS_FILE", str(stands_file))

    listed = list_stands()
    ut_item = next(s for s in listed["stands"] if s["id"] == "ut_file")
    assert ut_item["kind"] == "file"
    assert ut_item["http_published"] is False
    assert f'File="{db_dir}";' == ut_item["connection_string"]

    ping_res = StandClient(stand="ut_file").ping()
    assert ping_res["ok"] is True
    assert ping_res["has_1cd"] is True
    assert ping_res["http_published"] is False

    with pytest.raises(ValueError, match="HTTP stand-exec.cfe URL"):
        StandClient(stand="ut_file").run_bsl("Результат = 1;")

    with pytest.raises(PermissionError, match="ONEC_STAND_ROLE"):
        StandClient(stand="prod_file").ping()


def test_per_stand_allow_write(tmp_path, monkeypatch):
    from onec_stand_mcp.client import list_stands

    stands_file = tmp_path / "stands_aw.json"
    stands_file.write_text(
        json.dumps(
            {
                "default": "ro_dev",
                "stands": {
                    "ro_dev": {"url": "http://localhost/ro", "role": "dev", "allow_write": False},
                    "rw_dev": {"url": "http://localhost/rw", "role": "dev", "allow_write": True},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ONEC_STANDS_FILE", str(stands_file))
    monkeypatch.delenv("ONEC_STAND_ALLOW_WRITE", raising=False)

    listed = {s["id"]: s for s in list_stands()["stands"]}
    assert listed["ro_dev"]["allow_write"] is False
    assert listed["rw_dev"]["allow_write"] is True

    with pytest.raises(PermissionError, match="ONEC_STAND_ALLOW_WRITE"):
        StandClient(stand="ro_dev").run_bsl("Результат = 1;", rollback=False)

    c_rw = StandClient(
        stand="rw_dev",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": True, "mode": "commit"})),
    )
    res = c_rw.run_bsl("Результат = 1;", rollback=False)
    assert res["ok"] is True


def test_allow_write_requires_strict_boolean_true(tmp_path, monkeypatch):
    from onec_stand_mcp.client import list_stands

    stands_file = tmp_path / "stands_strict.json"
    stands_file.write_text(
        json.dumps(
            {
                "default": "str_false",
                "stands": {
                    "str_false": {"url": "http://localhost/sf", "role": "dev", "allow_write": "false"},
                    "str_true": {"url": "http://localhost/st", "role": "dev", "allow_write": "true"},
                    "int_one": {"url": "http://localhost/i1", "role": "dev", "allow_write": 1},
                    "bool_true": {"url": "http://localhost/bt", "role": "dev", "allow_write": True},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ONEC_STANDS_FILE", str(stands_file))
    monkeypatch.delenv("ONEC_STAND_ALLOW_WRITE", raising=False)

    listed = {s["id"]: s for s in list_stands()["stands"]}
    assert listed["str_false"]["allow_write"] is False
    assert listed["str_true"]["allow_write"] is False
    assert listed["int_one"]["allow_write"] is False
    assert listed["bool_true"]["allow_write"] is True

    for sid in ("str_false", "str_true", "int_one"):
        cfg = StandConfig.from_env(sid)
        assert cfg.allow_write is False
        with pytest.raises(PermissionError, match="ONEC_STAND_ALLOW_WRITE"):
            StandClient(stand=sid).run_bsl("Результат = 1;", rollback=False)

