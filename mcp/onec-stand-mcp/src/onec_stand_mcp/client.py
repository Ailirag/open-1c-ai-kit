"""HTTP client for stand-exec.cfe with strict dev/test role and rollback-by-default guards."""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path

import httpx

ALLOWED_ROLES = {"dev", "test"}


def _load_stands_file(path_str: str) -> tuple[str, dict[str, dict]]:
    if not path_str:
        return "", {}
    p = Path(path_str)
    if not p.is_file():
        return "", {}
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        return "", {}
    stands = data.get("stands") if isinstance(data.get("stands"), dict) else {}
    default_id = str(data.get("default") or "").strip()
    return default_id, stands


def _infer_stand_kind(entry: dict) -> str:
    kind = str(entry.get("kind") or "").strip().lower()
    if kind in ("file", "server", "http"):
        return kind
    if entry.get("file_path"):
        return "file"
    if entry.get("server"):
        return "server"
    return "http"


def _connection_string(entry: dict) -> str:
    kind = _infer_stand_kind(entry)
    if kind == "file" and entry.get("file_path"):
        return f'File="{str(entry.get("file_path")).strip()}";'
    if kind == "server" and entry.get("server") and entry.get("ref"):
        return f'Srvr="{str(entry.get("server")).strip()}";Ref="{str(entry.get("ref")).strip()}";'
    return str(entry.get("url") or "").strip().rstrip("/")


def list_stands() -> dict:
    """Return configured stands from ONEC_STANDS_FILE / ONEC_STAND_URL without exposing passwords."""
    stands_file = os.environ.get("ONEC_STANDS_FILE", "").strip()
    default_id, stands = _load_stands_file(stands_file)
    items = []
    for sid, entry in stands.items():
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip().rstrip("/")
        items.append({
            "id": sid,
            "kind": _infer_stand_kind(entry),
            "url": url,
            "file_path": str(entry.get("file_path") or "").strip(),
            "server": str(entry.get("server") or "").strip(),
            "ref": str(entry.get("ref") or "").strip(),
            "platform": str(entry.get("platform") or "").strip(),
            "connection_string": _connection_string(entry),
            "http_published": bool(url),
            "role": str(entry.get("role") or "dev").strip().lower(),
            "workspace": str(entry.get("workspace") or "").strip(),
            "user": str(entry.get("user") or "").strip(),
            "password_env": str(entry.get("password_env") or "").strip(),
            "allow_write": entry.get("allow_write") is True,
            "default": sid == default_id,
        })
    env_url = os.environ.get("ONEC_STAND_URL", "").strip().rstrip("/")
    if not items and env_url:
        items.append({
            "id": "default",
            "kind": "http",
            "url": env_url,
            "file_path": "",
            "server": "",
            "ref": "",
            "platform": "",
            "connection_string": env_url,
            "http_published": True,
            "role": os.environ.get("ONEC_STAND_ROLE", "dev").strip().lower(),
            "workspace": "",
            "user": os.environ.get("ONEC_STAND_USER", "").strip(),
            "password_env": "ONEC_STAND_PASSWORD" if os.environ.get("ONEC_STAND_PASSWORD") else "",
            "default": True,
        })
    return {"default": default_id or (items[0]["id"] if items else ""), "stands": items}


@dataclass(frozen=True)
class StandConfig:
    url: str = ""
    role: str = ""
    user: str = ""
    password: str = ""
    allow_write: bool = False
    timeout_sec: float = 120.0
    kind: str = "http"
    file_path: str = ""
    server: str = ""
    ref: str = ""
    platform: str = ""

    @classmethod
    def from_env(cls, stand_or_workspace: str = "") -> StandConfig:
        allow_write = os.environ.get("ONEC_STAND_ALLOW_WRITE", "").strip().lower() in ("1", "true", "yes")
        timeout_raw = os.environ.get("ONEC_STAND_TIMEOUT", "120").strip()
        try:
            timeout_sec = max(5.0, float(timeout_raw))
        except ValueError:
            timeout_sec = 120.0

        stands_file = os.environ.get("ONEC_STANDS_FILE", "").strip()
        default_id, stands = _load_stands_file(stands_file)
        if stands:
            key = stand_or_workspace.strip()
            selected = None
            if key and key in stands:
                selected = stands[key]
            elif key:
                for entry in stands.values():
                    if isinstance(entry, dict) and str(entry.get("workspace") or "").strip() == key:
                        selected = entry
                        break
            if selected is None and default_id and default_id in stands:
                selected = stands[default_id]
            if selected is None and not key:
                selected = next((v for v in stands.values() if isinstance(v, dict)), None)
            if selected is None and key:
                raise ValueError(f"Stand or workspace '{key}' not found in ONEC_STANDS_FILE.")
            if isinstance(selected, dict):
                pw_env = str(selected.get("password_env") or "").strip()
                pw = os.environ.get(pw_env, "") if pw_env else os.environ.get("ONEC_STAND_PASSWORD", "")
                effective_allow_write = allow_write or (selected.get("allow_write") is True)
                return cls(
                    url=str(selected.get("url") or "").strip().rstrip("/"),
                    role=str(selected.get("role") or "dev").strip().lower(),
                    user=str(selected.get("user") or "").strip(),
                    password=pw,
                    allow_write=effective_allow_write,
                    timeout_sec=timeout_sec,
                    kind=_infer_stand_kind(selected),
                    file_path=str(selected.get("file_path") or "").strip(),
                    server=str(selected.get("server") or "").strip(),
                    ref=str(selected.get("ref") or "").strip(),
                    platform=str(selected.get("platform") or "").strip(),
                )

        url = os.environ.get("ONEC_STAND_URL", "").strip().rstrip("/")
        role = os.environ.get("ONEC_STAND_ROLE", "").strip().lower()
        user = os.environ.get("ONEC_STAND_USER", "").strip()
        password = os.environ.get("ONEC_STAND_PASSWORD", "")
        return cls(
            url=url,
            role=role,
            user=user,
            password=password,
            allow_write=allow_write,
            timeout_sec=timeout_sec,
        )

    def validate_role(self) -> None:
        if self.role not in ALLOWED_ROLES:
            raise PermissionError(
                f"Refused: ONEC_STAND_ROLE must be 'dev' or 'test' (got {self.role!r}). Production stands are forbidden."
            )

    def validate(self) -> None:
        self.validate_role()
        if not self.url:
            if self.kind == "file":
                raise ValueError(
                    "File stand has no HTTP stand-exec.cfe URL configured; publish via web-publish or set 'url' for HTTP queries, or use file_path for 1cv8 CLI tools."
                )
            if self.kind == "server":
                raise ValueError(
                    "Server stand has no HTTP stand-exec.cfe URL configured; set 'url' for HTTP queries, or use server/ref for 1cv8 CLI tools."
                )
            raise ValueError("ONEC_STAND_URL is not configured.")


class StandClient:
    def __init__(
        self,
        config: StandConfig | None = None,
        *,
        stand: str = "",
        transport: httpx.BaseTransport | None = None,
    ):
        self.config = config or StandConfig.from_env(stand)
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if self.config.user:
            token = base64.b64encode(f"{self.config.user}:{self.config.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        return headers

    def _client(self) -> httpx.Client:
        return httpx.Client(
            timeout=self.config.timeout_sec,
            transport=self._transport,
            headers=self._headers(),
        )

    def ping(self) -> dict:
        self.config.validate_role()
        if self.config.kind == "file" and not self.config.url:
            p = Path(self.config.file_path)
            exists = p.is_dir()
            has_1cd = (p / "1Cv8.1CD").is_file() if exists else False
            return {
                "ok": exists and has_1cd,
                "kind": "file",
                "file_path": self.config.file_path,
                "exists": exists,
                "has_1cd": has_1cd,
                "connection_string": f'File="{self.config.file_path}";',
                "platform": self.config.platform,
                "http_published": False,
            }
        if self.config.kind == "server" and not self.config.url:
            return {
                "ok": bool(self.config.server and self.config.ref),
                "kind": "server",
                "server": self.config.server,
                "ref": self.config.ref,
                "connection_string": f'Srvr="{self.config.server}";Ref="{self.config.ref}";',
                "platform": self.config.platform,
                "http_published": False,
            }
        self.config.validate()
        endpoint = f"{self.config.url}/hs/stand-exec/ping"
        with self._client() as client:
            resp = client.get(endpoint)
        return self._parse_response(resp)

    def run_bsl(
        self,
        code: str,
        *,
        params: dict | None = None,
        rollback: bool = True,
        mode: str | None = None,
    ) -> dict:
        self.config.validate()
        if mode is not None:
            effective_mode = mode.strip().lower()
            if effective_mode not in ("rollback", "commit", "none"):
                raise ValueError(f"Unsupported mode: {mode!r}")
        else:
            effective_mode = "rollback" if rollback else "commit"

        if effective_mode != "rollback" and not self.config.allow_write:
            raise PermissionError(
                "Write mode (rollback=false / commit / none) is disabled. Set ONEC_STAND_ALLOW_WRITE=true to allow writes."
            )

        endpoint = f"{self.config.url}/hs/stand-exec/run"
        payload = {"code": code, "params": params or {}, "mode": effective_mode}
        with self._client() as client:
            resp = client.post(endpoint, content=json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        return self._parse_response(resp)

    def exec_query(self, query_text: str, *, params: dict | None = None, max_rows: int = 100) -> dict:
        capped = min(max(1, int(max_rows)), 1000)
        bsl_code = (
            "Запрос = Новый Запрос;\n"
            "Запрос.Текст = Параметры.ТекстЗапроса;\n"
            "Для Каждого Элемент Из Параметры.ПараметрыЗапроса Цикл\n"
            "    Запрос.УстановитьПараметр(Элемент.Ключ, Элемент.Значение);\n"
            "КонецЦикла;\n"
            "ТЗ = Запрос.Выполнить().Выгрузить();\n"
            "Колонки = Новый Массив;\n"
            "Для Каждого Кол Из ТЗ.Колонки Цикл\n"
            "    Колонки.Добавить(Кол.Имя);\n"
            "КонецЦикла;\n"
            "Строки = Новый Массив;\n"
            "Сч = 0;\n"
            "Для Каждого Стр Из ТЗ Цикл\n"
            "    Если Сч >= Параметры.МаксСтрок Тогда Прервать; КонецЕсли;\n"
            "    ОбъектСтр = Новый Структура;\n"
            "    Для Каждого ИмяКол Из Колонки Цикл\n"
            "        ОбъектСтр.Вставить(ИмяКол, Стр[ИмяКол]);\n"
            "    КонецЦикла;\n"
            "    Строки.Добавить(ОбъектСтр);\n"
            "    Сч = Сч + 1;\n"
            "КонецЦикла;\n"
            "Результат = Новый Структура(\"columns,total_rows,truncated,rows\", "
            "Колонки, ТЗ.Количество(), ТЗ.Количество() > Параметры.МаксСтрок, Строки);"
        )
        return self.run_bsl(
            bsl_code,
            params={
                "ТекстЗапроса": query_text,
                "ПараметрыЗапроса": params or {},
                "МаксСтрок": capped,
            },
            rollback=True,
        )

    def eventlog_tail(self, *, limit: int = 50, levels: list[str] | None = None, since_minutes: int = 60) -> dict:
        capped = min(max(1, int(limit)), 200)
        mins = min(max(1, int(since_minutes)), 10080)
        wanted_levels = levels or ["Ошибка", "Предупреждение"]
        bsl_code = (
            "Отбор = Новый Структура;\n"
            "Отбор.Вставить(\"ДатаНачала\", ТекущаяДатаСеанса() - Параметры.Секунд);\n"
            "МассивУровней = Новый Массив;\n"
            "Для Каждого ИмяУр Из Параметры.Уровни Цикл\n"
            "    Если ИмяУр = \"Ошибка\" Тогда МассивУровней.Добавить(УровеньЖурналаРегистрации.Ошибка);\n"
            "    ИначеЕсли ИмяУр = \"Предупреждение\" Тогда МассивУровней.Добавить(УровеньЖурналаРегистрации.Предупреждение);\n"
            "    ИначеЕсли ИмяУр = \"Информация\" Тогда МассивУровней.Добавить(УровеньЖурналаРегистрации.Информация);\n"
            "    ИначеЕсли ИмяУр = \"Примечание\" Тогда МассивУровней.Добавить(УровеньЖурналаРегистрации.Примечание);\n"
            "    КонецЕсли;\n"
            "КонецЦикла;\n"
            "Если МассивУровней.Count() > 0 Тогда Отбор.Вставить(\"Уровень\", МассивУровней); КонецЕсли;\n"
            "ТЗ = Новый ТаблицаЗначений;\n"
            "ВыгрузитьЖурналРегистрации(ТЗ, Отбор, \"Дата,Уровень,Событие,Пользователь,Метаданные,Комментарий\");\n"
            "Всего = ТЗ.Количество();\n"
            "Начало = Макс(0, Всего - Параметры.Лимит);\n"
            "Записи = Новый Массив;\n"
            "Для Инд = Начало По Всего - 1 Цикл\n"
            "    Стр = ТЗ[Инд];\n"
            "    Записи.Добавить(Новый Структура(\"date,level,event,user,metadata,comment\", "
            "Стр.Дата, Строка(Стр.Уровень), Стр.Событие, Стр.Пользователь, Стр.Метаданные, Стр.Комментарий));\n"
            "КонецЦикла;\n"
            "Результат = Новый Структура(\"total_matched,returned,entries\", Всего, Записи.Количество(), Записи);"
        )
        return self.run_bsl(
            bsl_code,
            params={"Секунд": mins * 60, "Уровни": wanted_levels, "Лимит": capped},
            rollback=True,
        )

    def publish_odata(self) -> dict:
        if not self.config.allow_write:
            raise PermissionError("stand_publish_odata requires ONEC_STAND_ALLOW_WRITE=true.")
        return self.run_bsl("Результат = ИС_ODataСтенда.ОпубликоватьВсё();", rollback=False, mode="commit")

    @staticmethod
    def _parse_response(resp: httpx.Response) -> dict:
        try:
            body = resp.json()
        except ValueError:
            body = {"raw": resp.text}

        if resp.status_code == 403:
            err = body.get("error") if isinstance(body, dict) else resp.text
            return {
                "http_status": 403,
                "ok": False,
                "error": err or "Forbidden: stand marker (ИС_МеткаСтенда) is not armed or insufficient rights.",
            }
        if resp.status_code != 200:
            return {
                "http_status": resp.status_code,
                "ok": False,
                "error": body.get("error", resp.text) if isinstance(body, dict) else resp.text,
            }
        if isinstance(body, dict):
            return {"http_status": 200, **body}
        return {"http_status": 200, "ok": True, "result": body}
