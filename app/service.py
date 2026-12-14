import asyncio
import json
import logging
import re
import uuid
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from .config import Settings
from .db import Database, utcnow
from .hh_client import HHClient, HHError
from .projections import (
    changed_fields,
    content_hash,
    resume_projection,
    vacancy_projection,
)

logger = logging.getLogger(__name__)


VACANCY_PARAMS = {
    "text", "search_field", "experience", "employment", "schedule", "area", "metro",
    "professional_role", "industry", "employer_id", "currency", "salary", "salary_frequency",
    "salary_mode", "label", "only_with_salary", "period", "date_from", "date_to", "order_by",
    "clusters", "describe_arguments", "no_magic", "responses_count_enabled", "part_time",
    "accept_temporary", "employment_form", "work_schedule_by_days", "working_hours", "work_format",
    "excluded_text", "education", "driver_license_types", "page", "per_page", "host", "locale",
}
RESUME_PARAMS = {
    "text", "text.logic", "text.field", "text.period", "text.company_size",
    "area", "relocation", "period", "date_from", "date_to", "education_level", "education_levels",
    "employment_form", "experience", "skill", "label", "language", "metro", "currency",
    "salary_from", "salary_to", "work_format", "order_by", "work_ticket",
    "educational_institution", "search_in_responses", "by_text_prefix", "driver_license_types",
    "vacancy_id", "professional_role", "job_search_status", "resume", "filter_exp_industry",
    "filter_exp_period", "with_job_search_status", "district", "search_by_vacancy_id",
    "business_trip_readiness", "page", "per_page", "host", "locale",
}


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _normalized(value: Any) -> str:
    text = str(value or "").lower().replace("ё", "е")
    return re.sub(r"[^a-zа-я0-9]+", " ", text).strip()


def _canonical_role(value: Any, aliases: dict[str, Any] | None = None) -> str:
    normalized = _normalized(value)
    normalized_aliases = {_normalized(key): _normalized(target) for key, target in (aliases or {}).items()}
    return normalized_aliases.get(normalized, normalized)


def _area_matches(area: dict[str, Any], configured: list[str]) -> bool:
    area_id, area_name = str(area.get("id") or ""), _normalized(area.get("name"))
    return any(str(item) == area_id or _normalized(item) == area_name for item in configured)


def _salary_numbers(salary: dict[str, Any] | None) -> tuple[float | None, float | None, str | None]:
    if not isinstance(salary, dict):
        return None, None, None
    def number(key: str) -> float | None:
        value = salary.get(key)
        return float(value) if isinstance(value, (int, float)) else None
    currency = salary.get("currency")
    if isinstance(currency, dict):
        currency = currency.get("code") or currency.get("abbr")
    return number("from"), number("to"), str(currency) if currency else None


def _params(query: dict[str, Any], allowed: set[str], pagination: bool = True) -> list[tuple[str, Any]]:
    unknown = sorted(set(query) - allowed)
    if unknown:
        raise ValueError("Неподдерживаемые параметры: " + ", ".join(unknown))
    result: list[tuple[str, Any]] = []
    for key, value in query.items():
        if value is None:
            continue
        if key in {"page", "per_page"} and not pagination:
            raise ValueError("Пагинацией наблюдения управляет сервис")
        values = value if isinstance(value, list) else [value]
        for item in values:
            result.append((key, item))
    return result


class TalentService:
    def __init__(self, settings: Settings, db: Database, hh: HHClient):
        self.settings = settings
        self.db = db
        self.hh = hh
        self._run_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    def status(self) -> dict[str, Any]:
        user = self.hh.user_status()
        if user.get("profile"):
            profile = user["profile"]
            employer = profile.get("employer") or {}
            manager = profile.get("manager") or {}
            user["profile"] = {
                "employer_id": employer.get("id"),
                "employer_name": employer.get("name"),
                "manager_id": manager.get("id"),
                "is_employer": bool(employer or manager),
            }
        counts = {
            table: self.db.one(f"SELECT COUNT(*) AS n FROM {table}")["n"]  # noqa: S608 - таблицы из фиксированного кортежа
            for table in ("watches", "vacancies", "vacancy_snapshots", "resumes", "events")
        }
        return {
            "service": "HH Talent Intelligence",
            "database": counts,
            "hh_user": user,
            "scheduler_enabled": self.settings.scheduler_enabled,
            "hh_redirect_uri": self.settings.hh_redirect_uri,
            "webhook_url_configured": bool(self.settings.webhook_secret),
            "limitations": [
                "История начинается с первого запуска сервиса; first_seen_at не равна дате публикации.",
                "Персональный инициатор подтверждается только для собственного работодателя по manager_id.",
                "Поиск hh.ru ограничен глубиной 2000 результатов; широкие запросы следует разбивать.",
            ],
        }

    @staticmethod
    def _competitor(row: dict[str, Any]) -> dict[str, Any]:
        row["priority_areas"] = json.loads(row.pop("priority_areas_json"))
        row["role_aliases"] = json.loads(row.pop("role_aliases_json"))
        row["enabled"] = bool(row["enabled"])
        return row

    def upsert_competitor(
        self,
        employer_id: str,
        name: str,
        priority_areas: list[str] | None = None,
        role_aliases: dict[str, str] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        employer_id, name = employer_id.strip(), name.strip()
        if not employer_id or not name:
            raise ValueError("Укажите employer_id и название конкурента")
        priority_areas = [str(x).strip() for x in (priority_areas or []) if str(x).strip()]
        role_aliases = role_aliases or {}
        if len(priority_areas) > 50 or len(role_aliases) > 200:
            raise ValueError("Не более 50 приоритетных регионов и 200 алиасов ролей")
        old = self.db.one("SELECT * FROM competitors WHERE employer_id=?", (employer_id,))
        baseline_at = old.get("baseline_at") if old else None
        if not old:
            existing = self.db.one(
                "SELECT MAX(first_seen_at) AS baseline_at FROM vacancies WHERE employer_id=?", (employer_id,)
            )
            baseline_at = existing["baseline_at"] if existing else None
        now = utcnow()
        self.db.execute(
            """INSERT INTO competitors(employer_id,name,priority_areas_json,role_aliases_json,enabled,
               baseline_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(employer_id) DO UPDATE SET name=excluded.name,
               priority_areas_json=excluded.priority_areas_json,role_aliases_json=excluded.role_aliases_json,
               enabled=excluded.enabled,updated_at=excluded.updated_at""",
            (
                employer_id, name[:200], _json(priority_areas), _json(role_aliases), int(enabled),
                baseline_at, old["created_at"] if old else now, now,
            ),
        )
        return self._competitor(self.db.one("SELECT * FROM competitors WHERE employer_id=?", (employer_id,)))

    def list_competitors(self) -> list[dict[str, Any]]:
        return [
            self._competitor(row)
            for row in self.db.query("SELECT * FROM competitors ORDER BY name")
        ]

    def set_salary_reference(
        self,
        role: str,
        salary_from: float | None = None,
        salary_to: float | None = None,
        area_id: str | None = None,
        currency: str = "RUR",
        threshold_pct: float = 10,
        review_days: int = 14,
    ) -> dict[str, Any]:
        role = _normalized(role)
        area_id = str(area_id or "").strip()
        currency = currency.strip().upper()
        if not role or not currency or (salary_from is None and salary_to is None):
            raise ValueError("Укажите роль, валюту и хотя бы одну границу вашей вилки")
        if any(x is not None and x <= 0 for x in (salary_from, salary_to)):
            raise ValueError("Значения вилки должны быть положительными")
        if not 0 <= threshold_pct <= 100 or not 1 <= review_days <= 90:
            raise ValueError("threshold_pct=0..100, review_days=1..90")
        self.db.execute(
            """INSERT INTO salary_references(role,area_id,currency,salary_from,salary_to,threshold_pct,review_days,updated_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(role,area_id,currency) DO UPDATE SET salary_from=excluded.salary_from,
               salary_to=excluded.salary_to,threshold_pct=excluded.threshold_pct,
               review_days=excluded.review_days,updated_at=excluded.updated_at""",
            (role, area_id, currency, salary_from, salary_to, threshold_pct, review_days, utcnow()),
        )
        return {
            "role": role, "area_id": area_id or None, "currency": currency,
            "salary_from": salary_from, "salary_to": salary_to,
            "threshold_pct": threshold_pct, "review_days": review_days,
        }

    async def search_vacancies(self, query: dict[str, Any]) -> dict[str, Any]:
        page = int(query.get("page", 0))
        per_page = min(int(query.get("per_page", 20)), 100)
        if page < 0 or per_page < 1 or (page + 1) * per_page > 2000:
            raise ValueError("page>=0, per_page=1..100, глубина выдачи не более 2000")
        query = {**query, "page": page, "per_page": per_page}
        data = await self.hh.request("GET", "/vacancies", params=_params(query, VACANCY_PARAMS))
        return {
            "found": data.get("found"),
            "page": data.get("page"),
            "pages": data.get("pages"),
            "per_page": data.get("per_page"),
            "items": [vacancy_projection(item) for item in data.get("items", [])],
            "clusters": data.get("clusters"),
            "depth_limit": 2000,
        }

    async def get_vacancy(self, vacancy_id: str, use_employer_auth: bool = False) -> dict[str, Any]:
        data = await self.hh.request(
            "GET", f"/vacancies/{vacancy_id}", auth="user" if use_employer_auth else "app"
        )
        return vacancy_projection(data)

    async def search_employers(self, text: str, per_page: int = 20) -> dict[str, Any]:
        data = await self.hh.request(
            "GET", "/employers", params={"text": text, "per_page": min(max(per_page, 1), 100)}
        )
        return {
            "found": data.get("found"),
            "items": [
                {k: item.get(k) for k in ("id", "name", "alternate_url", "open_vacancies")}
                for item in data.get("items", [])
            ],
        }

    def create_watch(
        self, kind: str, name: str, query: dict[str, Any], interval_minutes: int
    ) -> dict[str, Any]:
        if kind not in {"vacancies", "resumes"}:
            raise ValueError("kind=vacancies|resumes")
        allowed = VACANCY_PARAMS if kind == "vacancies" else RESUME_PARAMS
        minimum = 5 if kind == "vacancies" else 15
        if interval_minutes < minimum or interval_minutes > 10080:
            raise ValueError(f"interval_minutes={minimum}..10080")
        _params(query, allowed, pagination=False)
        if not query:
            raise ValueError("Задайте хотя бы один поисковый фильтр")
        watch_id = uuid.uuid4().hex[:12]
        now = datetime.now(UTC)
        self.db.execute(
            """INSERT INTO watches(id,kind,name,query_json,interval_minutes,enabled,created_at,next_run_at)
               VALUES(?,?,?,?,?,1,?,?)""",
            (watch_id, kind, name.strip()[:200], _json(query), interval_minutes, now.isoformat(), now.isoformat()),
        )
        return self.get_watch(watch_id)

    def get_watch(self, watch_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM watches WHERE id=?", (watch_id,))
        if not row:
            raise ValueError("Наблюдение не найдено")
        row["query"] = json.loads(row.pop("query_json"))
        row["enabled"] = bool(row["enabled"])
        return row

    def list_watches(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT id FROM watches ORDER BY created_at")
        return [self.get_watch(row["id"]) for row in rows]

    def set_watch_enabled(self, watch_id: str, enabled: bool) -> dict[str, Any]:
        self.get_watch(watch_id)
        next_run = utcnow() if enabled else None
        self.db.execute(
            "UPDATE watches SET enabled=?,next_run_at=?,last_error=NULL WHERE id=?",
            (int(enabled), next_run, watch_id),
        )
        return self.get_watch(watch_id)

    def delete_watch(self, watch_id: str) -> dict[str, Any]:
        self.get_watch(watch_id)
        self.db.execute("DELETE FROM watches WHERE id=?", (watch_id,))
        return {"deleted": watch_id}

    async def run_watch(self, watch_id: str) -> dict[str, Any]:
        watch = self.get_watch(watch_id)
        async with self._run_locks[watch_id]:
            self.db.execute("UPDATE watches SET last_run_at=? WHERE id=?", (utcnow(), watch_id))
            try:
                if watch["kind"] == "vacancies":
                    result = await self._sync_vacancies(watch)
                else:
                    result = await self._sync_resumes(watch)
                next_run = datetime.now(UTC) + timedelta(minutes=watch["interval_minutes"])
                self.db.execute(
                    "UPDATE watches SET last_success_at=?,next_run_at=?,last_error=NULL WHERE id=?",
                    (utcnow(), next_run.isoformat(), watch_id),
                )
                return result
            except Exception as exc:
                next_run = datetime.now(UTC) + timedelta(minutes=min(watch["interval_minutes"], 15))
                self.db.execute(
                    "UPDATE watches SET last_error=?,next_run_at=? WHERE id=?",
                    (str(exc)[:2000], next_run.isoformat(), watch_id),
                )
                raise

    async def run_due_watches(self) -> None:
        rows = self.db.query(
            "SELECT id FROM watches WHERE enabled=1 AND (next_run_at IS NULL OR next_run_at<=?)",
            (utcnow(),),
        )
        for row in rows:
            try:
                await self.run_watch(row["id"])
            except Exception:
                logger.exception("Watch %s failed", row["id"])
        await self.run_due_lifecycle_checks()

    def _upsert_vacancy(self, raw: dict[str, Any], observed_at: str | None = None) -> dict[str, Any]:
        projection = vacancy_projection(raw)
        observed_at = observed_at or utcnow()
        digest = content_hash(projection)
        employer = projection["employer"]
        area = projection.get("area") or {}
        department = projection.get("department") or {}
        old = self.db.one("SELECT * FROM vacancies WHERE id=?", (projection["id"],))
        created = old is None
        changes: list[str] = []
        with self.db.connection() as conn:
            if old is None:
                conn.execute(
                    """INSERT INTO vacancies(id,employer_id,employer_name,manager_id,department_id,department_name,
                       name,area_id,area_name,professional_roles_json,key_skills_json,salary_json,published_at,
                       created_at,initial_created_at,expires_at,archived,alternate_url,first_seen_at,last_seen_at,
                       content_hash,raw_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        projection["id"], employer.get("id"), employer.get("name"), projection.get("manager_id"),
                        department.get("id"), department.get("name"), projection.get("name") or "", area.get("id"),
                        area.get("name"), _json(projection["professional_roles"]), _json(projection["key_skills"]),
                        _json(projection.get("salary")) if projection.get("salary") is not None else None,
                        projection.get("published_at"), projection.get("created_at"), projection.get("initial_created_at"),
                        projection.get("expires_at"), int(projection["archived"]), projection.get("alternate_url"),
                        observed_at, observed_at, digest, _json(projection),
                    ),
                )
                changes = ["first_seen"]
            else:
                changes = changed_fields(json.loads(old["raw_json"]), projection)
                if digest != old["content_hash"]:
                    conn.execute(
                        """UPDATE vacancies SET employer_id=?,employer_name=?,manager_id=?,department_id=?,department_name=?,
                           name=?,area_id=?,area_name=?,professional_roles_json=?,key_skills_json=?,salary_json=?,published_at=?,
                           created_at=?,initial_created_at=?,expires_at=?,archived=?,alternate_url=?,last_seen_at=?,
                           content_hash=?,raw_json=? WHERE id=?""",
                        (
                            employer.get("id"), employer.get("name"), projection.get("manager_id"), department.get("id"),
                            department.get("name"), projection.get("name") or "", area.get("id"), area.get("name"),
                            _json(projection["professional_roles"]), _json(projection["key_skills"]),
                            _json(projection.get("salary")) if projection.get("salary") is not None else None,
                            projection.get("published_at"), projection.get("created_at"), projection.get("initial_created_at"),
                            projection.get("expires_at"), int(projection["archived"]), projection.get("alternate_url"),
                            observed_at, digest, _json(projection), projection["id"],
                        ),
                    )
                else:
                    conn.execute("UPDATE vacancies SET last_seen_at=? WHERE id=?", (observed_at, projection["id"]))
            if created or digest != old["content_hash"]:
                conn.execute(
                    """INSERT INTO vacancy_snapshots(vacancy_id,captured_at,content_hash,snapshot_json,changes_json)
                       VALUES(?,?,?,?,?)""",
                    (projection["id"], observed_at, digest, _json(projection), _json(changes)),
                )
                event_type = "vacancy.first_seen" if created else "vacancy.changed"
                conn.execute(
                    """INSERT OR IGNORE INTO events(id,source,event_type,occurred_at,vacancy_id,employer_id,manager_id,payload_json)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        uuid.uuid4().hex, "monitor", event_type, observed_at, projection["id"], employer.get("id"),
                        projection.get("manager_id"), _json({"changes": changes, "snapshot": projection}),
                    ),
                )
        return {"created": created, "changed": bool(changes), "changes": changes, "vacancy": projection}

    def _upsert_resume(self, raw: dict[str, Any], observed_at: str | None = None) -> dict[str, Any]:
        projection = resume_projection(raw)
        observed_at = observed_at or utcnow()
        digest = content_hash(projection)
        area = projection.get("area") or {}
        salary = projection.get("salary") or {}
        old = self.db.one("SELECT id,content_hash FROM resumes WHERE id=?", (projection["id"],))
        created = old is None
        companies = [x.get("company") for x in projection["experience"] if x.get("company")]
        self.db.execute(
            """INSERT INTO resumes(id,title,area_id,area_name,salary_amount,salary_currency,total_experience_months,
               professional_roles_json,skills_json,experience_companies_json,hh_updated_at,first_seen_at,last_seen_at,
               content_hash,projection_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET title=excluded.title,area_id=excluded.area_id,area_name=excluded.area_name,
               salary_amount=excluded.salary_amount,salary_currency=excluded.salary_currency,
               total_experience_months=excluded.total_experience_months,professional_roles_json=excluded.professional_roles_json,
               skills_json=excluded.skills_json,experience_companies_json=excluded.experience_companies_json,
               hh_updated_at=excluded.hh_updated_at,last_seen_at=excluded.last_seen_at,content_hash=excluded.content_hash,
               projection_json=excluded.projection_json""",
            (
                projection["id"], projection.get("title"), area.get("id"), area.get("name"), salary.get("amount"),
                salary.get("currency"), projection.get("total_experience_months"), _json(projection["professional_roles"]),
                _json(projection["skills"]), _json(companies), projection.get("updated_at"), observed_at, observed_at,
                digest, _json(projection),
            ),
        )
        return {"created": created, "resume": projection}

    async def _sync_vacancies(self, watch: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC)
        baseline = watch["last_success_at"] is None
        if baseline:
            date_from = now - timedelta(hours=self.settings.hh_initial_lookback_hours)
        else:
            date_from = _dt(watch["last_success_at"]) - timedelta(minutes=15)
        fixed = {
            "order_by": "publication_time", "date_from": date_from.isoformat(), "date_to": now.isoformat(),
            "responses_count_enabled": True,
        }
        base_query = {k: v for k, v in watch["query"].items() if k not in {"period", "date_from", "date_to", "order_by"}}
        query = {**base_query, **fixed, "per_page": 100}
        matched = 0
        new_items: list[dict[str, Any]] = []
        new_count = 0
        changed = 0
        page = 0
        pages = 1
        found = None
        detail_budget = self.settings.hh_max_details_per_run if self.settings.hh_enrich_details else 0
        while page < pages and page < 20:
            data = await self.hh.request("GET", "/vacancies", params=_params({**query, "page": page}, VACANCY_PARAMS))
            found = data.get("found")
            pages = min(int(data.get("pages", 1)), 20)
            for summary in data.get("items", []):
                raw = summary
                exists = self.db.one("SELECT id FROM vacancies WHERE id=?", (str(summary["id"]),))
                if not exists and detail_budget > 0:
                    try:
                        raw = await self.hh.request("GET", f"/vacancies/{summary['id']}")
                        detail_budget -= 1
                    except HHError as exc:
                        if exc.status_code not in {403, 404}:
                            raise
                result = self._upsert_vacancy(raw)
                vacancy_id = result["vacancy"]["id"]
                matched += 1
                changed += int(result["changed"] and not result["created"])
                was_matched = self.db.one(
                    "SELECT 1 AS x FROM watch_vacancies WHERE watch_id=? AND vacancy_id=?", (watch["id"], vacancy_id)
                )
                self.db.execute(
                    """INSERT INTO watch_vacancies(watch_id,vacancy_id,first_matched_at,last_matched_at) VALUES(?,?,?,?)
                       ON CONFLICT(watch_id,vacancy_id) DO UPDATE SET last_matched_at=excluded.last_matched_at""",
                    (watch["id"], vacancy_id, utcnow(), utcnow()),
                )
                if not baseline and not was_matched:
                    new_count += 1
                    if len(new_items) < 100:
                        new_items.append(result["vacancy"])
            page += 1
        truncated = bool(found and found > 2000) or page < int(data.get("pages", 1))
        if baseline:
            baseline_completed_at = utcnow()
            employer_rows = self.db.query(
                """SELECT DISTINCT v.employer_id FROM vacancies v
                   JOIN watch_vacancies wv ON wv.vacancy_id=v.id
                   WHERE wv.watch_id=? AND v.employer_id IS NOT NULL""",
                (watch["id"],),
            )
            for employer_row in employer_rows:
                self.db.execute(
                    "UPDATE competitors SET baseline_at=COALESCE(baseline_at,?) WHERE employer_id=?",
                    (baseline_completed_at, employer_row["employer_id"]),
                )
        return {
            "watch_id": watch["id"], "kind": "vacancies", "baseline": baseline, "found": found,
            "matched": matched, "new_in_watch": 0 if baseline else new_count, "changed": changed,
            "new_vacancies": new_items, "returned_new": len(new_items),
            "window": {"from": date_from.isoformat(), "to": now.isoformat()},
            "truncated": truncated,
            "warning": "Выдача превышает 2000: разбейте наблюдение по регионам, ролям или работодателям" if truncated else None,
        }

    async def _sync_resumes(self, watch: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC)
        baseline = watch["last_success_at"] is None
        if baseline:
            date_from = now - timedelta(hours=self.settings.hh_initial_lookback_hours)
        else:
            date_from = _dt(watch["last_success_at"]) - timedelta(minutes=15)
        base_query = {k: v for k, v in watch["query"].items() if k not in {"period", "date_from", "date_to", "order_by"}}
        query = {
            **base_query, "order_by": "publication_time", "date_from": date_from.isoformat(),
            "date_to": now.isoformat(), "per_page": 100,
        }
        matched = 0
        new_items: list[dict[str, Any]] = []
        new_count = 0
        page = 0
        pages = 1
        found = None
        while page < pages and page < 20:
            data = await self.hh.request(
                "GET", "/resumes", auth="user", params=_params({**query, "page": page}, RESUME_PARAMS)
            )
            found = data.get("found")
            pages = min(int(data.get("pages", 1)), 20)
            for item in data.get("items", []):
                result = self._upsert_resume(item)
                resume_id = result["resume"]["id"]
                matched += 1
                was_matched = self.db.one(
                    "SELECT 1 AS x FROM watch_resumes WHERE watch_id=? AND resume_id=?", (watch["id"], resume_id)
                )
                self.db.execute(
                    """INSERT INTO watch_resumes(watch_id,resume_id,first_matched_at,last_matched_at) VALUES(?,?,?,?)
                       ON CONFLICT(watch_id,resume_id) DO UPDATE SET last_matched_at=excluded.last_matched_at""",
                    (watch["id"], resume_id, utcnow(), utcnow()),
                )
                if not baseline and not was_matched:
                    new_count += 1
                    if len(new_items) < 100:
                        new_items.append(result["resume"])
            page += 1
        truncated = bool(found and found > 2000) or page < int(data.get("pages", 1))
        return {
            "watch_id": watch["id"], "kind": "resumes", "baseline": baseline, "found": found,
            "matched": matched, "new_in_watch": 0 if baseline else new_count, "new_resumes": new_items,
            "returned_new": len(new_items),
            "truncated": truncated,
            "privacy": "Сохранена только профессиональная проекция; ФИО, контакты, фото и возраст не сохраняются",
        }

    async def search_resumes(self, query: dict[str, Any]) -> dict[str, Any]:
        page = int(query.get("page", 0))
        per_page = min(int(query.get("per_page", 20)), 100)
        if page < 0 or per_page < 1 or (page + 1) * per_page > 2000:
            raise ValueError("page>=0, per_page=1..100, глубина выдачи не более 2000")
        data = await self.hh.request(
            "GET", "/resumes", auth="user", params=_params({**query, "page": page, "per_page": per_page}, RESUME_PARAMS)
        )
        return {
            "found": data.get("found"), "page": data.get("page"), "pages": data.get("pages"),
            "items": [resume_projection(item) for item in data.get("items", [])],
            "privacy": "ФИО, контакты, фото, возраст и действия открытия контактов исключены",
        }

    def new_vacancies(self, hours: int, employer_id: str | None, limit: int) -> dict[str, Any]:
        since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        sql = "SELECT raw_json FROM vacancies WHERE first_seen_at>=?"
        params: list[Any] = [since]
        if employer_id:
            sql += " AND employer_id=?"
            params.append(employer_id)
        sql += " ORDER BY first_seen_at DESC LIMIT ?"
        params.append(min(max(limit, 1), 500))
        return {
            "since_first_seen": since,
            "items": [json.loads(row["raw_json"]) for row in self.db.query(sql, tuple(params))],
            "note": "Отбор по первому наблюдению сервисом, не по published_at",
        }

    def employer_insights(self, employer_id: str | None, area_id: str | None, days: int) -> dict[str, Any]:
        where = ["1=1"]
        params: list[Any] = []
        if employer_id:
            where.append("employer_id=?")
            params.append(employer_id)
        if area_id:
            where.append("area_id=?")
            params.append(area_id)
        rows = self.db.query(
            f"""SELECT id,employer_id,employer_name,name,area_id,area_name,professional_roles_json,salary_json,
                published_at,first_seen_at,archived FROM vacancies WHERE {' AND '.join(where)}""",  # noqa: S608 - where состоит только из фиксированных фрагментов
            tuple(params),
        )
        cutoff = datetime.now(UTC) - timedelta(days=days)
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            groups[row["employer_id"] or "unknown"].append(row)
        output = []
        for key, items in groups.items():
            published_period = [x for x in items if x["published_at"] and _dt(x["published_at"]) >= cutoff]
            first_seen_period = [x for x in items if _dt(x["first_seen_at"]) >= cutoff]
            titles = Counter(x["name"] for x in items)
            areas = Counter(x["area_name"] for x in items if x["area_name"])
            roles: Counter[str] = Counter()
            for item in items:
                for role in json.loads(item["professional_roles_json"]):
                    roles[role.get("name") or role.get("id")] += 1
            published_dates = [x["published_at"] for x in items if x["published_at"]]
            output.append(
                {
                    "employer_id": None if key == "unknown" else key,
                    "employer_name": items[0]["employer_name"],
                    "observed_vacancies": len(items),
                    "not_archived_observed": sum(not x["archived"] for x in items),
                    "published_in_period": len(published_period),
                    "first_seen_in_period": len(first_seen_period),
                    "earliest_published_observed": min(published_dates, key=_dt) if published_dates else None,
                    "latest_published_observed": max(published_dates, key=_dt) if published_dates else None,
                    "database_first_seen": min(x["first_seen_at"] for x in items),
                    "top_titles": titles.most_common(10),
                    "top_professional_roles": roles.most_common(10),
                    "top_areas": areas.most_common(10),
                }
            )
        output.sort(key=lambda x: x["published_in_period"], reverse=True)
        return {
            "period_days": days, "employers": output[:500],
            "interpretation": "published_in_period использует published_at; first_seen_in_period — появление в локальной базе",
            "active_status_warning": "not_archived_observed — состояние последнего снимка, а не гарантия активности сейчас",
        }

    async def manager_activity(self, employer_id: str | None, days: int) -> dict[str, Any]:
        profile = self.hh.user_profile() or await self.hh.request("GET", "/me", auth="user")
        own_employer = profile.get("employer") or {}
        own_id = str(own_employer.get("id") or "")
        if not own_id:
            raise HHError("Авторизованный пользователь не является менеджером работодателя", 403)
        if employer_id and str(employer_id) != own_id:
            raise HHError("Именная атрибуция менеджеров доступна только для собственного работодателя", 403)
        page = 0
        while True:
            data = await self.hh.request(
                "GET", f"/employers/{own_id}/managers", auth="user", params={"page": page, "per_page": 200}
            )
            for manager in data.get("items", []):
                self.db.execute(
                    """INSERT INTO managers(employer_id,id,full_name,position,updated_at) VALUES(?,?,?,?,?)
                       ON CONFLICT(employer_id,id) DO UPDATE SET full_name=excluded.full_name,
                       position=excluded.position,updated_at=excluded.updated_at""",
                    (own_id, str(manager["id"]), manager.get("full_name") or manager.get("name"), manager.get("position"), utcnow()),
                )
            page += 1
            if page >= int(data.get("pages", 1)):
                break
        cutoff = datetime.now(UTC) - timedelta(days=days)
        rows = self.db.query(
            """SELECT v.manager_id,m.full_name,m.position,v.archived,v.published_at
               FROM vacancies v LEFT JOIN managers m ON m.employer_id=v.employer_id AND m.id=v.manager_id
               WHERE v.employer_id=?""",
            (own_id,),
        )
        grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            grouped[(row["manager_id"], row["full_name"], row["position"])].append(row)
        managers = []
        for (manager_id, full_name, position), items in grouped.items():
            published = sorted((x["published_at"] for x in items if x["published_at"]), key=_dt)
            managers.append(
                {
                    "manager_id": manager_id, "full_name": full_name, "position": position,
                    "observed": len(items), "not_archived_observed": sum(not x["archived"] for x in items),
                    "published_in_period": sum(_dt(x) >= cutoff for x in published),
                    "earliest_published": published[0] if published else None,
                    "latest_published": published[-1] if published else None,
                }
            )
        managers.sort(key=lambda x: x["published_in_period"], reverse=True)
        return {
            "employer_id": own_id, "period_days": days, "managers": managers,
            "attribution": "Имя показано только при совпадении manager_id вакансии со справочником менеджеров собственной компании",
        }

    def market_balance(self, area_id: str | None, professional_role_id: str | None, days: int) -> dict[str, Any]:
        cutoff = datetime.now(UTC) - timedelta(days=days)
        vacancy_rows = self.db.query(
            "SELECT professional_roles_json,area_id,published_at,first_seen_at FROM vacancies"
        )
        resume_rows = self.db.query("SELECT professional_roles_json,area_id,hh_updated_at,first_seen_at FROM resumes")
        vacancy_count = 0
        for row in vacancy_rows:
            date = row["published_at"] or row["first_seen_at"]
            roles = json.loads(row["professional_roles_json"])
            if date and _dt(date) >= cutoff and (not area_id or row["area_id"] == area_id) and (
                not professional_role_id or any(str(x.get("id")) == professional_role_id for x in roles)
            ):
                vacancy_count += 1
        resume_count = 0
        for row in resume_rows:
            date = row["hh_updated_at"] or row["first_seen_at"]
            roles = json.loads(row["professional_roles_json"])
            if date and _dt(date) >= cutoff and (not area_id or row["area_id"] == area_id) and (
                not professional_role_id or any(str(x.get("id")) == professional_role_id for x in roles)
            ):
                resume_count += 1
        return {
            "period_days": days, "area_id": area_id, "professional_role_id": professional_role_id,
            "observed_vacancies": vacancy_count, "observed_resumes": resume_count,
            "resumes_per_vacancy": round(resume_count / vacancy_count, 3) if vacancy_count else None,
            "coverage_warning": "Это индекс по наблюдаемой выборке, не полная статистика hh.ru; настройте сопоставимые наблюдения вакансий и резюме",
        }

    async def check_vacancy_lifecycle(self, limit: int = 50) -> dict[str, Any]:
        limit = min(max(limit, 1), 200)
        rows = self.db.query(
            """SELECT v.id,v.raw_json,v.lifecycle_status,v.lifecycle_changed_at FROM vacancies v
               JOIN competitors c ON c.employer_id=v.employer_id
               WHERE c.enabled=1 AND v.archived=0 AND v.lifecycle_status!='not_found'
               ORDER BY v.last_checked_at IS NOT NULL,v.last_checked_at LIMIT ?""",
            (limit,),
        )
        result = {"checked": 0, "active_observed": 0, "archived": 0, "not_found": 0, "temporarily_unavailable": 0}
        for row in rows:
            vacancy_id = row["id"]
            old_status = row["lifecycle_status"] or "active_observed"
            projection = json.loads(row["raw_json"])
            try:
                data = await self.hh.request("GET", f"/vacancies/{vacancy_id}")
                projection = self._upsert_vacancy(data)["vacancy"]
                status = "archived" if projection["archived"] else "active_observed"
            except HHError as exc:
                if exc.status_code == 404:
                    status = "not_found"
                elif exc.status_code == 403:
                    status = "temporarily_unavailable"
                else:
                    raise
            now = utcnow()
            changed_at = now if status != old_status else row.get("lifecycle_changed_at")
            self.db.execute(
                """UPDATE vacancies SET lifecycle_status=?,lifecycle_changed_at=?,last_checked_at=? WHERE id=?""",
                (status, changed_at, now, vacancy_id),
            )
            result["checked"] += 1
            result[status] += 1
            if status in {"archived", "not_found"} and old_status != status:
                employer = projection.get("employer") or {}
                self.db.execute(
                    """INSERT OR IGNORE INTO events(id,source,event_type,occurred_at,vacancy_id,employer_id,manager_id,payload_json)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        uuid.uuid4().hex, "lifecycle", "vacancy.disappeared", now, vacancy_id, employer.get("id"),
                        projection.get("manager_id"),
                        _json({
                            "lifecycle_status": status, "vacancy": projection,
                            "warning": "Исчезновение вакансии не доказывает заморозку найма или высвобождение сотрудников",
                        }),
                    ),
                )
        return result

    async def run_due_lifecycle_checks(self) -> dict[str, Any] | None:
        if not self.db.one("SELECT employer_id FROM competitors WHERE enabled=1 LIMIT 1"):
            return None
        row = self.db.one("SELECT value FROM kv WHERE key='lifecycle_last_run'")
        if row:
            elapsed = datetime.now(UTC) - _dt(json.loads(row["value"]))
            if elapsed < timedelta(minutes=self.settings.hh_lifecycle_interval_minutes):
                return None
        result = await self.check_vacancy_lifecycle(self.settings.hh_lifecycle_check_limit)
        self.db.execute(
            "INSERT INTO kv(key,value) VALUES('lifecycle_last_run',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_json(utcnow()),),
        )
        return result

    def competitor_signals(
        self, hours: int = 24, employer_id: str | None = None, limit: int = 200
    ) -> dict[str, Any]:
        if not 1 <= hours <= 8760 or not 1 <= limit <= 500:
            raise ValueError("hours=1..8760, limit=1..500")
        competitors = [x for x in self.list_competitors() if x["enabled"]]
        if employer_id:
            competitors = [x for x in competitors if x["employer_id"] == str(employer_id)]
        configs = {x["employer_id"]: x for x in competitors}
        signals: list[dict[str, Any]] = []
        since = datetime.now(UTC) - timedelta(hours=hours)

        disappeared = self.db.query(
            "SELECT * FROM events WHERE event_type='vacancy.disappeared' ORDER BY occurred_at DESC"
        )
        for event in disappeared:
            if event["employer_id"] not in configs or _dt(event["occurred_at"]) < since:
                continue
            payload = json.loads(event["payload_json"])
            vacancy = payload.get("vacancy") or {}
            signals.append({
                "type": "vacancy_disappeared", "occurred_at": event["occurred_at"],
                "employer_id": event["employer_id"],
                "employer_name": configs[event["employer_id"]]["name"],
                "vacancy_id": event["vacancy_id"], "role": vacancy.get("name"),
                "area": vacancy.get("area"), "lifecycle_status": payload.get("lifecycle_status"),
                "interpretation": "Сигнал для проверки: закрытие, завершение найма, модерация или скрытие — не доказательство заморозки",
            })

        history = self.db.query(
            "SELECT id,employer_id,raw_json,first_seen_at FROM vacancies ORDER BY first_seen_at"
        )
        prior_roles: dict[str, set[str]] = {}
        for row in history:
            config = configs.get(row["employer_id"])
            if not config:
                continue
            vacancy = json.loads(row["raw_json"])
            first_seen = _dt(row["first_seen_at"])
            role = _canonical_role(vacancy.get("name"), config["role_aliases"])
            baseline_at = config.get("baseline_at")
            if baseline_at and first_seen <= _dt(baseline_at):
                prior_roles.setdefault(row["employer_id"], set()).add(role)
                continue
            if first_seen < since:
                prior_roles.setdefault(row["employer_id"], set()).add(role)
                continue
            if not baseline_at:
                continue
            known_roles = prior_roles.setdefault(row["employer_id"], set())
            if role and role not in known_roles:
                signals.append({
                    "type": "new_role", "occurred_at": row["first_seen_at"],
                    "employer_id": row["employer_id"], "employer_name": config["name"],
                    "vacancy_id": row["id"], "role": vacancy.get("name"), "role_normalized": role,
                    "area": vacancy.get("area"),
                    "interpretation": "Роль впервые появилась после базовой линии; запуск направления и горизонт 6–9 месяцев — гипотеза для проверки",
                })
            known_roles.add(role)
            if _area_matches(vacancy.get("area") or {}, config["priority_areas"]):
                signals.append({
                    "type": "region_overlap", "occurred_at": row["first_seen_at"],
                    "employer_id": row["employer_id"], "employer_name": config["name"],
                    "vacancy_id": row["id"], "role": vacancy.get("name"), "area": vacancy.get("area"),
                    "interpretation": "Новая вакансия конкурента совпала с вашим приоритетным регионом",
                })

        references = self.db.query("SELECT * FROM salary_references")
        snapshots = self.db.query(
            """SELECT s.id AS snapshot_id,s.captured_at,s.snapshot_json,v.employer_id
               FROM vacancy_snapshots s JOIN vacancies v ON v.id=s.vacancy_id
               WHERE s.captured_at>=? ORDER BY s.captured_at""",
            (since.isoformat(),),
        )
        salary_seen: set[tuple[Any, str]] = set()
        for snapshot in snapshots:
            config = configs.get(snapshot["employer_id"])
            if not config or _dt(snapshot["captured_at"]) < since:
                continue
            vacancy = json.loads(snapshot["snapshot_json"])
            role = _canonical_role(vacancy.get("name"), config["role_aliases"])
            if not role or (snapshot["snapshot_id"], role) in salary_seen:
                continue
            salary_from, salary_to, currency = _salary_numbers(vacancy.get("salary"))
            advertised = max(x for x in (salary_from, salary_to) if x is not None) if salary_from is not None or salary_to is not None else None
            if advertised is None or not currency:
                continue
            matching = []
            for reference in references:
                reference_role = _canonical_role(reference["role"], config["role_aliases"])
                area = vacancy.get("area") or {}
                if reference_role == role and reference["currency"].upper() == currency.upper() and (
                    not reference["area_id"] or reference["area_id"] == str(area.get("id") or "")
                ):
                    matching.append(reference)
            matching.sort(key=lambda x: bool(x["area_id"]), reverse=True)
            if not matching:
                continue
            reference = matching[0]
            own_ceiling = reference["salary_to"] if reference["salary_to"] is not None else reference["salary_from"]
            if own_ceiling is None:
                continue
            change_pct = (advertised / own_ceiling - 1) * 100
            if change_pct <= reference["threshold_pct"]:
                continue
            salary_seen.add((snapshot["snapshot_id"], role))
            review_deadline = _dt(snapshot["captured_at"]) + timedelta(days=reference["review_days"])
            signals.append({
                "type": "salary_above_reference", "occurred_at": snapshot["captured_at"],
                "employer_id": snapshot["employer_id"], "employer_name": config["name"],
                "vacancy_id": vacancy.get("id"), "role": vacancy.get("name"), "area": vacancy.get("area"),
                "currency": currency, "advertised_from": salary_from, "advertised_to": salary_to,
                "reference_from": reference["salary_from"], "reference_to": reference["salary_to"],
                "compared_value": advertised, "reference_ceiling": own_ceiling,
                "change_pct": round(change_pct, 2), "threshold_pct": reference["threshold_pct"],
                "review_deadline": review_deadline.isoformat(),
                "interpretation": "Сравнение максимальной опубликованной цифры с верхней границей вашей вилки; проверьте gross/net и занятость",
            })

        signals.sort(key=lambda x: x["occurred_at"], reverse=True)
        counts = Counter(x["type"] for x in signals)
        return {
            "generated_at": utcnow(), "period_hours": hours, "source": "hh.ru",
            "competitors": len(competitors),
            "baseline_pending": [x["employer_id"] for x in competitors if not x.get("baseline_at")],
            "counts": dict(counts), "total": len(signals), "items": signals[:limit],
            "coverage_warning": "Только hh.ru. Карьерные страницы и Авито требуют отдельных разрешённых коннекторов",
            "causality_warning": "Сигналы найма не доказывают запуск продукта, заморозку или высвобождение людей без дополнительной проверки",
        }

    async def check_employer_access(self) -> dict[str, Any]:
        profile = await self.hh.request("GET", "/me", auth="user")
        employer = profile.get("employer") or {}
        manager = profile.get("manager") or {}
        employer_id, manager_id = employer.get("id"), manager.get("id")
        result: dict[str, Any] = {
            "employer_id": employer_id, "employer_name": employer.get("name"), "manager_id": manager_id
        }
        if employer_id and manager_id:
            result["method_access"] = await self.hh.request(
                "GET", f"/employers/{employer_id}/managers/{manager_id}/method_access", auth="user"
            )
            result["active_api_services"] = await self.hh.request(
                "GET", f"/employers/{employer_id}/services/payable_api_actions/active", auth="user"
            )
        return result

    async def subscribe_webhooks(self, actions: list[str] | None = None) -> dict[str, Any]:
        actions = actions or [
            "VACANCY_PUBLICATION_FOR_VACANCY_MANAGER", "VACANCY_CHANGE", "VACANCY_ARCHIVATION",
            "VACANCY_PROLONGATION", "NEW_RESPONSE_OR_INVITATION_VACANCY",
        ]
        allowed = {
            "VACANCY_PUBLICATION_FOR_VACANCY_MANAGER", "VACANCY_CHANGE", "VACANCY_ARCHIVATION",
            "VACANCY_PROLONGATION", "NEW_RESPONSE_OR_INVITATION_VACANCY", "NEW_NEGOTIATION_VACANCY",
            "NEGOTIATION_EMPLOYER_STATE_CHANGE",
        }
        if not actions or set(actions) - allowed:
            raise ValueError("Недопустимый или пустой список событий")
        objects: list[dict[str, Any]] = []
        for action in actions:
            item: dict[str, Any] = {"type": action}
            if action not in {"VACANCY_PUBLICATION_FOR_VACANCY_MANAGER", "NEGOTIATION_EMPLOYER_STATE_CHANGE"}:
                item["settings"] = {"vacancies_only_mine": False}
            objects.append(item)
        return await self.hh.request(
            "POST", "/webhook/subscriptions", auth="user",
            json_body={"url": self.settings.webhook_url, "actions": objects},
        )

    async def handle_webhook(self, body: dict[str, Any]) -> bool:
        event_id = str(body.get("id") or "")
        if not event_id:
            raise ValueError("Вебхук без id")
        if self.db.one("SELECT id FROM events WHERE id=?", (event_id,)):
            return False
        payload = body.get("payload") or {}
        action = str(body.get("action_type") or "unknown")
        vacancy_id = payload.get("vacancy_id")
        projection = None
        if vacancy_id:
            data = await self.hh.request("GET", f"/vacancies/{vacancy_id}", auth="user")
            result = self._upsert_vacancy(data)
            projection = result["vacancy"]
        employer_id = (projection or {}).get("employer", {}).get("id")
        manager_id = payload.get("employer_manager_id") or (projection or {}).get("manager_id")
        self.db.execute(
            """INSERT INTO events(id,source,event_type,occurred_at,vacancy_id,employer_id,manager_id,payload_json)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                event_id, "hh_webhook", action, utcnow(), str(vacancy_id) if vacancy_id else None,
                employer_id, str(manager_id) if manager_id else None, _json(body),
            ),
        )
        return True
