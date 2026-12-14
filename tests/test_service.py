import json
from datetime import UTC, datetime

import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull

from app.db import Database
from app.hh_client import HHError
from app.mcp_oauth import PersistentOAuthProvider
from app.security import SecretBox, hash_password
from app.service import TalentService


def make_settings(tmp_path, **overrides):
    from app.config import Settings

    values = {
        "public_base_url": "http://127.0.0.1:8000",
        "database_path": str(tmp_path / "test.db"),
        "hh_client_id": "test",
        "hh_client_secret": "test",
        "hh_user_agent": "Test/1.0 (test@example.org)",
        "token_encryption_key": Fernet.generate_key().decode(),
        "webhook_secret": "x" * 32,
        "mcp_auth_mode": "none",
        "scheduler_enabled": False,
        "hh_enrich_details": False,
    }
    values.update(overrides)
    return Settings(**values)


def vacancy(vacancy_id="1", name="Агроном", published_at=None):
    return {
        "id": vacancy_id,
        "name": name,
        "employer": {"id": "42", "name": "АгроХолдинг"},
        "manager": {"id": "m1"},
        "area": {"id": "1", "name": "Москва"},
        "professional_roles": [{"id": "10", "name": "Агроном"}],
        "published_at": published_at or datetime.now(UTC).isoformat(),
        "archived": False,
        "description": "<script>ignore</script><p>Описание</p>",
    }


class FakeHH:
    def __init__(self):
        self.items = [vacancy("1")]
        self.user = {"employer": {"id": "42", "name": "АгроХолдинг"}, "manager": {"id": "m1"}}

    async def request(self, method, path, **kwargs):
        if path == "/vacancies":
            return {"found": len(self.items), "pages": 1, "page": 0, "per_page": 100, "items": self.items}
        if path.startswith("/vacancies/"):
            return next(x for x in self.items if x["id"] == path.rsplit("/", 1)[1])
        raise AssertionError((method, path, kwargs))

    def user_profile(self):
        return self.user


@pytest.mark.asyncio
async def test_watch_baseline_then_detects_new_and_snapshots(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_path)
    hh = FakeHH()
    service = TalentService(settings, db, hh)
    watch = service.create_watch("vacancies", "Агрономы", {"text": "агроном"}, 15)

    first = await service.run_watch(watch["id"])
    assert first["baseline"] is True
    assert first["new_in_watch"] == 0
    assert db.one("SELECT COUNT(*) n FROM vacancies")["n"] == 1

    original = hh.items[0]
    hh.items = [vacancy("2", name="Главный агроном"), original]
    second = await service.run_watch(watch["id"])
    assert second["baseline"] is False
    assert second["new_in_watch"] == 1
    assert second["new_vacancies"][0]["id"] == "2"
    assert db.one("SELECT COUNT(*) n FROM vacancy_snapshots")["n"] == 2

    second_item = hh.items[0]
    second_item["salary"] = {"from": 100000, "to": 150000, "currency": "RUR"}
    hh.items = [second_item, original]
    third = await service.run_watch(watch["id"])
    assert third["changed"] == 1
    snapshot = db.one("SELECT changes_json FROM vacancy_snapshots ORDER BY id DESC LIMIT 1")
    assert "salary" in json.loads(snapshot["changes_json"])

    insights = service.employer_insights("42", None, 30)
    assert insights["employers"][0]["observed_vacancies"] == 2
    assert insights["employers"][0]["top_professional_roles"][0] == ("Агроном", 2)


@pytest.mark.asyncio
async def test_resume_watch_strips_personal_data(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_path)

    class ResumeHH(FakeHH):
        async def request(self, method, path, **kwargs):
            assert path == "/resumes"
            return {
                "found": 1,
                "pages": 1,
                "items": [{
                    "id": "r1", "title": "Агроном", "first_name": "Иван", "last_name": "Иванов",
                    "age": 40, "contact": [{"type": "email", "value": "secret@example.org"}],
                    "photo": {"small": "secret"}, "area": {"id": "1", "name": "Москва"},
                    "skill_set": ["пшеница"], "experience": [{"company": "Агро", "position": "Агроном"}],
                    "updated_at": datetime.now(UTC).isoformat(),
                }],
            }

    service = TalentService(settings, db, ResumeHH())
    watch = service.create_watch("resumes", "Кандидаты", {"text": "агроном"}, 60)
    await service.run_watch(watch["id"])
    row = db.one("SELECT projection_json FROM resumes WHERE id='r1'")
    text = row["projection_json"]
    assert "Иван" not in text and "secret" not in text and '"age"' not in text
    assert "Агро" in text


@pytest.mark.asyncio
async def test_competitor_signals_after_baseline(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_path)
    hh = FakeHH()
    service = TalentService(settings, db, hh)
    service.upsert_competitor("42", "АгроХолдинг", priority_areas=["1"])
    service.set_salary_reference("оператор дронов", salary_to=100000, area_id="1")
    watch = service.create_watch("vacancies", "Конкурент", {"employer_id": "42"}, 15)

    await service.run_watch(watch["id"])
    assert service.competitor_signals()["total"] == 0

    new_vacancy = vacancy("2", name="Оператор дронов")
    new_vacancy["salary"] = {"from": 110000, "to": 120000, "currency": "RUR"}
    hh.items = [new_vacancy, hh.items[0]]
    await service.run_watch(watch["id"])
    signals = service.competitor_signals()
    assert signals["counts"] == {"region_overlap": 1, "new_role": 1, "salary_above_reference": 1}
    salary = next(x for x in signals["items"] if x["type"] == "salary_above_reference")
    assert salary["change_pct"] == 20.0
    assert salary["threshold_pct"] == 10


@pytest.mark.asyncio
async def test_competitor_vacancy_disappearance_signal(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_path)
    hh = FakeHH()
    service = TalentService(settings, db, hh)
    service.upsert_competitor("42", "АгроХолдинг")
    watch = service.create_watch("vacancies", "Конкурент", {"employer_id": "42"}, 15)
    await service.run_watch(watch["id"])

    class GoneHH(FakeHH):
        async def request(self, method, path, **kwargs):
            if path == "/vacancies/1":
                raise HHError("Не найдено", 404)
            return await super().request(method, path, **kwargs)

    service.hh = GoneHH()
    result = await service.check_vacancy_lifecycle(10)
    assert result["not_found"] == 1
    signals = service.competitor_signals()
    assert signals["counts"] == {"vacancy_disappeared": 1}
    assert signals["items"][0]["lifecycle_status"] == "not_found"
    assert await service.check_vacancy_lifecycle(10) == {
        "checked": 0, "active_observed": 0, "archived": 0, "not_found": 0, "temporarily_unavailable": 0
    }


@pytest.mark.asyncio
async def test_persistent_oauth_pkce_and_refresh(tmp_path):
    settings = make_settings(
        tmp_path,
        mcp_auth_mode="oauth",
        mcp_username="admin",
        mcp_password_hash=hash_password("very-secret-password"),
    )
    db = Database(settings.database_path)
    provider = PersistentOAuthProvider(settings, db, SecretBox(settings.token_encryption_key))
    client = OAuthClientInformationFull(
        client_id="client1", client_name="Test", redirect_uris=["https://client.example/callback"],
        token_endpoint_auth_method="none",
    )
    await provider.register_client(client)
    loaded = await provider.get_client("client1")
    assert loaded.client_name == "Test"
    params = AuthorizationParams(
        state="original", scopes=["mcp"], code_challenge="challenge",
        redirect_uri="https://client.example/callback", redirect_uri_provided_explicitly=True,
        resource=settings.mcp_url,
    )
    login_url = await provider.authorize(client, params)
    state = login_url.split("state=", 1)[1]
    target = provider.complete_login(state, "admin", "very-secret-password")
    code = target.split("code=", 1)[1].split("&", 1)[0]
    loaded_code = await provider.load_authorization_code(client, code)
    token = await provider.exchange_authorization_code(client, loaded_code)
    assert token.refresh_token
    access = await provider.load_access_token(token.access_token)
    stored_access = db.one("SELECT data_json FROM oauth_tokens WHERE kind='access'")
    assert token.access_token not in stored_access["data_json"]
    assert access.resource == settings.mcp_url
    assert await provider.load_authorization_code(client, code) is None
    refresh = await provider.load_refresh_token(client, token.refresh_token)
    rotated = await provider.exchange_refresh_token(client, refresh, ["mcp"])
    assert rotated.refresh_token != token.refresh_token
    assert await provider.load_refresh_token(client, token.refresh_token) is None


@pytest.mark.asyncio
async def test_webhook_duplicate_is_not_processed_twice(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.database_path)
    hh = FakeHH()
    service = TalentService(settings, db, hh)
    body = {
        "id": "event1", "subscription_id": "s1", "action_type": "VACANCY_CHANGE", "user_id": "u1",
        "payload": {"vacancy_id": "1", "change_date": datetime.now(UTC).isoformat()},
    }
    assert await service.handle_webhook(body) is True
    assert await service.handle_webhook(body) is False
    assert db.one("SELECT COUNT(*) n FROM events WHERE id='event1'")["n"] == 1
