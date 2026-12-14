import hashlib
import html
import json
import re
from typing import Any

SENSITIVE_RESUME_FIELDS = {
    "first_name",
    "last_name",
    "middle_name",
    "contact",
    "contacts",
    "site",
    "photo",
    "creds",
    "birth_date",
    "age",
    "gender",
    "download",
    "owner",
    "actions",
}


def html_to_text(value: str | None, limit: int = 50000) -> str | None:
    if value is None:
        return None
    value = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", value, flags=re.IGNORECASE | re.DOTALL)
    value = re.sub(r"<br\s*/?>|</p>|</li>|</div>", "\n", value, flags=re.IGNORECASE)
    value = re.sub(r"<[^>]+>", " ", value)
    value = html.unescape(value)
    value = re.sub(r"[ \t]+", " ", value)
    value = re.sub(r"\n\s*\n+", "\n", value).strip()
    return value[:limit]


def _ids(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    return [
        {k: item[k] for k in ("id", "name") if item.get(k) is not None}
        for item in items
        if isinstance(item, dict)
    ]


def vacancy_projection(value: dict[str, Any]) -> dict[str, Any]:
    employer = value.get("employer") or {}
    area = value.get("area") or {}
    department = value.get("department") or {}
    manager = value.get("manager") or {}
    salary = value.get("salary_range") or value.get("salary")
    return {
        "id": str(value["id"]),
        "name": value.get("name"),
        "employer": {
            k: employer.get(k)
            for k in ("id", "name", "alternate_url", "trusted", "accredited_it_employer")
            if employer.get(k) is not None
        },
        "manager_id": manager.get("id"),
        "department": {"id": department.get("id"), "name": department.get("name")}
        if department
        else None,
        "area": {"id": area.get("id"), "name": area.get("name")} if area else None,
        "professional_roles": _ids(value.get("professional_roles")),
        "key_skills": _ids(value.get("key_skills")),
        "salary": salary,
        "experience": value.get("experience"),
        "employment": value.get("employment"),
        "employment_form": value.get("employment_form"),
        "schedule": value.get("schedule"),
        "work_format": value.get("work_format"),
        "published_at": value.get("published_at"),
        "created_at": value.get("created_at"),
        "initial_created_at": value.get("initial_created_at"),
        "expires_at": value.get("expires_at"),
        "archived": bool(value.get("archived", False)),
        "alternate_url": value.get("alternate_url"),
        "previous_id": value.get("previous_id"),
        "counters": value.get("counters"),
        "snippet": value.get("snippet"),
        "description_text": html_to_text(value.get("description")) if value.get("description") else None,
    }


def resume_projection(value: dict[str, Any]) -> dict[str, Any]:
    area = value.get("area") or {}
    salary = value.get("salary") or {}
    experience = []
    for item in value.get("experience") or []:
        if not isinstance(item, dict):
            continue
        employer = item.get("employer") or {}
        experience.append(
            {
                "start": item.get("start"),
                "end": item.get("end"),
                "position": item.get("position"),
                "company": item.get("company"),
                "company_id": item.get("company_id"),
                "employer_id": employer.get("id"),
            }
        )
    total_experience = value.get("total_experience") or {}
    return {
        "id": str(value["id"]),
        "title": value.get("title"),
        "area": {"id": area.get("id"), "name": area.get("name")} if area else None,
        "salary": {"amount": salary.get("amount"), "currency": salary.get("currency")}
        if salary
        else None,
        "total_experience_months": total_experience.get("months"),
        "professional_roles": _ids(value.get("professional_roles")),
        "skills": _ids(value.get("skill_set") or value.get("key_skills")),
        "experience": experience,
        "education_level": value.get("education", {}).get("level")
        if isinstance(value.get("education"), dict)
        else None,
        "employments": _ids(value.get("employments")),
        "work_format": _ids(value.get("work_format")),
        "updated_at": value.get("updated_at"),
        "created_at": value.get("created_at"),
        "can_view_full_info": value.get("can_view_full_info"),
    }


def content_hash(projection: dict[str, Any]) -> str:
    encoded = json.dumps(projection, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def changed_fields(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    ignored = {"counters"}
    return sorted(
        key
        for key in set(old) | set(new)
        if key not in ignored and old.get(key) != new.get(key)
    )
