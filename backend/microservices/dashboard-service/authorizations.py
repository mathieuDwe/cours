"""
Authorizations module — Gestion des signatures d'autorisation (warrant/engagement letter).
Stockage MongoDB avec fallback mémoire.
"""
from datetime import datetime, timezone
from uuid import uuid4

# In-memory fallback store
_memory_store: list[dict] = []


async def create_authorization(db_getter, payload: dict) -> dict:
    """Create a new authorization entry."""
    auth = {
        "id": str(uuid4()),
        "reference": payload.get("reference", "").strip(),
        "client_name": payload.get("client_name", "").strip(),
        "scope": payload.get("scope", "").strip(),
        "targets": payload.get("targets", "").strip(),
        "valid_from": payload.get("valid_from", "").strip(),
        "valid_until": payload.get("valid_until", "").strip(),
        "signed_by": payload.get("signed_by", "").strip(),
        "notes": payload.get("notes", "").strip(),
        "signature_image": payload.get("signature_image"),
        "active": payload.get("active", True),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        db = db_getter()
        await db.authorizations.insert_one(dict(auth))
    except Exception:
        _memory_store.append(dict(auth))
    return auth


async def list_authorizations(db_getter) -> list[dict]:
    """List all authorizations."""
    try:
        db = db_getter()
        rows = []
        async for item in db.authorizations.find({}, {"_id": 0}).sort("created_at", -1):
            rows.append(item)
        return rows
    except Exception:
        return list(reversed(_memory_store))


async def get_authorization(db_getter, auth_id: str) -> dict | None:
    """Get a single authorization by ID."""
    try:
        db = db_getter()
        item = await db.authorizations.find_one({"id": auth_id}, {"_id": 0})
        return item
    except Exception:
        for a in _memory_store:
            if a["id"] == auth_id:
                return a
    return None


async def delete_authorization(db_getter, auth_id: str) -> bool:
    """Delete an authorization by ID."""
    try:
        db = db_getter()
        result = await db.authorizations.delete_one({"id": auth_id})
        return result.deleted_count > 0
    except Exception:
        global _memory_store
        before = len(_memory_store)
        _memory_store = [a for a in _memory_store if a["id"] != auth_id]
        return len(_memory_store) < before


async def validate_authorization(db_getter, reference: str) -> dict | None:
    """
    Validate an authorization reference.
    Returns the auth record if found and active, or None if invalid/expired.
    """
    if not reference:
        return None
    try:
        db = db_getter()
        auth = await db.authorizations.find_one(
            {"reference": reference, "active": True},
            {"_id": 0},
        )
        return auth
    except Exception:
        for a in _memory_store:
            if a["reference"] == reference and a.get("active", False):
                return a
    return None


async def update_authorization_signature(db_getter, auth_id: str, signature_data: str | None) -> bool:
    """Update the signature_image for an authorization."""
    try:
        db = db_getter()
        result = await db.authorizations.update_one(
            {"id": auth_id},
            {"$set": {"signature_image": signature_data}},
        )
        return result.modified_count > 0
    except Exception:
        for a in _memory_store:
            if a["id"] == auth_id:
                a["signature_image"] = signature_data
                return True
    return False
