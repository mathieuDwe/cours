from motor.motor_asyncio import AsyncIOMotorClient

from app.core.config import get_settings


client: AsyncIOMotorClient | None = None

# Flag for test mode: when set, get_database() returns a simple fallback
# instead of raising RuntimeError, allowing tests to run without MongoDB.
_test_fallback_db: object | None = None


def set_test_fallback_db(fallback: object | None) -> None:
    """Set a test fallback database (used by conftest.py)."""
    global _test_fallback_db
    _test_fallback_db = fallback


async def connect_mongo() -> None:
    global client
    client = AsyncIOMotorClient(get_settings().mongo_uri)
    await client.admin.command("ping")


async def close_mongo() -> None:
    global client
    if client is not None:
        client.close()
        client = None


def get_database():
    if client is not None:
        return client.get_default_database()
    if _test_fallback_db is not None:
        return _test_fallback_db
    raise RuntimeError("MongoDB client is not initialized")
