from motor.motor_asyncio import AsyncIOMotorClient

from app.core.config import get_settings


client: AsyncIOMotorClient | None = None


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
    if client is None:
        raise RuntimeError("MongoDB client is not initialized")
    return client.get_default_database()
