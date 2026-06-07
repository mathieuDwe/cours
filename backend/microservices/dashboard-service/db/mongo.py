"""
MongoDB client for the dashboard-service.
Optional — the service degrades gracefully if MongoDB is unavailable.
"""
from motor.motor_asyncio import AsyncIOMotorClient

client: AsyncIOMotorClient | None = None
MONGO_URI: str | None = None


def configure(mongo_uri: str | None) -> None:
    global MONGO_URI
    MONGO_URI = mongo_uri


async def connect_mongo() -> None:
    global client
    if MONGO_URI is None:
        import os
        uri = os.environ.get("MONGO_URI", "")
        if not uri:
            raise RuntimeError("MONGO_URI not configured")
    else:
        uri = MONGO_URI
    client = AsyncIOMotorClient(uri)
    await client.admin.command("ping")


async def close_mongo() -> None:
    global client
    if client is not None:
        client.close()
        client = None


def get_database():
    if client is not None:
        return client.get_default_database()
    raise RuntimeError("MongoDB client is not initialized")
