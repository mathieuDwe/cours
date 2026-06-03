# opencode/skills/backend_generation.py

def get_mongodb_boilerplate():
    """Retourne le code de connexion de base à MongoDB pour l'injecter sans surcoût de token."""
    return """from motor.motor_asyncio import AsyncIOMotorClient
import os

MONGO_DETAILS = os.getenv("MONGO_URL", "mongodb://localhost:27017")
client = AsyncIOMotorClient(MONGO_DETAILS)
database = client.network_analyzer
"""