from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel
import logging
import uuid

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT config
SECRET_KEY = "opencode-osint-secret-key-2026"  # Will move to env later
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 8


# Models
class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    user_id: str


class RegisterRequest(BaseModel):
    username: str
    password: str
    full_name: str = ""


def get_db():
    from app.db.mongo import get_database
    return get_database()


async def get_user(db, username: str):
    try:
        user = await db.users.find_one({"username": username}, {"_id": 0})
        return user
    except Exception:
        return None


async def create_user(db, username: str, hashed_password: str, full_name: str = ""):
    user = {
        "id": str(uuid.uuid4()),
        "username": username,
        "hashed_password": hashed_password,
        "full_name": full_name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "role": "analyst",
        "active": True,
    }
    try:
        await db.users.insert_one(user)
    except Exception:
        # If the insert fails (e.g. duplicate key race), try to find the existing user
        existing = await get_user(db, username)
        if existing:
            return existing
        raise
    return user


def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: str = payload.get("user_id")
        if username is None or user_id is None:
            raise HTTPException(status_code=401, detail="Token invalide")
    except JWTError:
        raise HTTPException(status_code=401, detail="Token invalide")
    return {"username": username, "user_id": user_id}


# Optional auth: returns None instead of raising 401 when no token
_optional_security = HTTPBearer(auto_error=False)

async def get_optional_user(credentials: HTTPAuthorizationCredentials = Depends(_optional_security)):
    """Like get_current_user but returns None if no token or invalid token."""
    if credentials is None:
        return None
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            return None
        return {"username": username, "user_id": payload.get("user_id")}
    except JWTError:
        return None


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest):
    try:
        db = get_db()
        user = await get_user(db, payload.username)
        if not user or not pwd_context.verify(payload.password, user["hashed_password"]):
            raise HTTPException(status_code=401, detail="Identifiants incorrects")
        token = create_access_token({"sub": user["username"], "user_id": user["id"]})
        return TokenResponse(access_token=token, username=user["username"], user_id=user["id"])
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")


@router.post("/register", response_model=TokenResponse)
async def register(payload: RegisterRequest):
    try:
        db = get_db()
        existing = await get_user(db, payload.username)
        if existing:
            raise HTTPException(status_code=409, detail="Nom d'utilisateur déjà pris")
        if len(payload.password) < 4:
            raise HTTPException(status_code=400, detail="Mot de passe trop court (min 4 caractères)")
        hashed = pwd_context.hash(payload.password)
        user = await create_user(db, payload.username, hashed, payload.full_name)
        token = create_access_token({"sub": user["username"], "user_id": user["id"]})
        return TokenResponse(access_token=token, username=user["username"], user_id=user["id"])
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Register error: {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du serveur")


@router.get("/verify")
async def verify_token(current_user: dict = Depends(get_current_user)):
    return {"valid": True, "username": current_user["username"], "user_id": current_user["user_id"]}


async def init_default_admin():
    """Create default admin user if none exists on first startup."""
    try:
        db = get_db()
        existing = await db.users.count_documents({})
        if existing == 0:
            hashed = pwd_context.hash("admin")
            await create_user(db, "admin", hashed, "Default Admin")
            logger.info("Created default admin user (admin / admin)")
    except Exception:
        pass
