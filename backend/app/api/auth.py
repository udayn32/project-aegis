from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
import pyotp
import jwt
from datetime import datetime, timedelta
from typing import Optional

from app.models.database import db, pwd_context
from app.config import config

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

# JWT Configuration
SECRET_KEY = "aegis_super_secret_key_change_in_production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 8

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

class LoginRequest(BaseModel):
    username: str
    password: str

class MFARequest(BaseModel):
    username: str
    totp_code: str

class Token(BaseModel):
    access_token: str
    token_type: str

def create_access_token(data: dict, expires_delta: timedelta):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth2_scheme)):
    """Dependency to verify JWT token and get current user."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception
        
    user = db.fetch_one("SELECT * FROM users WHERE username = ?", [username])
    if user is None:
        raise credentials_exception
    return user

@router.post("/login")
async def login(request: LoginRequest):
    """Authenticate user and return MFA requirement."""
    user = db.fetch_one("SELECT * FROM users WHERE username = ?", [request.username])
    
    if not user or not pwd_context.verify(request.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password"
        )
        
    # In Aegis, all users require MFA.
    return {
        "status": "success",
        "message": "Credentials verified. MFA required.",
        "requires_mfa": True,
        "username": user["username"]
    }

@router.post("/verify-mfa", response_model=Token)
async def verify_mfa(request: MFARequest):
    """Verify TOTP code and issue JWT token."""
    user = db.fetch_one("SELECT * FROM users WHERE username = ?", [request.username])
    
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    totp = pyotp.TOTP(user["mfa_secret"])
    if not totp.verify(request.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code"
        )
        
    # Issue JWT token valid for 8 hours
    access_token_expires = timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    access_token = create_access_token(
        data={"sub": user["username"]},
        expires_delta=access_token_expires
    )
    
    return {"access_token": access_token, "token_type": "bearer"}

@router.get("/setup-mfa")
async def setup_mfa(username: str):
    """Get the MFA provisioning URI for authenticator apps."""
    user = db.fetch_one("SELECT * FROM users WHERE username = ?", [username])
    
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    # Generate the otpauth:// URI for the QR code
    provisioning_uri = pyotp.totp.TOTP(user["mfa_secret"]).provisioning_uri(
        name=username,
        issuer_name="Project Aegis"
    )
    
    return {"provisioning_uri": provisioning_uri}
