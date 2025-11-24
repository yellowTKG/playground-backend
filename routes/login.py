"""
authorize and authentication wit token
"""

from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt
from pwdlib import PasswordHash
from fastapi import Depends, HTTPException, status, Response, Cookie
from fastapi.routing import APIRouter
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm


from model.model import Token, TokenData, User, UserInDB, RegisterUser

router = APIRouter(
    prefix="/login",
    tags=["login"],
)

# openssl rand -hex 32
SECRET_KEY = "abb110558488e784c5507bd9b3b061bc3e07f64b04ce9b2a9ba220231f19b8d1"
REFRESH_SECRET_KEY = "rbb110558488e784c5507bd9b3b061bc3e07f64b04ce9b2a9ba220231f19b8d1"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_SECONDS = 5 * 60
REFRESH_TOKEN_EXPIRE_SECONDS = 30 * 24 * 60 * 60

fake_user_db = {
    "demo": {
        "username": "demo",
        "hashed_password": "$argon2id$v=19$m=65536,t=3,p=4$dHebaa0dkMGdC40jFMmX/A$Ms7mFN+rivflSIC7wZ2cNLSD0EoU6lcOjTtR6iE9few",
        "disabled": False,
    }
}

password_hash = PasswordHash.recommended()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


def verify_password(plain_password, hashed_password):
    """verify password"""
    return password_hash.verify(plain_password, hashed_password)


def get_password_hash(password):
    """get password hash"""
    return password_hash.hash(password)


def get_user(db, username: str):
    """get user"""
    if username in db:
        user_dict = db[username]
        return UserInDB(**user_dict)


def authenticate_user(fake_db, username: str, password: str):
    """authenticate user"""
    user = get_user(fake_db, username)
    if not user:
        return False
    if not verify_password(password, user.hashed_password):
        return False
    return user


def create_token(
    data: dict,
    secret_key: str,
    expire_seconds: int,
) -> str:
    """create token"""

    # validation
    if not (
        isinstance(data, dict)
        and isinstance(secret_key, str)
        and isinstance(expire_seconds, int)
    ):
        raise ValueError("Invalid data type")

    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(seconds=expire_seconds)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def create_access_token(data: dict):
    """create access token"""
    return create_token(data, SECRET_KEY, ACCESS_TOKEN_EXPIRE_SECONDS)


def create_refresh_token(data: dict):
    """create refresh token"""
    return create_token(data, REFRESH_SECRET_KEY, REFRESH_TOKEN_EXPIRE_SECONDS)


async def get_current_user(access_token: str = Cookie(None)):
    """get current user"""

    if access_token is None:
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        payload = jwt.decode(access_token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        token_data = TokenData(username=username)
    except JWTError:
        raise HTTPException(status_code=401, detail="Unauthorized")

    user = get_user(fake_user_db, username=token_data.username)
    if user is None:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return user


# get active user
async def get_current_active_user(current_user: User = Depends(get_current_user)):
    if current_user.disabled:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user


@router.post("/token", response_model=Token)
async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    response: Response = Response(),
) -> Token:
    user = authenticate_user(fake_user_db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(data={"sub": user.username})
    refresh_token = create_refresh_token(data={"sub": user.username})

    # set cookie
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        max_age=ACCESS_TOKEN_EXPIRE_SECONDS,
        expires=ACCESS_TOKEN_EXPIRE_SECONDS,
        samesite="lax",
        secure=False,
    )

    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        max_age=REFRESH_TOKEN_EXPIRE_SECONDS,
        expires=REFRESH_TOKEN_EXPIRE_SECONDS,
        samesite="lax",
        secure=False,
    )

    return Token(
        access_token=access_token, refresh_token=refresh_token, token_type="bearer"
    )


@router.get("/users/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_active_user)):
    return current_user


@router.get("/users/me/items")
async def read_own_items(current_user: User = Depends(get_current_active_user)):
    return [{"item_id": "Foo", "owner": current_user.username}]


@router.post("/users/register")
async def register(register_user: RegisterUser):
    print(register_user)
    hashed_password = get_password_hash(register_user.password)
    print(hashed_password)
    return hashed_password


@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")
    return {"message": "Logged out"}


@router.post("/refresh")
async def refresh_token(
    refresh_token: str | None = Cookie(default=None), response: Response = None
):
    if not refresh_token:
        raise HTTPException(status_code=401, detail="Refresh token missing")

    try:
        payload = jwt.decode(refresh_token, REFRESH_SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    # Create a new access token
    new_access_token = create_access_token(data={"sub": username})

    # Set the new access token as a cookie
    response.set_cookie(
        key="access_token",
        value=new_access_token,
        httponly=True,
        max_age=ACCESS_TOKEN_EXPIRE_SECONDS,
        expires=ACCESS_TOKEN_EXPIRE_SECONDS,
        samesite="lax",
        secure=False,
    )

    return {"access_token": new_access_token}
