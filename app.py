import os
import secrets
from contextlib import asynccontextmanager
from typing import Dict, Optional

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.openapi.docs import get_swagger_ui_html, get_swagger_ui_oauth2_redirect_html
from fastapi.openapi.utils import get_openapi
from pydantic import BaseModel
from passlib.context import CryptContext
from dotenv import load_dotenv


load_dotenv()



def get_mode() -> str:
    
    mode = os.getenv("MODE", "DEV").upper()
    if mode not in ["DEV", "PROD"]:
        raise ValueError(f"Invalid MODE: {mode}. Must be DEV or PROD")
    return mode

MODE = get_mode()
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "admin123")



security = HTTPBasic()

def authenticate_docs(credentials: HTTPBasicCredentials = Depends(security)) -> bool:
   
    username_valid = secrets.compare_digest(credentials.username, DOCS_USER)
    password_valid = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    
    if not (username_valid and password_valid):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return True



class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=12
)



db: Dict[str, UserInDB] = {}


def get_user(username: str) -> Optional[UserInDB]:
    return db.get(username)

def register_user(user: User) -> UserInDB:
    if get_user(user.username) is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )
    
    hashed_psw = pwd_context.hash(user.password)
    user_in_db = UserInDB(
        username=user.username,
        hashed_password=hashed_psw
    )
    db[user.username] = user_in_db
    return user_in_db

def authenticate_user(credentials: HTTPBasicCredentials = Depends(security)) -> UserInDB:
    username = credentials.username
    password = credentials.password

    user = get_user(username)
    
    if user is None:
        fake_psw = pwd_context.hash("fake_password")
        pwd_context.verify(password, fake_psw)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"}
        )

    if not secrets.compare_digest(username, user.username):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"}
        )
    
    if not pwd_context.verify(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"}
        )
    
    return user



def create_app() -> FastAPI:
   
    
    if MODE == "PROD":
       
        app = FastAPI(
            docs_url=None,     
            redoc_url=None,    
            openapi_url=None    
        )
       
        @app.get("/docs", include_in_schema=False)
        @app.get("/redoc", include_in_schema=False)
        @app.get("/openapi.json", include_in_schema=False)
        async def not_found():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    
    else:  
        app = FastAPI(
            docs_url=None,      
            redoc_url=None,     
            openapi_url="/openapi.json" 
        )
        
        @app.get("/docs", include_in_schema=False, dependencies=[Depends(authenticate_docs)])
        async def custom_swagger_ui_html():
            return get_swagger_ui_html(
                openapi_url="/openapi.json",
                title="API Documentation",
                swagger_js_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js",
                swagger_css_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css",
            )
        
        @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(authenticate_docs)])
        async def custom_openapi():
            return app.openapi()
    
    return app

app = create_app()

@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(user: User):
    user_in_db = register_user(user)
    return {"message": f"Welcome, {user.username}"}

@app.get("/login")
def login(user: UserInDB = Depends(authenticate_user)):
    return {"message": f"You got my secret, welcome {user.username}!"}



@app.get("/mode")
def get_mode_info():
    """Возвращает текущий режим работы приложения"""
    return {"mode": MODE, "docs_available": MODE == "DEV"}