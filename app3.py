from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from enum import Enum
import jwt
import secrets
from passlib.context import CryptContext



SECRET_KEY = "your-secret-key-keep-it-safe"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30



class UserRole(str, Enum):
   
    ADMIN = "admin"
    USER = "user"
    GUEST = "guest"

class Permission(str, Enum):
    
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    
    MANAGE_USERS = "manage_users"
    VIEW_REPORTS = "view_reports"
    EXPORT_DATA = "export_data"

ROLE_PERMISSIONS: Dict[UserRole, List[Permission]] = {
    UserRole.ADMIN: [
        Permission.CREATE, Permission.READ, 
        Permission.UPDATE, Permission.DELETE,
        Permission.MANAGE_USERS, Permission.VIEW_REPORTS, 
        Permission.EXPORT_DATA
    ],
    UserRole.USER: [
        Permission.CREATE, Permission.READ, Permission.UPDATE
    ],
    UserRole.GUEST: [
        Permission.READ
    ]
}



pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class UserRegister(BaseModel):
    username: str
    password: str
    role: UserRole = UserRole.USER  

class UserLogin(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in: int

class UserInDB(BaseModel):
    username: str
    hashed_password: str
    role: UserRole
    permissions: List[Permission]

class Resource(BaseModel):
    id: int
    title: str
    content: str
    owner: str
    created_at: datetime

class CreateResourceRequest(BaseModel):
    title: str
    content: str

class UpdateResourceRequest(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None



users_db: Dict[str, UserInDB] = {}

resources_db: Dict[int, Resource] = {}
next_resource_id = 1


def get_user(username: str) -> Optional[UserInDB]:
    return users_db.get(username)

def create_user(username: str, password: str, role: UserRole) -> UserInDB:
    hashed_password = pwd_context.hash(password)
    permissions = ROLE_PERMISSIONS[role]
    
    user = UserInDB(
        username=username,
        hashed_password=hashed_password,
        role=role,
        permissions=permissions
    )
    users_db[username] = user
    return user

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Проверка пароля"""
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Создание JWT токена с ролью пользователя"""
    to_encode = data.copy()
    
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def decode_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )



security = HTTPBearer(auto_error=False)

async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
) -> UserInDB:
    """Получение текущего аутентифицированного пользователя"""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    payload = decode_token(credentials.credentials)
    username: str = payload.get("sub")
    
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload"
        )
    
    user = get_user(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    return user

def require_role(required_roles: List[UserRole]):
    
    async def role_checker(current_user: UserInDB = Depends(get_current_user)):
        if current_user.role not in required_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required roles: {[r.value for r in required_roles]}"
            )
        return current_user
    return role_checker

def require_permission(required_permission: Permission):
    
    async def permission_checker(current_user: UserInDB = Depends(get_current_user)):
        if required_permission not in current_user.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required permission: {required_permission.value}"
            )
        return current_user
    return permission_checker



app = FastAPI(title="RBAC API with JWT Authentication")


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(user_data: UserRegister):
    
    if get_user(user_data.username) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists"
        )
    
    create_user(user_data.username, user_data.password, user_data.role)
    return {"message": f"User '{user_data.username}' created with role '{user_data.role.value}'"}

@app.post("/login")
def login(login_data: UserLogin):
    user = get_user(login_data.username)
    
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    if not secrets.compare_digest(login_data.username, user.username):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed"
        )
    
    if not verify_password(login_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed"
        )
    
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role.value}
    )
    
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )


def get_resource_by_id(resource_id: int) -> Optional[Resource]:
    return resources_db.get(resource_id)

@app.post("/resources", status_code=status.HTTP_201_CREATED)
def create_resource(
    resource_data: CreateResourceRequest,
    current_user: UserInDB = Depends(require_permission(Permission.CREATE))
):
    global next_resource_id
    
    resource = Resource(
        id=next_resource_id,
        title=resource_data.title,
        content=resource_data.content,
        owner=current_user.username,
        created_at=datetime.utcnow()
    )
    resources_db[next_resource_id] = resource
    next_resource_id += 1
    
    return {"message": "Resource created", "resource": resource}

@app.get("/resources")
def list_resources(current_user: UserInDB = Depends(require_permission(Permission.READ))):
    return {"resources": list(resources_db.values())}

@app.get("/resources/{resource_id}")
def get_resource(
    resource_id: int,
    current_user: UserInDB = Depends(require_permission(Permission.READ))
):
    resource = get_resource_by_id(resource_id)
    if resource is None:
        raise HTTPException(status_code=404, detail="Resource not found")
    return resource

@app.put("/resources/{resource_id}")
def update_resource(
    resource_id: int,
    update_data: UpdateResourceRequest,
    current_user: UserInDB = Depends(require_permission(Permission.UPDATE))
):
    
    resource = get_resource_by_id(resource_id)
    if resource is None:
        raise HTTPException(status_code=404, detail="Resource not found")
    
    if current_user.role == UserRole.USER and resource.owner != current_user.username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only edit your own resources"
        )
    
    if update_data.title is not None:
        resource.title = update_data.title
    if update_data.content is not None:
        resource.content = update_data.content
    
    resources_db[resource_id] = resource
    return {"message": "Resource updated", "resource": resource}

@app.delete("/resources/{resource_id}")
def delete_resource(
    resource_id: int,
    current_user: UserInDB = Depends(require_permission(Permission.DELETE))
):
    resource = get_resource_by_id(resource_id)
    if resource is None:
        raise HTTPException(status_code=404, detail="Resource not found")
    
    del resources_db[resource_id]
    return {"message": "Resource deleted"}


@app.get("/admin/users")
def list_users(current_user: UserInDB = Depends(require_role([UserRole.ADMIN]))):
    return {
        "users": [
            {"username": u.username, "role": u.role.value, "permissions": [p.value for p in u.permissions]}
            for u in users_db.values()
        ]
    }

@app.get("/admin/permissions")
def get_permissions(current_user: UserInDB = Depends(require_role([UserRole.ADMIN]))):
    return {
        "role_permissions": {
            role.value: [p.value for p in permissions]
            for role, permissions in ROLE_PERMISSIONS.items()
        }
    }

@app.get("/protected_resource")
def protected_resource(current_user: UserInDB = Depends(get_current_user)):
    
    return {
        "message": f"Welcome, {current_user.username}! You have role: {current_user.role.value}",
        "your_permissions": [p.value for p in current_user.permissions]
    }


@app.get("/demo/admin")
def demo_admin(current_user: UserInDB = Depends(require_role([UserRole.ADMIN]))):
    return {"message": "Admin panel access granted"}

@app.get("/demo/user")
def demo_user(current_user: UserInDB = Depends(require_role([UserRole.ADMIN, UserRole.USER]))):
    return {"message": f"User area access granted for {current_user.username}"}

@app.get("/demo/guest")
def demo_guest(current_user: UserInDB = Depends(require_role([UserRole.ADMIN, UserRole.USER, UserRole.GUEST]))):
    return {"message": "Guest area access granted"}