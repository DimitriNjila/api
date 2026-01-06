from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Response, Cookie
from fastapi.middleware.cors import CORSMiddleware
from uuid import uuid4
from passlib.context import CryptContext
from app.schemas import Fruit, FruitInput, Fruits, RegisterRequest, LoginRequest, Users


app = FastAPI()
# Password hashing context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def get_current_user_id(session_id: Optional[str] = Cookie(default=None)) -> str:
    print("Session ID:", session_id)
    if not session_id:
        raise HTTPException(status_code=401, detail="Not authenticated")

    user_id = memory_db["sessions"].get(session_id)
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid session")
    return user_id


# CORS configuration
origins = ["http://localhost:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# In-memory "database"
memory_db = {"users": {}, "sessions": {}, "fruits": []}


@app.get("/users", response_model=Users)
def get_users():
    print(memory_db)
    return Users(users=memory_db["users"])


@app.post("/auth/register", status_code=201)
def register_user(data: RegisterRequest):
    email = data.email.lower().strip()

    if email in memory_db["users"]:
        raise HTTPException(status_code=409, detail="Email already registered")
    user_id = str(uuid4())

    memory_db["users"][email] = {
        "id": user_id,
        "email": email,
        "hashed_password": pwd_context.hash(data.password),
    }
    print(memory_db)
    return {"id": user_id, "email": email}


@app.post("/auth/login")
def login_user(data: LoginRequest, response: Response):
    email = data.email.lower().strip()
    user = memory_db["users"].get(email)
    if not user or not pwd_context.verify(data.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    session_token = str(uuid4())
    memory_db["sessions"][session_token] = user["id"]
    response.set_cookie(key="session_token", value=session_token, httponly=True)
    print(memory_db)
    return {"message": "Login successful", "user_id": user["id"]}


@app.post("/auth/logout")
def logout_user(response: Response, session_token: str = Cookie(None)):
    if session_token and session_token in memory_db["sessions"]:
        del memory_db["sessions"][session_token]
    response.delete_cookie(key="session_token")
    return {"message": "Logout successful"}


@app.get("/fruits", response_model=Fruits)
def get_fruits(user_id: str = Depends(get_current_user_id)):
    return Fruits(fruits=memory_db["fruits"])


@app.post("/fruits", response_model=Fruit, status_code=201)
def add_fruit(payload: FruitInput, user_id: str = Depends(get_current_user_id)):
    fruit = Fruit(
        id=str(uuid4()),
        name=payload.name,
        color=payload.color,
        owner_id=user_id,
    )
    memory_db["fruits"].append(fruit)
    return fruit


@app.delete("/fruits/{fruit_id}", response_model=Fruits)
def delete_fruit(fruit_id: str, user_id: str = Depends(get_current_user_id)):
    fruit = next((fruit for fruit in memory_db["fruits"] if fruit.id == fruit_id), None)
    if not fruit:
        raise HTTPException(status_code=404, detail="Fruit not found")
    if fruit.owner_id != user_id:
        raise HTTPException(
            status_code=403, detail="Not authorized to delete this fruit"
        )
    memory_db["fruits"] = [
        fruit for fruit in memory_db["fruits"] if fruit.id != fruit_id
    ]
    return Fruits(fruits=memory_db["fruits"])
