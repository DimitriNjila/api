from pydantic import BaseModel, EmailStr, field_validator
from typing import List, Dict, Optional
import re

PASSWORD_REGEX = (
    r"^(?=.*[a-z])"
    r"(?=.*[A-Z])"
    r"(?=.*\d)"
    r"(?=.*[@$!%*?&])"
    r"[A-Za-z\d@$!%*?&]{8,}$"
)


class Fruit(BaseModel):
    id: str
    name: str
    color: str
    owner_id: str


class FruitInput(BaseModel):
    name: str
    color: str


class Fruits(BaseModel):
    fruits: List[Fruit]


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str):
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password is too long (maximum 72 bytes)")

        if not re.match(PASSWORD_REGEX, value):
            raise ValueError(
                "Password must be at least 8 characters long and include "
                "uppercase, lowercase, number, and special character"
            )
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class User(BaseModel):
    id: str
    email: str
    hashed_password: str
    is_active: Optional[bool] = False


class Users(BaseModel):
    users: Dict[str, User]
