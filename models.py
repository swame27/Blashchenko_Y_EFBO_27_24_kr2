from pydantic import BaseModel, EmailStr, field_validator, model_validator
from typing import Optional, Annotated
from fastapi import Header, HTTPException
import re

# Задание 3.1
class UserCreate(BaseModel):
    name: str
    email: EmailStr
    age: Optional[int] = None
    is_subscribed: Optional[bool] = None

    @field_validator("age")
    @classmethod
    def age_must_be_positive(cls, v):
        if v is not None and v <= 0:
            raise ValueError("age must be a positive integer")
        return v


# Задания 5.1 / 5.2 / 5.3
class LoginRequest(BaseModel):
    username: str
    password: str

# Задание 5.5 


ACCEPT_LANGUAGE_RE = re.compile(
    r'^[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})?(,\s*[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})?(;q=\d(\.\d)?)?)*$'
)


class CommonHeaders(BaseModel):
    user_agent: str
    accept_language: str

    @classmethod
    def __get_validators__(cls):
        yield cls._validate

    @classmethod
    def _validate(cls, v):
        return v

    model_config = {"arbitrary_types_allowed": True}

    @field_validator("user_agent")
    @classmethod
    def ua_not_empty(cls, v):
        if not v:
            raise ValueError("User-Agent header is required")
        return v

    @field_validator("accept_language")
    @classmethod
    def validate_accept_language(cls, v):
        if not v:
            raise ValueError("Accept-Language header is required")
        if not ACCEPT_LANGUAGE_RE.match(v):
            raise ValueError(
                "Accept-Language has invalid format. "
                "Expected format like: en-US,en;q=0.9,es;q=0.8"
            )
        return v

    # FastAPI dependency injection через __init__ с Header(...)
    def __init__(
        self,
        user_agent: Annotated[Optional[str], Header()] = None,
        accept_language: Annotated[Optional[str], Header()] = None,
    ):
        if not user_agent:
            raise HTTPException(status_code=400, detail="Missing required header: User-Agent")
        if not accept_language:
            raise HTTPException(status_code=400, detail="Missing required header: Accept-Language")

        if not ACCEPT_LANGUAGE_RE.match(accept_language):
            raise HTTPException(
                status_code=400,
                detail="Accept-Language has invalid format. Expected e.g. en-US,en;q=0.9,es;q=0.8"
            )

        super().__init__(user_agent=user_agent, accept_language=accept_language)
