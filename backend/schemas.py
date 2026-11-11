from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict


class EventIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    event_type: str = Field(min_length=2, max_length=80)
    source_ip: str = Field(min_length=3, max_length=64)

    username: str | None = Field(default=None, max_length=120)
    message: str = Field(default="", max_length=2000)
    outcome: str = Field(default="unknown", max_length=30)

    # Network monitoring fields
    destination_ip: str | None = Field(default=None, max_length=64)
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=20)

    occurred_at: datetime | None = None