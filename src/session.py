from dataclasses import dataclass
from typing import Optional


@dataclass
class UserSession:
    username: Optional[str] = None
    role: Optional[str] = None
    clearance_level: Optional[int] = None
    user_id: Optional[int] = None

    @property
    def is_authenticated(self) -> bool:
        return bool(self.username and self.role and self.clearance_level is not None)

    def login(self, username: str, role: str, clearance_level: int, user_id: Optional[int] = None) -> None:
        self.username = username
        self.role = role
        self.clearance_level = int(clearance_level)
        self.user_id = user_id

    def clear(self) -> None:
        self.username = None
        self.role = None
        self.clearance_level = None
        self.user_id = None


current_session = UserSession()