"""
SRMS — Phase 2 Database Security Term Project
File:  src/views/guest_view.py
Owner: Marwan Alaa (MLS Security & Academic Staff GUI Engineer)

Matches:
- src/main.py          -> GuestView(parent)
- src/db.py            -> execute_sp(), DatabaseError
- src/ui_theme.py      -> COLORS, FONTS, AppButton, AppCard, AppTable, show_error
- docs/SP_Contract.md  -> sp_Guest_ViewCourses

Security Guarantees:
- Unclassified (Clearance Level 1) public course catalog ONLY.
- Zero Confidential, Secret, or Top Secret data reachable.
"""

from __future__ import annotations

from typing import Any
import customtkinter as ctk

from db import DatabaseError, execute_sp
from session import current_session
from ui_theme import (
    COLORS,
    FONTS,
    AppButton,
    AppCard,
    AppTable,
    show_error,
)


class GuestView(ctk.CTkFrame):
    """Public Unclassified course catalog (Clearance Level 1)."""

    def __init__(self, master: Any) -> None:
        super().__init__(master, fg_color=COLORS["bg_main"])
        self._build_ui()
        self.load_courses()

    def _build_ui(self) -> None:
        header = AppCard(self)
        header.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            header,
            text="Public Course Catalog — Guest (Unclassified)",
            font=FONTS["heading"],
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=16, pady=12)

        AppButton(
            header, text="Refresh Catalog", command=self.load_courses, width=140
        ).pack(side="right", padx=16, pady=10)

        card = AppCard(self, title="Available Courses (Public Information Only)")
        card.pack(fill="both", expand=True)

        self._table = AppTable(
            card,
            columns=["CourseID", "CourseName", "Description", "PublicInfo"],
            headings=["ID", "Course Name", "Description", "Public Info"],
            height=14,
        )
        self._table.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        self._status_label = ctk.CTkLabel(
            self,
            text="Viewing Unclassified public courses only (Level 1).",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        )
        self._status_label.pack(anchor="w", pady=(8, 0))

    def load_courses(self) -> None:
        caller = current_session.username or "guest1"
        try:
            rows = execute_sp("dbo.sp_Guest_ViewCourses", (caller,))
            self._table.set_rows(rows)
            self._status_label.configure(
                text=f"Loaded {len(rows)} Unclassified public course(s)."
            )
        except DatabaseError as exc:
            show_error(str(exc), title="Error Loading Catalog")
            self._status_label.configure(text=f"Error: {exc}")
