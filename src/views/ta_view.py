"""
SRMS — Phase 2 Database Security Term Project
File:  src/views/ta_view.py
Owner: Marwan Alaa (MLS Security & Academic Staff GUI Engineer)

Matches:
- src/main.py          -> TAView(parent)
- src/db.py            -> execute_sp(), DatabaseError
- src/session.py       -> current_session.username
- src/ui_theme.py      -> COLORS, FONTS, AppButton, AppCard, AppTable, show_error, show_info
- docs/SP_Contract.md  -> sp_TA_ViewStudents, sp_TA_SaveAttendance, sp_ViewAttendance

Security Guarantees:
- Strictly scoped to TA_Courses (assigned courses only).
- ZERO grade fields anywhere in the UI (not even read-only or hidden columns).
"""

from __future__ import annotations

from typing import Any, Optional
import customtkinter as ctk

from db import DatabaseError, execute_sp
from session import current_session
from views.role_upgrade_view import RoleUpgradeView
from ui_theme import (
    COLORS,
    FONTS,
    AppButton,
    AppCard,
    AppTable,
    show_error,
    show_info,
)


class TAView(ctk.CTkFrame):
    """Teaching Assistant dashboard (Clearance Level 2 — Confidential | Zero Grades)."""

    def __init__(self, master: Any) -> None:
        super().__init__(master, fg_color=COLORS["bg_main"])

        self._course_var = ctk.StringVar(value="Assigned Only")
        self._student_key_var = ctk.StringVar()
        self._att_course_var = ctk.StringVar(value="1")
        self._status_var = ctk.StringVar(value="Present (1)")

        self._build_ui()
        self.load_students()
        self.load_attendance()

    def _build_ui(self) -> None:
        # Header
        header = AppCard(self)
        header.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            header,
            text="TA Portal — Assigned Courses & Attendance (No Grade Access)",
            font=FONTS["heading"],
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=16, pady=12)

        # Course filter controls (includes Course 3 so TA negative test can be demoed live)
        controls = AppCard(self)
        controls.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            controls, text="Course Filter:", font=FONTS["body"], text_color=COLORS["text_primary"]
        ).pack(side="left", padx=(16, 6), pady=10)

        ctk.CTkOptionMenu(
            controls,
            variable=self._course_var,
            values=["Assigned Only", "1", "2", "3"],
            width=145,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["primary"],
            button_hover_color=COLORS["primary_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        ).pack(side="left", padx=6, pady=10)

        AppButton(
            controls, text="Load Roster", command=self.load_students, width=120
        ).pack(side="left", padx=8, pady=10)

        AppButton(
            controls, text="Load Attendance", command=self.load_attendance, variant="secondary", width=135
        ).pack(side="left", padx=6, pady=10)

        # Tabs: Roster (NO GRADES), Attendance & Role Upgrade
        tabs = ctk.CTkTabview(
            self,
            fg_color=COLORS["bg_card"],
            segmented_button_fg_color=COLORS["bg_input"],
            segmented_button_selected_color=COLORS["primary"],
            segmented_button_selected_hover_color=COLORS["primary_hover"],
            text_color=COLORS["text_primary"],
        )
        tabs.pack(fill="both", expand=True)

        roster_tab = tabs.add("Assigned Roster (No Grades)")
        att_tab = tabs.add("Attendance")
        upgrade_tab = tabs.add("Request Role Upgrade")
        RoleUpgradeView(upgrade_tab).pack(fill="both", expand=True)

        # Roster Table — ZERO GRADE COLUMNS
        self._roster_table = AppTable(
            roster_tab,
            columns=[
                "StudentKey",
                "StudentID",
                "FullName",
                "Email",
                "Department",
                "CourseID",
                "CourseName",
            ],
            headings=[
                "StdKey",
                "StudentID",
                "Full Name",
                "Email",
                "Department",
                "CourseID",
                "Course",
            ],
            height=10,
            on_select=self._on_student_select,
        )
        self._roster_table.pack(fill="both", expand=True, padx=10, pady=(10, 8))

        # Attendance Save Card
        att_card = AppCard(att_tab, title="Record Attendance (Assigned Courses Only)")
        att_card.pack(fill="x", padx=10, pady=(10, 8))

        row = ctk.CTkFrame(att_card, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=(0, 10))

        ctk.CTkLabel(row, text="StudentKey:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 4)
        )
        ctk.CTkEntry(
            row, textvariable=self._student_key_var, width=75, fg_color=COLORS["bg_input"]
        ).pack(side="left", padx=(0, 12))

        ctk.CTkLabel(row, text="CourseID:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 4)
        )
        ctk.CTkEntry(
            row, textvariable=self._att_course_var, width=75, fg_color=COLORS["bg_input"]
        ).pack(side="left", padx=(0, 12))

        ctk.CTkOptionMenu(
            row,
            variable=self._status_var,
            values=["Present (1)", "Absent (0)"],
            width=125,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["primary"],
            button_hover_color=COLORS["primary_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        ).pack(side="left", padx=(0, 12))

        AppButton(
            row, text="Save Attendance", command=self.save_attendance, variant="success", width=140
        ).pack(side="left", padx=4)

        self._attendance_table = AppTable(
            att_tab,
            columns=[
                "AttendanceID",
                "StudentKey",
                "StudentName",
                "CourseID",
                "CourseName",
                "Status",
                "DateRecorded",
            ],
            headings=[
                "ID",
                "StdKey",
                "Student Name",
                "CourseID",
                "Course",
                "Status",
                "Date Recorded",
            ],
            height=9,
        )
        self._attendance_table.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self._status_label = ctk.CTkLabel(
            self,
            text="Strictly scoped to TA_Courses (ta1 = Courses 1 & 2; Course 3 blocked).",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        )
        self._status_label.pack(anchor="w", pady=(8, 0))

    def _selected_course_id(self) -> Optional[int]:
        val = self._course_var.get().strip()
        if val == "Assigned Only" or not val:
            return None
        try:
            return int(val)
        except ValueError:
            return None

    def _on_student_select(self, row: Optional[dict]) -> None:
        if not row:
            return
        self._student_key_var.set(str(row.get("StudentKey", "")))
        self._att_course_var.set(str(row.get("CourseID", "")))

    def load_students(self) -> None:
        course_id = self._selected_course_id()
        try:
            rows = execute_sp(
                "dbo.sp_TA_ViewStudents",
                (current_session.username, course_id),
            )
            self._roster_table.set_rows(rows)
            self._status_label.configure(
                text=f"Loaded {len(rows)} student row(s) — zero grade access confirmed."
            )
        except DatabaseError as exc:
            show_error(str(exc), title="Access Denied (TA Scope)")
            self._status_label.configure(text=f"Blocked: {exc}")

    def load_attendance(self) -> None:
        course_id = self._selected_course_id()
        try:
            rows = execute_sp(
                "dbo.sp_ViewAttendance",
                (current_session.username, course_id),
            )
            self._attendance_table.set_rows(rows)
        except DatabaseError as exc:
            show_error(str(exc), title="Access Denied (TA Scope)")

    def save_attendance(self) -> None:
        try:
            student_key = int(self._student_key_var.get().strip())
            course_id = int(self._att_course_var.get().strip())
        except ValueError:
            show_error("Select a student or enter valid numeric StudentKey and CourseID.")
            return
        status_bit = 1 if "1" in self._status_var.get() else 0
        try:
            rows = execute_sp(
                "dbo.sp_TA_SaveAttendance",
                (current_session.username, student_key, course_id, status_bit),
            )
            msg = rows[0].get("StatusMessage", "Attendance saved.") if rows else "Attendance saved."
            show_info(msg, title="Attendance Saved")
            self.load_attendance()
        except DatabaseError as exc:
            show_error(str(exc), title="Save Attendance Failed")
