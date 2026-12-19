"""
SRMS — Phase 2 Database Security Term Project
File:  src/views/instructor_view.py
Owner: Marwan Alaa (MLS Security & Academic Staff GUI Engineer)

Matches:
- src/main.py          -> InstructorView(parent)
- src/db.py            -> execute_sp(), DatabaseError
- src/session.py       -> current_session.username
- src/ui_theme.py      -> COLORS, FONTS, AppButton, AppCard, AppTable, show_error, show_info
- src/security_ui.py   -> install(), lock_panel(), refresh_lock(), unlock_panel(),
                          secure_button(), block_action()
- docs/SP_Contract.md  -> sp_Instructor_ViewGrades, sp_Instructor_SaveGrade,
                          sp_Instructor_PublishGrade, sp_ViewAttendance,
                          sp_MLS_UpdateCoursePublicInfo
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
import customtkinter as ctk

from db import DatabaseError, execute_sp
from session import current_session
import security_ui
from ui_theme import (
    COLORS,
    FONTS,
    AppButton,
    AppCard,
    AppTable,
    show_error,
    show_info,
)


class InstructorView(ctk.CTkFrame):
    """Instructor dashboard (Clearance Level 3 — Secret) with Flow Control lock."""

    def __init__(self, master: Any) -> None:
        super().__init__(master, fg_color=COLORS["bg_main"])

        # Ensure Abdelrahman's Flow Control lock is active even if main.py
        # has not yet called security_ui.install(root).
        if getattr(security_ui, "_root", None) is None:
            security_ui.install(self.winfo_toplevel())

        self._course_var = ctk.StringVar(value="All Courses")
        self._student_key_var = ctk.StringVar()
        self._grade_course_var = ctk.StringVar(value="1")
        self._grade_value_var = ctk.StringVar()
        self._publish_grade_id_var = ctk.StringVar()
        self._publish_state_var = ctk.StringVar(value="Publish (1)")

        self._grade_rows: List[Dict[str, Any]] = []

        self._build_ui()
        self.load_grades()
        self.load_attendance()

        self.bind("<Destroy>", self._on_destroy, add="+")

    def _build_ui(self) -> None:
        # Top header bar
        header = AppCard(self)
        header.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            header,
            text="Instructor Portal — Grades & Attendance (Secret)",
            font=FONTS["heading"],
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=16, pady=12)

        ctk.CTkLabel(
            header,
            text="Flow Control Lock Active (Level 3)",
            font=FONTS["small"],
            text_color=COLORS["warning"],
        ).pack(side="left", padx=10)

        # Course filter + NWD demo controls
        controls = AppCard(self)
        controls.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            controls, text="Filter Course:", font=FONTS["body"], text_color=COLORS["text_primary"]
        ).pack(side="left", padx=(16, 6), pady=10)

        self._course_menu = ctk.CTkOptionMenu(
            controls,
            variable=self._course_var,
            values=["All Courses", "1", "2", "3"],
            width=130,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["primary"],
            button_hover_color=COLORS["primary_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        self._course_menu.pack(side="left", padx=6, pady=10)

        AppButton(
            controls, text="Refresh Data", command=self._refresh_all, width=120
        ).pack(side="left", padx=8, pady=10)

        # Disabled export button proving Flow Control Bonus (+1)
        self._export_btn = AppButton(
            controls, text="Export CSV (Locked)", variant="secondary", width=165
        )
        self._export_btn.pack(side="right", padx=(6, 16), pady=10)
        security_ui.secure_button(self._export_btn, "Secret", action="Export CSV")

        # Live Bonus (+1) Bell-LaPadula No Write Down proof button
        AppButton(
            controls,
            text="Test No Write Down (NWD)",
            command=self.test_no_write_down,
            variant="danger",
            width=195,
        ).pack(side="right", padx=6, pady=10)

        # Tabs (Secret-level data panels)
        self._tabs = ctk.CTkTabview(
            self,
            fg_color=COLORS["bg_card"],
            segmented_button_fg_color=COLORS["bg_input"],
            segmented_button_selected_color=COLORS["primary"],
            segmented_button_selected_hover_color=COLORS["primary_hover"],
            text_color=COLORS["text_primary"],
        )
        self._tabs.pack(fill="both", expand=True)

        self._grades_tab = self._tabs.add("Grades (Secret)")
        self._attendance_tab = self._tabs.add("Attendance (Secret)")

        self._build_grades_tab()
        self._build_attendance_tab()

        # Apply Abdelrahman's Flow Control lock to Secret data panels
        security_ui.lock_panel(self._grades_table, "Secret")
        security_ui.lock_panel(self._attendance_table, "Secret")

        self._status_label = ctk.CTkLabel(
            self,
            text="Ready — Copy/Paste/Export blocked on Secret grade & attendance tables.",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        )
        self._status_label.pack(anchor="w", pady=(8, 0))

    def _build_grades_tab(self) -> None:
        self._grades_table = AppTable(
            self._grades_tab,
            columns=[
                "GradeID",
                "StudentKey",
                "StudentID",
                "StudentName",
                "CourseID",
                "CourseName",
                "GradeValue",
                "IsPublished",
            ],
            headings=[
                "GradeID",
                "StdKey",
                "StudentID",
                "Student Name",
                "CourseID",
                "Course",
                "Grade",
                "Published",
            ],
            height=9,
        )
        self._grades_table.pack(fill="both", expand=True, padx=10, pady=(10, 8))

        # Action panel stays OUTSIDE the locked table because security_ui.lock_panel
        # disables Treeview selection (selectmode="none") on locked widgets.
        save_card = AppCard(self._grades_tab, title="Save / Update Grade (Encrypted AES-256)")
        save_card.pack(fill="x", padx=10, pady=(0, 8))

        row1 = ctk.CTkFrame(save_card, fg_color="transparent")
        row1.pack(fill="x", padx=14, pady=(0, 10))

        ctk.CTkLabel(row1, text="StudentKey:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 4)
        )
        ctk.CTkEntry(
            row1, textvariable=self._student_key_var, width=70, fg_color=COLORS["bg_input"]
        ).pack(side="left", padx=(0, 12))

        ctk.CTkLabel(row1, text="CourseID:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 4)
        )
        ctk.CTkEntry(
            row1, textvariable=self._grade_course_var, width=70, fg_color=COLORS["bg_input"]
        ).pack(side="left", padx=(0, 12))

        ctk.CTkLabel(row1, text="Grade (0-100):", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 4)
        )
        ctk.CTkEntry(
            row1, textvariable=self._grade_value_var, width=85, fg_color=COLORS["bg_input"]
        ).pack(side="left", padx=(0, 12))

        AppButton(
            row1, text="Save Grade", command=self.save_grade, variant="success", width=115
        ).pack(side="left", padx=4)

        pub_card = AppCard(self._grades_tab, title="Publish / Hide Grade (TA Clarification Note 1)")
        pub_card.pack(fill="x", padx=10, pady=(0, 8))

        row2 = ctk.CTkFrame(pub_card, fg_color="transparent")
        row2.pack(fill="x", padx=14, pady=(0, 10))

        ctk.CTkLabel(row2, text="GradeID:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 4)
        )
        ctk.CTkEntry(
            row2, textvariable=self._publish_grade_id_var, width=80, fg_color=COLORS["bg_input"]
        ).pack(side="left", padx=(0, 12))

        ctk.CTkOptionMenu(
            row2,
            variable=self._publish_state_var,
            values=["Publish (1)", "Hide (0)"],
            width=120,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["primary"],
            button_hover_color=COLORS["primary_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        ).pack(side="left", padx=(0, 12))

        AppButton(
            row2, text="Apply Visibility", command=self.publish_grade, variant="primary", width=135
        ).pack(side="left", padx=4)

    def _build_attendance_tab(self) -> None:
        self._attendance_table = AppTable(
            self._attendance_tab,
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
            height=14,
        )
        self._attendance_table.pack(fill="both", expand=True, padx=10, pady=10)

    def _selected_course_id(self) -> Optional[int]:
        val = self._course_var.get().strip()
        if val == "All Courses" or not val:
            return None
        try:
            return int(val)
        except ValueError:
            return None

    def _refresh_all(self) -> None:
        self.load_grades()
        self.load_attendance()

    def load_grades(self) -> None:
        course_id = self._selected_course_id()
        try:
            rows = execute_sp(
                "dbo.sp_Instructor_ViewGrades",
                (current_session.username, course_id),
            )
            display_rows = []
            for r in rows:
                item = dict(r)
                item["IsPublished"] = "Published" if r.get("IsPublished") else "Hidden"
                display_rows.append(item)
            self._grade_rows = display_rows
            self._grades_table.set_rows(display_rows)
            security_ui.refresh_lock(self._grades_table)
            self._status_label.configure(text=f"Loaded {len(rows)} grade row(s) — Secret lock active.")
        except DatabaseError as exc:
            show_error(str(exc), title="MLS / Access Denied")
            self._status_label.configure(text=f"Blocked: {exc}")

    def load_attendance(self) -> None:
        course_id = self._selected_course_id()
        try:
            rows = execute_sp(
                "dbo.sp_ViewAttendance",
                (current_session.username, course_id),
            )
            self._attendance_table.set_rows(rows)
            security_ui.refresh_lock(self._attendance_table)
        except DatabaseError as exc:
            show_error(str(exc), title="MLS / Access Denied")

    def save_grade(self) -> None:
        try:
            student_key = int(self._student_key_var.get().strip())
            course_id = int(self._grade_course_var.get().strip())
            grade_value = float(self._grade_value_var.get().strip())
        except ValueError:
            show_error("Enter valid numeric StudentKey, CourseID, and Grade (0-100).")
            return
        try:
            rows = execute_sp(
                "dbo.sp_Instructor_SaveGrade",
                (current_session.username, student_key, course_id, grade_value),
            )
            msg = rows[0].get("StatusMessage", "Grade saved.") if rows else "Grade saved."
            show_info(msg, title="Grade Saved")
            self.load_grades()
        except DatabaseError as exc:
            show_error(str(exc), title="Save Grade Failed")

    def publish_grade(self) -> None:
        try:
            grade_id = int(self._publish_grade_id_var.get().strip())
        except ValueError:
            show_error("Enter a valid numeric GradeID.")
            return
        is_pub = 1 if "1" in self._publish_state_var.get() else 0
        try:
            rows = execute_sp(
                "dbo.sp_Instructor_PublishGrade",
                (current_session.username, grade_id, is_pub),
            )
            msg = rows[0].get("StatusMessage", "Updated.") if rows else "Updated."
            show_info(msg, title="Visibility Updated")
            self.load_grades()
        except DatabaseError as exc:
            show_error(str(exc), title="Publish Toggle Failed")

    def test_no_write_down(self) -> None:
        """Live Bonus (+1) Bell-LaPadula NWD proof: Secret (3) -> Unclassified (1)."""
        course_id = self._selected_course_id() or 1
        try:
            execute_sp(
                "dbo.sp_MLS_UpdateCoursePublicInfo",
                (
                    current_session.username,
                    course_id,
                    "Attempted downward write from Secret Instructor",
                ),
            )
            show_error("Unexpected: downward write succeeded!", title="NWD Check")
        except DatabaseError as exc:
            show_info(
                f"Expected MLS Block (Bonus +1 — No Write Down):\n\n{exc}",
                title="NWD Blocked Successfully",
            )
            self._status_label.configure(text="NWD test passed — downward write blocked (50003).")

    def _on_destroy(self, _event: Any = None) -> None:
        try:
            security_ui.unlock_panel(self._grades_table)
            security_ui.unlock_panel(self._attendance_table)
        except Exception:
            pass
