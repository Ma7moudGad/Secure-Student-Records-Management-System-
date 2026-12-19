"""
student_view.py - Student GUI (own profile / own attendance / own published grades)
Owner: Abdelrahman Ahmed

SPs called (SP_Contract section 6) - only @CallerUsername is ever sent:
    dbo.sp_Student_ViewProfile, dbo.sp_Student_ViewAttendance, dbo.sp_Student_ViewGrades
The Grades panel is Secret, so security_ui.lock_panel() is applied to it.
Usage from main.py:  StudentView(container, on_logout=self.logout).pack(fill="both", expand=True)
"""
import customtkinter as ctk

import security_ui
import ui_theme as T
from db import DatabaseError, execute_sp
from session import current_session as S
from views.role_upgrade_view import RoleUpgradeView

PROFILE_FIELDS = [("StudentID", "Student ID"), ("FullName", "Full name"), ("Email", "Email"),
                  ("Phone", "Phone"), ("DOB", "Date of birth"), ("Department", "Department"),
                  ("ClearanceLevel", "Clearance level")]


class StudentView(ctk.CTkFrame):
    def __init__(self, master, on_logout=None):
        super().__init__(master, fg_color=T.COLORS["bg_main"])

        # ---------------- header ----------------
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=16, pady=(14, 4))
        ctk.CTkLabel(header, text="Student Portal", font=T.FONTS["title"],
                     text_color=T.COLORS["text_primary"]).pack(side="left")
        if on_logout:
            T.AppButton(header, "Logout", on_logout, variant="danger", width=90).pack(side="right")
        T.AppButton(header, "Refresh", self.refresh, variant="secondary", width=90
                    ).pack(side="right", padx=8)

        # ---------------- tabs ----------------
        self.tabs = ctk.CTkTabview(self, fg_color=T.COLORS["bg_card"])
        self.tabs.pack(fill="both", expand=True, padx=16, pady=(4, 16))
        for name in ("Profile", "Attendance", "Grades", "Request Role Upgrade"):
            self.tabs.add(name)

        self._build_profile(self.tabs.tab("Profile"))
        self.att_table = self._build_table(
            self.tabs.tab("Attendance"), "My Attendance",
            ("CourseName", "Status", "DateRecorded"), ("Course", "Status", "Date"))
        self._build_grades(self.tabs.tab("Grades"))
        RoleUpgradeView(self.tabs.tab("Request Role Upgrade")).pack(fill="both", expand=True)

        self.refresh()

    # ------------------------------------------------------------------ builders
    def _build_profile(self, tab):
        card = T.AppCard(tab, title="My Profile (Confidential)")
        card.pack(fill="x", padx=8, pady=8)
        self.profile_vals = {}
        grid = ctk.CTkFrame(card, fg_color="transparent")
        grid.pack(fill="x", padx=16, pady=(0, 14))
        for r, (key, label) in enumerate(PROFILE_FIELDS):
            ctk.CTkLabel(grid, text=label + ":", font=T.FONTS["subheading"],
                         text_color=T.COLORS["text_muted"], anchor="w", width=140
                         ).grid(row=r, column=0, sticky="w", pady=4)
            val = ctk.CTkLabel(grid, text="-", font=T.FONTS["body"],
                               text_color=T.COLORS["text_primary"], anchor="w")
            val.grid(row=r, column=1, sticky="w", padx=8)
            self.profile_vals[key] = val

    def _build_table(self, tab, title, cols, heads):
        card = T.AppCard(tab, title=title)
        card.pack(fill="both", expand=True, padx=8, pady=8)
        table = T.AppTable(card, columns=cols, headings=heads, height=12)
        table.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        return table

    def _build_grades(self, tab):
        self.grades_card = T.AppCard(tab, title="My Published Grades  [SECRET]")
        self.grades_card.pack(fill="both", expand=True, padx=8, pady=8)
        ctk.CTkLabel(self.grades_card,
                     text="Classified: copy, export, save and print are disabled on this panel.",
                     font=T.FONTS["small"], text_color=T.COLORS["warning"]
                     ).pack(anchor="w", padx=16)
        self.grades_table = T.AppTable(
            self.grades_card, columns=("CourseName", "GradeValue", "DateEntered"),
            headings=("Course", "Grade", "Date entered"), height=12)
        self.grades_table.pack(fill="both", expand=True, padx=12, pady=(4, 12))
        security_ui.lock_panel(self.grades_card, "Secret")      # AFTER children exist

    # ------------------------------------------------------------------ data
    def refresh(self):
        self._run("dbo.sp_Student_ViewProfile", self._show_profile)
        self._run("dbo.sp_Student_ViewAttendance", lambda rows: self.att_table.set_rows(rows))
        self._run("dbo.sp_Student_ViewGrades", lambda rows: self.grades_table.set_rows(rows))
        security_ui.refresh_lock(self.grades_card)

    def _run(self, sp, handler):
        try:
            handler(execute_sp(sp, [S.username]))          # only the caller is ever sent
        except DatabaseError as exc:
            T.show_error(str(exc))

    def _show_profile(self, rows):
        row = rows[0] if rows else {}
        for key, _label in PROFILE_FIELDS:
            self.profile_vals[key].configure(text=str(row.get(key, "-")))

    def destroy(self):
        security_ui.unlock_panel(self.grades_card)
        super().destroy()
