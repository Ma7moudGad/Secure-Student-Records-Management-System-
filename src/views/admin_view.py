import importlib
import customtkinter as ctk
from typing import Any, Dict, Optional
from db import DatabaseError, execute_sp
from session import current_session
from ui_theme import (
    COLORS,
    FONTS,
    AppButton,
    AppCard,
    AppTable,
    ask_confirm,
    show_error,
    show_info,
)

ROLE_DEFAULT_CLEARANCE = {
    "Guest": "1",
    "Student": "2",
    "TA": "2",
    "Instructor": "3",
    "Admin": "4",
}


class AdminView(ctk.CTkFrame):
    """Admin Dashboard: User Management (03), Part B.2 Role Requests (08b), and Inference Stats (05)."""

    def __init__(self, master: Any, **kwargs: Any) -> None:
        super().__init__(master, fg_color=COLORS["bg_main"], **kwargs)
        self._selected_user: Optional[Dict[str, Any]] = None
        self._selected_request: Optional[Dict[str, Any]] = None
        self._build_ui()
        self.refresh_users()
        self.refresh_pending_requests(silent_if_missing=True)

    def _build_ui(self) -> None:
        self.tabview = ctk.CTkTabview(
            self,
            fg_color=COLORS["bg_main"],
            segmented_button_fg_color=COLORS["bg_card"],
            segmented_button_selected_color=COLORS["primary"],
            segmented_button_selected_hover_color=COLORS["primary_hover"],
        )
        self.tabview.pack(fill="both", expand=True)

        tab_users = self.tabview.add("Manage Users")
        tab_requests = self.tabview.add("Pending Role Requests (Part B.2)")
        tab_stats = self.tabview.add("Inference Stats (Model 2)")

        self._build_users_tab(tab_users)
        self._build_requests_tab(tab_requests)
        self._build_stats_tab(tab_stats)

        # Apply Abdelrahman's security_ui lock to Secret/Top Secret panels if available
        self._apply_security_lock(tab_stats)

    @staticmethod
    def _apply_security_lock(widget: Any) -> None:
        """Safely hooks into security_ui.py once Abdelrahman shares it."""
        try:
            sec = importlib.import_module("security_ui")
            if hasattr(sec, "protect_secret_panel"):
                sec.protect_secret_panel(widget)
        except ModuleNotFoundError:
            pass

    # =========================================================================
    # TAB 1: MANAGE USERS (sp_Admin_ListUsers / Create / Update / Delete / AssignTA)
    # =========================================================================
    def _build_users_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=3)
        parent.grid_columnconfigure(1, weight=2)
        parent.grid_rowconfigure(0, weight=1)

        # Left: Users table
        left_card = AppCard(parent, title="Registered Users")
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=4)

        self.users_table = AppTable(
            left_card,
            columns=["UserID", "Username", "Role", "ClearanceLevel", "StudentKey", "InstructorID"],
            headings=["ID", "Username", "Role", "Clearance", "StudentKey", "InstructorID"],
            height=15,
            on_select=self._on_user_selected,
        )
        self.users_table.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        btn_bar = ctk.CTkFrame(left_card, fg_color="transparent")
        btn_bar.pack(fill="x", padx=12, pady=(0, 12))

        AppButton(btn_bar, text="Refresh Users", command=self.refresh_users, variant="secondary").pack(
            side="left", padx=(0, 8)
        )
        AppButton(btn_bar, text="Delete Selected", command=self._delete_user, variant="danger").pack(
            side="right"
        )

        # Right: Create / Update / Assign TA forms
        right_card = AppCard(parent, title="User Actions")
        right_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=4)

        form = ctk.CTkScrollableFrame(right_card, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.u_username = self._add_input(form, "New Username")
        self.u_password = self._add_input(form, "Password", show="*")

        ctk.CTkLabel(form, text="Role", font=FONTS["small"], text_color=COLORS["text_muted"]).pack(
            anchor="w", pady=(6, 2)
        )
        self.u_role = ctk.CTkOptionMenu(
            form,
            values=["Student", "TA", "Instructor", "Admin", "Guest"],
            command=self._on_role_changed,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["primary"],
        )
        self.u_role.set("Student")
        self.u_role.pack(fill="x", pady=(0, 6))

        self.u_clearance = self._add_input(form, "Clearance Level (1-4)", default="2")
        self.u_student_key = self._add_input(form, "StudentKey (optional)")
        self.u_instructor_id = self._add_input(form, "InstructorID (optional)")

        action_row = ctk.CTkFrame(form, fg_color="transparent")
        action_row.pack(fill="x", pady=(10, 14))
        AppButton(action_row, text="Create User", command=self._create_user, variant="success").pack(
            side="left", expand=True, fill="x", padx=(0, 4)
        )
        AppButton(
            action_row, text="Update Selected", command=self._update_user, variant="primary"
        ).pack(side="left", expand=True, fill="x", padx=(4, 0))

        # Assign TA to Course section
        ctk.CTkLabel(
            form,
            text="Assign TA to Course",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(10, 4))
        self.ta_course_id = self._add_input(form, "CourseID (e.g., 1)")
        AppButton(
            form, text="Assign Selected TA to Course", command=self._assign_ta_course, variant="secondary"
        ).pack(fill="x", pady=(6, 4))

    def _add_input(
        self, parent: Any, label: str, default: str = "", show: str = ""
    ) -> ctk.CTkEntry:
        ctk.CTkLabel(parent, text=label, font=FONTS["small"], text_color=COLORS["text_muted"]).pack(
            anchor="w", pady=(4, 2)
        )
        entry = ctk.CTkEntry(
            parent,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            height=34,
            show=show,
        )
        if default:
            entry.insert(0, default)
        entry.pack(fill="x", pady=(0, 4))
        return entry

    def _on_role_changed(self, role: str) -> None:
        self.u_clearance.delete(0, "end")
        self.u_clearance.insert(0, ROLE_DEFAULT_CLEARANCE.get(role, "1"))

    def _on_user_selected(self, row: Optional[Dict[str, Any]]) -> None:
        self._selected_user = row
        if not row:
            return
        self.u_role.set(str(row.get("Role", "Student")))
        self.u_clearance.delete(0, "end")
        self.u_clearance.insert(0, str(row.get("ClearanceLevel", "2")))

    def refresh_users(self) -> None:
        try:
            rows = execute_sp("dbo.sp_Admin_ListUsers", (current_session.username,), fetch=True)
            self.users_table.set_rows(rows)
            self._selected_user = None
        except DatabaseError as exc:
            show_error(str(exc), title="Failed to Load Users")

    def _create_user(self) -> None:
        username = self.u_username.get().strip()
        password = self.u_password.get()
        role = self.u_role.get()
        clearance_raw = self.u_clearance.get().strip()
        s_key_raw = self.u_student_key.get().strip()
        i_id_raw = self.u_instructor_id.get().strip()

        if not username or not password or not clearance_raw:
            show_error("Username, password, and clearance level are required.", title="Validation Error")
            return

        try:
            clearance = int(clearance_raw)
            student_key = int(s_key_raw) if s_key_raw else None
            instructor_id = int(i_id_raw) if i_id_raw else None
        except ValueError:
            show_error("Clearance, StudentKey, and InstructorID must be integers.", title="Validation Error")
            return

        try:
            rows = execute_sp(
                "dbo.sp_Admin_CreateUser",
                (current_session.username, username, password, role, clearance, student_key, instructor_id),
                fetch=True,
            )
            msg = rows[0].get("StatusMessage", "User created.") if rows else "User created."
            show_info(msg, title="Success")
            self.u_username.delete(0, "end")
            self.u_password.delete(0, "end")
            self.refresh_users()
        except DatabaseError as exc:
            show_error(str(exc), title="Create User Failed")

    def _update_user(self) -> None:
        if not self._selected_user:
            show_error("Please select a user from the table first.", title="No Selection")
            return

        try:
            clearance = int(self.u_clearance.get().strip())
        except ValueError:
            show_error("Clearance level must be an integer (1-4).", title="Validation Error")
            return

        target_id = int(self._selected_user["UserID"])
        new_role = self.u_role.get()
        try:
            rows = execute_sp(
                "dbo.sp_Admin_UpdateUser",
                (current_session.username, target_id, new_role, clearance),
                fetch=True,
            )
            msg = rows[0].get("StatusMessage", "User updated.") if rows else "User updated."
            show_info(msg, title="Success")
            self.refresh_users()
        except DatabaseError as exc:
            show_error(str(exc), title="Update User Failed")

    def _delete_user(self) -> None:
        if not self._selected_user:
            show_error("Please select a user to delete.", title="No Selection")
            return

        target_id = int(self._selected_user["UserID"])
        target_name = self._selected_user.get("Username", target_id)
        if not ask_confirm(f"Delete user '{target_name}'?", title="Confirm Delete"):
            return

        try:
            rows = execute_sp(
                "dbo.sp_Admin_DeleteUser", (current_session.username, target_id), fetch=True
            )
            msg = rows[0].get("StatusMessage", "User deleted.") if rows else "User deleted."
            show_info(msg, title="Success")
            self.refresh_users()
        except DatabaseError as exc:
            show_error(str(exc), title="Delete User Failed")

    def _assign_ta_course(self) -> None:
        if not self._selected_user:
            show_error("Please select a TA user from the table first.", title="No Selection")
            return

        course_raw = self.ta_course_id.get().strip()
        if not course_raw:
            show_error("Please enter a CourseID.", title="Validation Error")
            return

        try:
            course_id = int(course_raw)
        except ValueError:
            show_error("CourseID must be an integer.", title="Validation Error")
            return

        ta_user_id = int(self._selected_user["UserID"])
        try:
            rows = execute_sp(
                "dbo.sp_Admin_AssignTACourse",
                (current_session.username, ta_user_id, course_id),
                fetch=True,
            )
            msg = rows[0].get("StatusMessage", "TA assigned.") if rows else "TA assigned."
            show_info(msg, title="Success")
        except DatabaseError as exc:
            show_error(str(exc), title="Assignment Failed")

    # =========================================================================
    # TAB 2: PENDING ROLE REQUESTS (Part B.2 — 08b_partB_admin_review.sql)
    # =========================================================================
    def _build_requests_tab(self, parent: ctk.CTkFrame) -> None:
        card = AppCard(parent, title="Pending Role Upgrade Requests (Part B.2)")
        card.pack(fill="both", expand=True, pady=4)

        self.requests_status_lbl = ctk.CTkLabel(
            card,
            text="Select a pending request below and choose Approve or Deny.",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        )
        self.requests_status_lbl.pack(anchor="w", padx=16, pady=(0, 8))

        self.requests_table = AppTable(
            card,
            columns=[
                "RequestID",
                "Username",
                "CurrentRole",
                "RequestedRole",
                "Reason",
                "Comments",
                "SubmittedAt",
                "Status",
            ],
            headings=["ID", "Username", "Current", "Requested", "Reason", "Comments", "Submitted", "Status"],
            height=14,
            on_select=self._on_request_selected,
        )
        self.requests_table.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        controls = ctk.CTkFrame(card, fg_color="transparent")
        controls.pack(fill="x", padx=16, pady=(0, 14))

        AppButton(
            controls,
            text="Refresh Pending Requests",
            command=lambda: self.refresh_pending_requests(silent_if_missing=False),
            variant="secondary",
        ).pack(side="left")

        AppButton(
            controls, text="Deny Request", command=self._deny_request, variant="danger"
        ).pack(side="right", padx=(8, 0))

        AppButton(
            controls, text="Approve Request", command=self._approve_request, variant="success"
        ).pack(side="right")

    def _on_request_selected(self, row: Optional[Dict[str, Any]]) -> None:
        self._selected_request = row

    def refresh_pending_requests(self, silent_if_missing: bool = False) -> None:
        try:
            rows = execute_sp(
                "dbo.sp_Admin_ListPendingRequests", (current_session.username,), fetch=True
            )
            self.requests_table.set_rows(rows)
            self._selected_request = None
            self.requests_status_lbl.configure(
                text=f"Showing {len(rows)} pending request(s).", text_color=COLORS["text_muted"]
            )
        except DatabaseError as exc:
            if silent_if_missing and "Could not find stored procedure" in str(exc):
                self.requests_status_lbl.configure(
                    text="Waiting for 08b_partB_admin_review.sql to be deployed in SQL Server.",
                    text_color=COLORS["warning"],
                )
            else:
                show_error(str(exc), title="Failed to Load Pending Requests")

    def _approve_request(self) -> None:
        if not self._selected_request:
            show_error("Please select a pending request first.", title="No Selection")
            return

        req_id = int(self._selected_request["RequestID"])
        uname = self._selected_request.get("Username", "")
        new_role = self._selected_request.get("RequestedRole", "")
        if not ask_confirm(
            f"Approve request #{req_id} for '{uname}' to upgrade to '{new_role}'?",
            title="Confirm Approval",
        ):
            return

        try:
            rows = execute_sp(
                "dbo.sp_Admin_ApproveRequest", (current_session.username, req_id), fetch=True
            )
            msg = rows[0].get("StatusMessage", "Request approved.") if rows else "Request approved."
            show_info(msg, title="Approved")
            # Immediately refresh both Pending Requests and Users tables
            self.refresh_pending_requests()
            self.refresh_users()
        except DatabaseError as exc:
            show_error(str(exc), title="Approve Failed")

    def _deny_request(self) -> None:
        if not self._selected_request:
            show_error("Please select a pending request first.", title="No Selection")
            return

        req_id = int(self._selected_request["RequestID"])
        uname = self._selected_request.get("Username", "")
        if not ask_confirm(f"Deny request #{req_id} for '{uname}'?", title="Confirm Denial"):
            return

        try:
            rows = execute_sp(
                "dbo.sp_Admin_DenyRequest", (current_session.username, req_id), fetch=True
            )
            msg = rows[0].get("StatusMessage", "Request denied.") if rows else "Request denied."
            show_info(msg, title="Denied")
            # Immediately refresh Pending Requests so the TA never sees a stale list
            self.refresh_pending_requests()
        except DatabaseError as exc:
            show_error(str(exc), title="Deny Failed")

    # =========================================================================
    # TAB 3: INFERENCE CONTROL STATS (05_inference_control.sql)
    # =========================================================================
    def _build_stats_tab(self, parent: ctk.CTkFrame) -> None:
        card = AppCard(parent, title="Inference Control Statistics (Minimum Group Size >= 3)")
        card.pack(fill="both", expand=True, pady=4)

        controls = ctk.CTkFrame(card, fg_color="transparent")
        controls.pack(fill="x", padx=16, pady=(4, 12))

        ctk.CTkLabel(controls, text="CourseID:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 6)
        )
        self.stats_course_id = ctk.CTkEntry(
            controls, width=80, fg_color=COLORS["bg_input"], border_color=COLORS["border"]
        )
        self.stats_course_id.insert(0, "1")
        self.stats_course_id.pack(side="left", padx=(0, 8))
        AppButton(controls, text="Get Grade Stats", command=self._load_grade_stats, variant="primary").pack(
            side="left", padx=(0, 20)
        )

        ctk.CTkLabel(controls, text="Department:", font=FONTS["body"], text_color=COLORS["text_primary"]).pack(
            side="left", padx=(0, 6)
        )
        self.stats_dept = ctk.CTkEntry(
            controls, width=160, fg_color=COLORS["bg_input"], border_color=COLORS["border"]
        )
        self.stats_dept.insert(0, "Computer Science")
        self.stats_dept.pack(side="left", padx=(0, 8))
        AppButton(
            controls, text="Get Attendance Stats", command=self._load_attendance_stats, variant="primary"
        ).pack(side="left")

        self.stats_table = AppTable(
            card,
            columns=["MetricGroup", "StudentCount", "Result1", "Result2", "Result3"],
            headings=["Course / Department", "Student Count", "Avg / Attendance %", "Min Grade", "Max Grade"],
            height=10,
        )
        self.stats_table.pack(fill="both", expand=True, padx=16, pady=(0, 16))

    def _load_grade_stats(self) -> None:
        try:
            course_id = int(self.stats_course_id.get().strip())
        except ValueError:
            show_error("CourseID must be an integer.", title="Validation Error")
            return

        try:
            rows = execute_sp("dbo.sp_GradeStats", (current_session.username, course_id), fetch=True)
            formatted = [
                {
                    "MetricGroup": r["CourseName"],
                    "StudentCount": r["StudentCount"],
                    "Result1": r["AvgGrade"],
                    "Result2": r["MinGrade"],
                    "Result3": r["MaxGrade"],
                }
                for r in rows
            ]
            self.stats_table.set_rows(formatted)
        except DatabaseError as exc:
            self.stats_table.clear()
            show_error(str(exc), title="Inference Control Blocked")

    def _load_attendance_stats(self) -> None:
        dept = self.stats_dept.get().strip()
        if not dept:
            show_error("Please enter a Department name.", title="Validation Error")
            return

        try:
            rows = execute_sp(
                "dbo.sp_DepartmentAttendanceStats", (current_session.username, dept), fetch=True
            )
            formatted = [
                {
                    "MetricGroup": r["Department"],
                    "StudentCount": r["StudentCount"],
                    "Result1": f"{r['AttendancePercent']}%",
                    "Result2": "-",
                    "Result3": "-",
                }
                for r in rows
            ]
            self.stats_table.set_rows(formatted)
        except DatabaseError as exc:
            self.stats_table.clear()
            show_error(str(exc), title="Inference Control Blocked")