"""
role_upgrade_view.py - Part B.1 "Request Role Upgrade"
Owner: Abdelrahman Ahmed

Calls (positional, order per SP_Contract section 7):
    dbo.sp_SubmitRoleRequest   @CallerUsername, @RequestedRole, @Reason, @Comments
    dbo.sp_GetMyRoleRequests   @CallerUsername
The GUI never sends status, user id or timestamp: SQL forces Status='Pending'
and records the user/time itself. The role dropdown is only a UX convenience;
SQL (sp_SubmitRoleRequest) is the real enforcement of valid jumps / duplicates.

Reusable: Marwan can embed it in the TA view too:  RoleUpgradeView(tab_frame).pack(fill="both", expand=True)
"""
import customtkinter as ctk

import ui_theme as T
from db import DatabaseError, execute_sp
from session import current_session as S

UPGRADE_PATH = {"Student": ["TA"], "TA": ["Instructor"]}
MIN_REASON, MAX_TEXT = 15, 500


class RoleUpgradeView(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master, fg_color="transparent")

        # ---------------- form ----------------
        form = T.AppCard(self, title="Request Role Upgrade")
        form.pack(fill="x", padx=8, pady=(8, 6))

        ctk.CTkLabel(form, text=f"Current role: {S.role}", font=T.FONTS["body"],
                     text_color=T.COLORS["text_muted"]).pack(anchor="w", padx=16)

        options = UPGRADE_PATH.get(S.role or "", [])
        self.submit_btn = None
        if not options:
            ctk.CTkLabel(form, text="No upgrade path is available for your role.",
                         font=T.FONTS["body"], text_color=T.COLORS["warning"]
                         ).pack(anchor="w", padx=16, pady=(8, 16))
        else:
            ctk.CTkLabel(form, text="Requested role", font=T.FONTS["small"],
                         text_color=T.COLORS["text_muted"]).pack(anchor="w", padx=16, pady=(10, 0))
            self.role_var = ctk.StringVar(value=options[0])
            ctk.CTkOptionMenu(form, values=options, variable=self.role_var,
                              fg_color=T.COLORS["bg_input"], button_color=T.COLORS["primary"]
                              ).pack(anchor="w", padx=16, pady=4)

            ctk.CTkLabel(form, text=f"Reason / justification (required, {MIN_REASON}-{MAX_TEXT} characters)",
                         font=T.FONTS["small"], text_color=T.COLORS["text_muted"]
                         ).pack(anchor="w", padx=16, pady=(8, 0))
            self.reason = ctk.CTkTextbox(form, height=80, fg_color=T.COLORS["bg_input"],
                                         font=T.FONTS["body"])
            self.reason.pack(fill="x", padx=16, pady=4)

            ctk.CTkLabel(form, text="Comments (optional)", font=T.FONTS["small"],
                         text_color=T.COLORS["text_muted"]).pack(anchor="w", padx=16, pady=(8, 0))
            self.comments = ctk.CTkEntry(form, fg_color=T.COLORS["bg_input"], font=T.FONTS["body"])
            self.comments.pack(fill="x", padx=16, pady=4)

            self.submit_btn = T.AppButton(form, "Submit Request", self._submit, variant="primary")
            self.submit_btn.pack(anchor="w", padx=16, pady=(10, 16))

        # ---------------- history ----------------
        hist = T.AppCard(self, title="My Requests")
        hist.pack(fill="both", expand=True, padx=8, pady=(6, 8))
        self.table = T.AppTable(
            hist,
            columns=("RequestID", "CurrentRole", "RequestedRole", "Reason", "Status", "SubmittedAt"),
            headings=("ID", "Current", "Requested", "Reason", "Status", "Submitted"),
            height=7,
        )
        self.table.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.load_history()

    # ------------------------------------------------------------------
    def _submit(self):
        reason = self.reason.get("1.0", "end").strip()
        comments = self.comments.get().strip() or None

        if len(reason) < MIN_REASON:
            return T.show_error(f"Please give a clearer justification (at least {MIN_REASON} characters).",
                                "Validation")
        if len(reason) > MAX_TEXT or (comments and len(comments) > MAX_TEXT):
            return T.show_error(f"Reason and comments are limited to {MAX_TEXT} characters.", "Validation")

        self.submit_btn.configure(state="disabled")
        try:
            rows = execute_sp("dbo.sp_SubmitRoleRequest",
                              [S.username, self.role_var.get(), reason, comments])
            msg = rows[0].get("StatusMessage") if rows else None
            T.show_info(msg or "Request submitted. Status: Pending.", "Role Request")
            self.reason.delete("1.0", "end")
            self.comments.delete(0, "end")
            self.load_history()
        except DatabaseError as exc:                 # 50005: duplicate / self-upgrade / invalid jump
            T.show_error(str(exc), "Role Request Rejected")
        finally:
            self.submit_btn.configure(state="normal")

    def load_history(self):
        try:
            self.table.set_rows(execute_sp("dbo.sp_GetMyRoleRequests", [S.username]))
        except DatabaseError as exc:
            T.show_error(str(exc))
