import customtkinter as ctk
from typing import Any, Callable
from db import DatabaseError, execute_sp
from session import current_session
from ui_theme import COLORS, FONTS, AppButton, AppCard, show_error


class LoginView(ctk.CTkFrame):
    """Unified login screen wired to dbo.sp_Login via parameterized pyodbc call."""

    def __init__(
        self,
        master: Any,
        on_login_success: Callable[[], None],
        **kwargs: Any,
    ) -> None:
        super().__init__(master, fg_color=COLORS["bg_main"], **kwargs)
        self.on_login_success = on_login_success
        self._build_ui()

    def _build_ui(self) -> None:
        card = AppCard(self, title="SRMS — Secure Login")
        card.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.42)

        ctk.CTkLabel(
            card,
            text="Secure Student Records Management System",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=20, pady=(0, 16))

        # Username input
        ctk.CTkLabel(
            card, text="Username", font=FONTS["subheading"], text_color=COLORS["text_primary"]
        ).pack(anchor="w", padx=20, pady=(4, 4))

        self.username_entry = ctk.CTkEntry(
            card,
            placeholder_text="Enter your username (e.g., admin1)",
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            height=38,
        )
        self.username_entry.pack(fill="x", padx=20, pady=(0, 12))

        # Password input
        ctk.CTkLabel(
            card, text="Password", font=FONTS["subheading"], text_color=COLORS["text_primary"]
        ).pack(anchor="w", padx=20, pady=(4, 4))

        self.password_entry = ctk.CTkEntry(
            card,
            placeholder_text="Enter your password",
            show="*",
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            height=38,
        )
        self.password_entry.pack(fill="x", padx=20, pady=(0, 8))

        # Show/Hide password toggle
        self._show_pass_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            card,
            text="Show password",
            variable=self._show_pass_var,
            command=self._toggle_password,
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=20, pady=(0, 18))

        # Login button
        self.login_btn = AppButton(
            card, text="Sign In", command=self._handle_login, variant="primary", height=40
        )
        self.login_btn.pack(fill="x", padx=20, pady=(0, 22))

        # Allow pressing Enter to submit
        self.username_entry.bind("<Return>", lambda _e: self.password_entry.focus())
        self.password_entry.bind("<Return>", lambda _e: self._handle_login())
        self.after(100, self.username_entry.focus)

    def _toggle_password(self) -> None:
        self.password_entry.configure(show="" if self._show_pass_var.get() else "*")

    def _handle_login(self) -> None:
        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        if not username or not password:
            show_error("Please enter both username and password.", title="Validation Error")
            return

        try:
            rows = execute_sp("dbo.sp_Login", (username, password), fetch=True)
            if not rows:
                show_error("Authentication failed: No user record returned.", title="Login Failed")
                return

            user = rows[0]
            current_session.login(
                username=user["Username"],
                role=user["Role"],
                clearance_level=user["ClearanceLevel"],
                user_id=user["UserID"],
            )
            self.on_login_success()
        except DatabaseError as exc:
            show_error(str(exc), title="Authentication Failed")