import importlib
import customtkinter as ctk
import security_ui
from session import current_session
from ui_theme import COLORS, FONTS, AppButton, AppCard, apply_theme, show_error


# Mapping linking each role to its respective view (module name and class name)
ROLE_VIEW_MAP = {
    "Admin": ("views.admin_view", "AdminView"),
    "Instructor": ("views.instructor_view", "InstructorView"),
    "TA": ("views.ta_view", "TAView"),
    "Student": ("views.student_view", "StudentView"),
    "Guest": ("views.guest_view", "GuestView"),
}


class SRMSApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        apply_theme()
        self.title("SRMS — Secure Student Records Management System")
        self.geometry("1120x700")
        self.minsize(960, 600)
        self.configure(fg_color=COLORS["bg_main"])
        security_ui.install(self)

        self._current_frame: ctk.CTkFrame | None = None
        self.show_login()

    def _clear_container(self) -> None:
        if self._current_frame is not None:
            self._current_frame.destroy()
            self._current_frame = None

    def show_login(self) -> None:
        current_session.clear()
        self._clear_container()

        try:
            module = importlib.import_module("views.login_view")
            self._current_frame = module.LoginView(self, on_login_success=self.route_by_role)
            self._current_frame.pack(fill="both", expand=True)
        except (ModuleNotFoundError, AttributeError):
            self._show_placeholder(
                "Login View Not Ready Yet",
                "Gate H2a Core is running.\nNext: build src/views/login_view.py.",
            )

    def route_by_role(self) -> None:
        if not current_session.is_authenticated:
            show_error("No active user session found.")
            self.show_login()
            return

        role = current_session.role or ""
        target = ROLE_VIEW_MAP.get(role)
        if not target:
            show_error(f"Unknown role: {role}")
            self.show_login()
            return

        self._clear_container()
        shell = ctk.CTkFrame(self, fg_color=COLORS["bg_main"])
        shell.pack(fill="both", expand=True)
        self._current_frame = shell

        # Unified top bar displaying the current user, role, and clearance level
        topbar = ctk.CTkFrame(shell, fg_color=COLORS["bg_card"], height=54, corner_radius=0)
        topbar.pack(fill="x", side="top")

        user_info = (
            f"User: {current_session.username}   |   "
            f"Role: {current_session.role}   |   "
            f"Clearance: Level {current_session.clearance_level}"
        )
        ctk.CTkLabel(
            topbar, text=user_info, font=FONTS["subheading"], text_color=COLORS["text_primary"]
        ).pack(side="left", padx=20, pady=12)

        AppButton(
            topbar, text="Logout", command=self.show_login, variant="danger", width=100
        ).pack(side="right", padx=16, pady=9)

        content = ctk.CTkFrame(shell, fg_color=COLORS["bg_main"])
        content.pack(fill="both", expand=True, padx=16, pady=16)

        module_name, class_name = target
        try:
            module = importlib.import_module(module_name)
            view_cls = getattr(module, class_name)
            view = view_cls(content)
            view.pack(fill="both", expand=True)
        except (ModuleNotFoundError, AttributeError):
            self._mount_placeholder(
                content,
                f"{role} View Pending",
                f"Module '{module_name}' is not implemented yet.",
            )

    def _show_placeholder(self, title: str, message: str) -> None:
        wrapper = ctk.CTkFrame(self, fg_color=COLORS["bg_main"])
        wrapper.pack(fill="both", expand=True)
        self._current_frame = wrapper
        self._mount_placeholder(wrapper, title, message)

    def _mount_placeholder(self, parent: ctk.CTkFrame, title: str, message: str) -> None:
        card = AppCard(parent, title=title)
        card.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.55)
        ctk.CTkLabel(
            card, text=message, font=FONTS["body"], text_color=COLORS["text_muted"], justify="center"
        ).pack(padx=24, pady=(8, 24))


if __name__ == "__main__":
    app = SRMSApp()
    app.mainloop()